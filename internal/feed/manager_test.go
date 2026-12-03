// SPDX-License-Identifier: GPL-2.0

package feed

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// feedServer serves a body that the test can change. It sends an ETag and
// answers If-None-Match with 304 Not Modified.
type feedServer struct {
	*httptest.Server
	hits atomic.Int32

	mu     sync.Mutex
	status int
	body   string
	etag   string
}

func newFeedServer(t *testing.T) *feedServer {
	t.Helper()
	fs := &feedServer{status: http.StatusOK}
	fs.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fs.hits.Add(1)
		fs.mu.Lock()
		status, body, etag := fs.status, fs.body, fs.etag
		fs.mu.Unlock()
		if etag != "" && r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(fs.Close)
	return fs
}

func (fs *feedServer) set(status int, body, etag string) {
	fs.mu.Lock()
	fs.status, fs.body, fs.etag = status, body, etag
	fs.mu.Unlock()
}

type update struct {
	name     string
	prefixes []netip.Prefix
}

type harness struct {
	srv     *feedServer
	cache   Cache
	src     Source
	updates chan update
	now     atomic.Int64 // Unix nanoseconds
	m       *Manager
}

func newHarness(t *testing.T, refresh time.Duration) *harness {
	t.Helper()
	h := &harness{
		srv:     newFeedServer(t),
		cache:   Cache{Dir: t.TempDir()},
		updates: make(chan update, 100),
	}
	h.now.Store(time.Now().UnixNano())
	h.src = Source{Name: "test", URL: h.srv.URL, Refresh: refresh, Enabled: true}
	return h
}

func (h *harness) start(t *testing.T) {
	t.Helper()
	m, err := NewManager(ManagerConfig{
		Sources: []Source{h.src, {Name: "off", URL: "bogus", Enabled: false}},
		Cache:   h.cache,
		Fetcher: &Fetcher{Client: h.srv.Client()},
		OnUpdate: func(name string, p []netip.Prefix) {
			h.updates <- update{name, p}
		},
		Now:        func() time.Time { return time.Unix(0, h.now.Load()) },
		ClockRetry: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	h.m = m
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = m.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Run did not stop after cancel")
		}
	})
}

func (h *harness) next(t *testing.T) update {
	t.Helper()
	select {
	case u := <-h.updates:
		return u
	case <-time.After(5 * time.Second):
		t.Fatal("no OnUpdate call")
		return update{}
	}
}

func (h *harness) health() SourceHealth {
	return h.m.Health()[0]
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestManagerUpdate(t *testing.T) {
	h := newHarness(t, 20*time.Millisecond)
	h.srv.set(http.StatusOK, "1.2.3.0/24\n8.8.8.8\njunk\n", `"v1"`)
	h.start(t)

	u := h.next(t)
	if want := prefixes(t, "1.2.3.0/24", "8.8.8.8/32"); u.name != "test" || !slices.Equal(u.prefixes, want) {
		t.Fatalf("OnUpdate(%s, %v), want test, %v", u.name, u.prefixes, want)
	}
	res, _, err := h.cache.Load("test", ParseOptions{})
	if err != nil || !slices.Equal(res.Prefixes, u.prefixes) {
		t.Fatalf("cache = %v, %v; want %v", res.Prefixes, err, u.prefixes)
	}

	// Later fetches get 304 Not Modified and do not call OnUpdate.
	eventually(t, "conditional refetch", func() bool { return h.srv.hits.Load() >= 3 })
	select {
	case u := <-h.updates:
		t.Fatalf("OnUpdate after 304: %v", u)
	default:
	}
	hl := h.health()
	if hl.Entries != 2 || hl.Rejected != 1 || hl.LastError != "" || hl.LastSuccess.IsZero() || hl.FromCache {
		t.Fatalf("health = %+v", hl)
	}
	if got := len(h.m.Health()); got != 1 {
		t.Fatalf("health has %d feeds, want only the enabled one", got)
	}

	// A new body gives a new list.
	h.srv.set(http.StatusOK, "9.9.9.9\n", `"v2"`)
	if u := h.next(t); !slices.Equal(u.prefixes, prefixes(t, "9.9.9.9/32")) {
		t.Fatalf("second OnUpdate = %v", u.prefixes)
	}
}

func TestManagerFailureKeepsList(t *testing.T) {
	h := newHarness(t, 20*time.Millisecond)
	h.srv.set(http.StatusOK, "1.2.3.0/24\n", `"v1"`)
	h.start(t)
	first := h.next(t)

	var many strings.Builder
	for i := range DefaultMaxEntries + 1 {
		many.WriteString(netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)}).String())
		many.WriteByte('\n')
	}

	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"server error", http.StatusInternalServerError, "1.2.3.0/24\n"},
		{"HTML error page", http.StatusOK, "<html>\n<body>maintenance</body>\n</html>\n"},
		{"too many entries", http.StatusOK, many.String()},
	} {
		h.srv.set(tc.status, tc.body, "")
		start := h.srv.hits.Load()
		eventually(t, tc.name+": refetch", func() bool { return h.srv.hits.Load() >= start+2 })
		hl := h.health()
		if hl.LastError == "" || hl.Entries != 1 {
			t.Fatalf("%s: health = %+v, want an error and the old entry count", tc.name, hl)
		}
		res, _, err := h.cache.Load("test", ParseOptions{})
		if err != nil || !slices.Equal(res.Prefixes, first.prefixes) {
			t.Fatalf("%s: cache = %v, %v; want %v", tc.name, res.Prefixes, err, first.prefixes)
		}
	}
	select {
	case u := <-h.updates:
		t.Fatalf("OnUpdate after a failed fetch: %v", u.prefixes)
	default:
	}
}

func TestManagerWaitsForClock(t *testing.T) {
	h := newHarness(t, 20*time.Millisecond)
	h.now.Store(0) // 1970: no NTP yet
	h.srv.set(http.StatusOK, "1.2.3.0/24\n", `"v1"`)
	h.start(t)

	eventually(t, "waiting for clock", func() bool { return h.health().WaitingForClock })
	time.Sleep(50 * time.Millisecond)
	if n := h.srv.hits.Load(); n != 0 {
		t.Fatalf("fetched %d times with an invalid clock", n)
	}

	h.now.Store(time.Now().UnixNano())
	h.next(t)
	eventually(t, "clock wait cleared", func() bool { return !h.health().WaitingForClock })
}

func TestManagerLoadsCache(t *testing.T) {
	h := newHarness(t, time.Hour)
	cached := prefixes(t, "5.5.5.0/24")
	if err := h.cache.Save("test", cached); err != nil {
		t.Fatal(err)
	}
	h.srv.set(http.StatusOK, "6.6.6.6\n", "")
	h.start(t)

	if u := h.next(t); !slices.Equal(u.prefixes, cached) {
		t.Fatalf("first OnUpdate = %v, want the cached %v", u.prefixes, cached)
	}
	if hl := h.health(); !hl.FromCache || hl.Entries != 1 {
		t.Fatalf("health = %+v", hl)
	}
	// The cache is fresh, so the first fetch waits for the refresh interval.
	time.Sleep(50 * time.Millisecond)
	if n := h.srv.hits.Load(); n != 0 {
		t.Fatalf("fetched %d times with a fresh cache", n)
	}
}

func TestManagerStaleCache(t *testing.T) {
	h := newHarness(t, 50*time.Millisecond)
	cached := prefixes(t, "5.5.5.0/24")
	if err := h.cache.Save("test", cached); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(h.cache.Path("test"), old, old); err != nil {
		t.Fatal(err)
	}
	h.srv.set(http.StatusOK, "6.6.6.6\n", `"v1"`)
	h.start(t)

	if u := h.next(t); !slices.Equal(u.prefixes, cached) {
		t.Fatalf("first OnUpdate = %v, want the cached %v", u.prefixes, cached)
	}
	if u := h.next(t); !slices.Equal(u.prefixes, prefixes(t, "6.6.6.6/32")) {
		t.Fatalf("second OnUpdate = %v, want the fetched list", u.prefixes)
	}
	eventually(t, "health after fetch", func() bool { return !h.health().FromCache })
}

func TestNewManagerErrors(t *testing.T) {
	src := Source{Name: "a", URL: "https://example.com/a", Refresh: time.Hour, Enabled: true}
	on := func(string, []netip.Prefix) {}
	if _, err := NewManager(ManagerConfig{Sources: []Source{src}}); err == nil {
		t.Error("NewManager accepted a nil OnUpdate")
	}
	if _, err := NewManager(ManagerConfig{Sources: []Source{src, src}, OnUpdate: on}); err == nil {
		t.Error("NewManager accepted a duplicate name")
	}
	bad := src
	bad.Refresh = 0
	if _, err := NewManager(ManagerConfig{Sources: []Source{bad}, OnUpdate: on}); err == nil {
		t.Error("NewManager accepted an invalid enabled source")
	}
	bad.Enabled = false
	if _, err := NewManager(ManagerConfig{Sources: []Source{bad}, OnUpdate: on}); err != nil {
		t.Errorf("NewManager rejected a disabled source: %v", err)
	}
}
