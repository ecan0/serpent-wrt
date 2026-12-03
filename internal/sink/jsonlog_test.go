// SPDX-License-Identifier: GPL-2.0

package sink

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ecan0/serpent-wrt/internal/event"
)

func testEvent(kind, action string, n int) event.Event {
	return event.Event{
		Timestamp:   time.Date(2026, 12, 2, 10, 0, n, 0, time.UTC),
		Event:       event.Meta{Kind: kind, Category: []string{"network", "intrusion_detection"}, Action: action, Severity: 3},
		Rule:        &event.Rule{Name: action},
		Network:     &event.Network{Direction: "inbound", Transport: "tcp"},
		Source:      &event.Endpoint{IP: netip.MustParseAddr("198.51.100.7")},
		Destination: &event.Endpoint{IP: netip.MustParseAddr("192.168.1.10"), Port: 22},
		Observer:    event.NewObserver("0.2.0", "router"),
		Serpent:     &event.SerpentInfo{Count: uint64(n)},
		Message:     "a <b> & c",
	}
}

// readNDJSON parses each line of path as one event.
func readNDJSON(t *testing.T, path string) []event.Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []event.Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e event.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestJSONLogWritesNDJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "events.json")
	l, err := NewJSONLog(JSONLogConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		l.Handle(testEvent(event.KindAlert, event.ActionExtScan, i))
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	got := readNDJSON(t, path)
	if len(got) != 3 {
		t.Fatalf("got %d events, want 3", len(got))
	}
	for i, e := range got {
		if e.Event.Action != event.ActionExtScan || e.Serpent.Count != uint64(i) {
			t.Errorf("event %d: action %q count %d", i, e.Event.Action, e.Serpent.Count)
		}
		if e.Message != "a <b> & c" {
			t.Errorf("event %d: message %q", i, e.Message)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`\u003c`)) {
		t.Errorf("HTML is escaped: %s", raw)
	}
	h := l.Health()
	if !h.OK || h.Written != 3 || h.Dropped != 0 || h.Name != "jsonlog" {
		t.Errorf("health %+v", h)
	}
	// Handle after Close drops.
	l.Handle(testEvent(event.KindAlert, event.ActionExtScan, 9))
	if h := l.Health(); h.Dropped != 1 {
		t.Errorf("dropped after close = %d, want 1", h.Dropped)
	}
}

func TestJSONLogRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	var line bytes.Buffer
	if err := encodeEvent(&line, testEvent(event.KindAlert, event.ActionExtScan, 10)); err != nil {
		t.Fatal(err)
	}
	maxBytes := int64(3*line.Len() + 10) // three lines fit, four do not
	l, err := NewJSONLog(JSONLogConfig{Path: path, MaxBytes: maxBytes})
	if err != nil {
		t.Fatal(err)
	}
	const n = 8
	for i := range n {
		l.Handle(testEvent(event.KindAlert, event.ActionExtScan, 10+i))
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + ".1"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Size() > maxBytes {
			t.Errorf("%s has %d bytes, limit %d", p, fi.Size(), maxBytes)
		}
	}
	if _, err := os.Stat(path + ".2"); !os.IsNotExist(err) {
		t.Errorf("%s.2 exists: %v", path, err)
	}
	// Lines 0-2 went to the first file, 3-5 to .1, and 6-7 to the current file.
	old, cur := readNDJSON(t, path+".1"), readNDJSON(t, path)
	if len(old) != 3 || len(cur) != 2 {
		t.Fatalf("got %d old and %d current events, want 3 and 2", len(old), len(cur))
	}
	if old[0].Serpent.Count != 13 || cur[1].Serpent.Count != 17 {
		t.Errorf("wrong order: old[0]=%d cur[1]=%d", old[0].Serpent.Count, cur[1].Serpent.Count)
	}
}

func TestJSONLogAppendsToExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	for i := range 2 {
		l, err := NewJSONLog(JSONLogConfig{Path: path})
		if err != nil {
			t.Fatal(err)
		}
		l.Handle(testEvent(event.KindAlert, event.ActionExtScan, i))
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if got := readNDJSON(t, path); len(got) != 2 {
		t.Fatalf("got %d events, want 2", len(got))
	}
}

// gateWriter blocks each Write until release is closed.
type gateWriter struct {
	release chan struct{}
	mu      sync.Mutex
	buf     bytes.Buffer
}

func (w *gateWriter) Write(p []byte) (int, error) {
	<-w.release
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func TestJSONLogDropsWhenQueueFull(t *testing.T) {
	w := &gateWriter{release: make(chan struct{})}
	l, err := NewJSONLog(JSONLogConfig{Writer: w, QueueSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	const n = 10
	done := make(chan struct{})
	go func() {
		for i := range n {
			l.Handle(testEvent(event.KindAlert, event.ActionExtScan, i))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Handle blocked")
	}
	// At most one event is in the blocked Write and one is in the queue.
	if h := l.Health(); h.Dropped < n-2 {
		t.Errorf("dropped %d, want %d or more", h.Dropped, n-2)
	}
	close(w.release)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	h := l.Health()
	if h.Written+h.Dropped != n {
		t.Errorf("written %d + dropped %d != %d", h.Written, h.Dropped, n)
	}
	if lines := strings.Count(w.buf.String(), "\n"); uint64(lines) != h.Written {
		t.Errorf("%d lines, written %d", lines, h.Written)
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestJSONLogWriteErrorInHealth(t *testing.T) {
	l, err := NewJSONLog(JSONLogConfig{Writer: errWriter{}})
	if err != nil {
		t.Fatal(err)
	}
	l.Handle(testEvent(event.KindAlert, event.ActionExtScan, 0))
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	h := l.Health()
	if h.OK || h.Dropped != 1 || h.LastError == "" {
		t.Errorf("health %+v", h)
	}
}
