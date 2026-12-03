// SPDX-License-Identifier: GPL-2.0

package feed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const fetchBody = "1.2.3.0/24\n8.8.8.8\n"

func TestFetch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != DefaultUserAgent {
			http.Error(w, "bad user agent", http.StatusBadRequest)
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", "Tue, 01 Dec 2026 00:00:00 GMT")
		_, _ = w.Write([]byte(fetchBody))
	}))
	defer srv.Close()

	f := &Fetcher{Client: srv.Client()}
	src := Source{Name: "t", URL: srv.URL, Refresh: time.Hour}
	got, err := f.Fetch(context.Background(), src, Validators{})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(got.Body) != fetchBody || got.NotModified {
		t.Fatalf("Fetch = %+v", got)
	}
	want := Validators{ETag: `"v1"`, LastModified: "Tue, 01 Dec 2026 00:00:00 GMT"}
	if got.Validators != want {
		t.Fatalf("validators = %+v, want %+v", got.Validators, want)
	}

	again, err := f.Fetch(context.Background(), src, got.Validators)
	if err != nil {
		t.Fatalf("conditional Fetch: %v", err)
	}
	if !again.NotModified || again.Body != nil || again.Validators != want {
		t.Fatalf("conditional Fetch = %+v, want not modified with the old validators", again)
	}
}

func TestFetchSizeLimit(t *testing.T) {
	big := strings.Repeat("1.2.3.4\n", 1000)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chunked" {
			// Flush first, so the server sends no Content-Length and the
			// client must stop by counting bytes.
			_, _ = w.Write([]byte(big[:100]))
			w.(http.Flusher).Flush()
		} else {
			w.Header().Set("Content-Length", "8000")
			_, _ = w.Write([]byte(big[:100]))
		}
		_, _ = w.Write([]byte(big[100:]))
	}))
	defer srv.Close()

	f := &Fetcher{Client: srv.Client()}
	for _, path := range []string{"/length", "/chunked"} {
		src := Source{Name: "t", URL: srv.URL + path, Refresh: time.Hour, MaxBytes: 1000}
		if _, err := f.Fetch(context.Background(), src, Validators{}); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: err = %v, want ErrTooLarge", path, err)
		}
		src.MaxBytes = int64(len(big))
		if _, err := f.Fetch(context.Background(), src, Validators{}); err != nil {
			t.Errorf("%s: body at the limit: %v", path, err)
		}
	}
}

func TestFetchChecksum(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fetchBody))
	}))
	defer srv.Close()

	f := &Fetcher{Client: srv.Client()}
	sum := sha256.Sum256([]byte(fetchBody))
	src := Source{Name: "t", URL: srv.URL, Refresh: time.Hour, SHA256: hex.EncodeToString(sum[:])}
	if _, err := f.Fetch(context.Background(), src, Validators{}); err != nil {
		t.Fatalf("matching pin: %v", err)
	}
	sum[0] ^= 0xff
	src.SHA256 = hex.EncodeToString(sum[:])
	if _, err := f.Fetch(context.Background(), src, Validators{}); !errors.Is(err, ErrChecksum) {
		t.Fatalf("wrong pin: err = %v, want ErrChecksum", err)
	}
}

func TestFetchRejectsInsecure(t *testing.T) {
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(fetchBody))
	}))
	defer plain.Close()
	tls := httptest.NewTLSServer(http.RedirectHandler(plain.URL+"/list", http.StatusFound))
	defer tls.Close()

	f := &Fetcher{Client: tls.Client()}
	src := Source{Name: "t", URL: plain.URL, Refresh: time.Hour}
	if _, err := f.Fetch(context.Background(), src, Validators{}); !errors.Is(err, ErrInsecureURL) {
		t.Errorf("http URL: err = %v, want ErrInsecureURL", err)
	}
	src.URL = tls.URL
	if _, err := f.Fetch(context.Background(), src, Validators{}); !errors.Is(err, ErrInsecureURL) {
		t.Errorf("redirect to http: err = %v, want ErrInsecureURL", err)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("plain server got %d requests", n)
	}

	// The test-only option accepts the plain server.
	f.AllowHTTP = true
	src.URL = plain.URL
	if _, err := f.Fetch(context.Background(), src, Validators{}); err != nil {
		t.Errorf("AllowHTTP: %v", err)
	}
}

func TestFetchVerifiesCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fetchBody))
	}))
	defer srv.Close()

	// The default client uses the system CA pool, which does not trust the
	// test certificate.
	var f Fetcher
	src := Source{Name: "t", URL: srv.URL, Refresh: time.Hour}
	if _, err := f.Fetch(context.Background(), src, Validators{}); err == nil {
		t.Fatal("Fetch accepted an untrusted certificate")
	}
}

func TestFetchErrors(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		http.Error(w, "gone", http.StatusNotFound)
	}))
	defer srv.Close()
	defer close(release)

	f := &Fetcher{Client: srv.Client(), Timeout: 50 * time.Millisecond}
	src := Source{Name: "t", URL: srv.URL + "/missing", Refresh: time.Hour}
	if _, err := f.Fetch(context.Background(), src, Validators{}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("404: err = %v", err)
	}
	src.URL = srv.URL + "/slow"
	if _, err := f.Fetch(context.Background(), src, Validators{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("slow server: err = %v, want deadline exceeded", err)
	}
}
