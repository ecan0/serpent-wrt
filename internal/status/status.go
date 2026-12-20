// SPDX-License-Identifier: GPL-2.0

// Package status serves and reads the read-only status API on loopback.
package status

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ecan0/serpent-wrt/internal/feed"
	"github.com/ecan0/serpent-wrt/internal/sensor"
	"github.com/ecan0/serpent-wrt/internal/sink"
)

// Report is the body of GET /status.
type Report struct {
	Version string    `json:"version"`
	Mode    string    `json:"mode"`
	Started time.Time `json:"started"`
	sensor.Health
	// CGNAT is true when a WAN device has an address in 100.64.0.0/10.
	CGNAT    bool                `json:"cgnat"`
	Notices  []string            `json:"notices,omitempty"`
	Pipeline Pipeline            `json:"pipeline"`
	Runtime  Runtime             `json:"runtime"`
	Feeds    []feed.SourceHealth `json:"feeds,omitempty"`
	Sinks    []sink.Health       `json:"sinks,omitempty"`
}

// Runtime holds the memory figures of the Go runtime, in bytes. HeapAlloc is
// the live heap plus garbage not yet collected. HeapInuse minus HeapAlloc is
// slack in used spans. HeapIdle minus HeapReleased is memory that the runtime
// keeps for reuse and that the process keeps in RAM. Sys is all memory that
// the runtime got from the system.
type Runtime struct {
	HeapAlloc    uint64 `json:"heap_alloc"`
	HeapInuse    uint64 `json:"heap_inuse"`
	HeapIdle     uint64 `json:"heap_idle"`
	HeapReleased uint64 `json:"heap_released"`
	StackInuse   uint64 `json:"stack_inuse"`
	Sys          uint64 `json:"sys"`
	NumGC        uint32 `json:"num_gc"`
	Goroutines   int    `json:"goroutines"`
	// RSS is the resident set size of the process in bytes, from
	// /proc/self/statm. Zero when it cannot be read.
	RSS uint64 `json:"rss,omitempty"`
}

// ReadRuntime reads the memory figures of this process. It stops the world
// for a short time, so call it once for each status request.
func ReadRuntime() Runtime {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return Runtime{
		HeapAlloc: m.HeapAlloc, HeapInuse: m.HeapInuse, HeapIdle: m.HeapIdle, HeapReleased: m.HeapReleased,
		StackInuse: m.StackInuse, Sys: m.Sys, NumGC: m.NumGC, Goroutines: runtime.NumGoroutine(),
		RSS: readRSS(),
	}
}

// readRSS returns the resident set size of this process in bytes. The second
// field of /proc/self/statm is the resident page count. It returns 0 when the
// file cannot be read or parsed.
func readRSS() uint64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return pages * uint64(os.Getpagesize())
}

// Pipeline counts the work after the kernel program.
type Pipeline struct {
	Observations        uint64 `json:"observations"`
	ObservationsDropped uint64 `json:"observations_dropped"`
	Detections          uint64 `json:"detections"`
	Events              uint64 `json:"events"`
	Suppressed          uint64 `json:"suppressed"`
	OpenWindows         int    `json:"open_windows"`
	TrackedKeys         int    `json:"tracked_keys"`
	FeedEntries         int    `json:"feed_entries"`
}

// Serve answers GET /status on addr until ctx ends.
func Serve(ctx context.Context, addr string, report func() Report) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report())
	})
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("status listen: %w", err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Fetch reads the report from a running daemon.
func Fetch(ctx context.Context, addr string) (Report, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/status", nil)
	if err != nil {
		return Report{}, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return Report{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Report{}, fmt.Errorf("status: HTTP %d", resp.StatusCode)
	}
	var r Report
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return Report{}, fmt.Errorf("status: %w", err)
	}
	return r, nil
}
