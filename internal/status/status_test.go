// SPDX-License-Identifier: GPL-2.0

package status

import (
	"context"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/ecan0/serpent-wrt/internal/sensor"
)

func TestServeAndFetch(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	started := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	want := Report{Version: "test", Mode: "detect", Started: started, Health: sensor.Health{
		Devices:    []sensor.DeviceState{{Name: "eth1", Ifindex: 3, Attached: true}},
		EventsRead: 7,
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, addr, func() Report { return want }) }()

	var got Report
	deadline := time.Now().Add(3 * time.Second)
	for {
		got, err = Fetch(context.Background(), addr)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != "test" || !got.Started.Equal(started) || got.EventsRead != 7 ||
		len(got.Devices) != 1 || got.Devices[0].Name != "eth1" || !got.Devices[0].Attached {
		t.Fatalf("got %+v", got)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestReadRuntime(t *testing.T) {
	r := ReadRuntime()
	if r.HeapAlloc == 0 || r.HeapInuse < r.HeapAlloc || r.Sys < r.HeapInuse || r.Goroutines < 1 {
		t.Fatalf("implausible runtime figures: %+v", r)
	}
	if runtime.GOOS == "linux" && r.RSS == 0 {
		t.Fatal("RSS is 0 on Linux")
	}
}
