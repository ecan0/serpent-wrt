// SPDX-License-Identifier: GPL-2.0

package analyzer

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ecan0/serpent-wrt/internal/sensor"
)

var t0 = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func syn(src, dst string, sport, dport uint16, at time.Duration) sensor.Observation {
	return sensor.Observation{
		Time: t0.Add(at), Kind: "tcp_syn", Direction: "inbound", Transport: "tcp",
		Source: netip.MustParseAddr(src), SourcePort: sport,
		Destination: netip.MustParseAddr(dst), DestinationPort: dport,
	}
}

func probe(src, dst string, sport, dport uint16, at time.Duration) sensor.Observation {
	o := syn(src, dst, sport, dport, at)
	o.Kind = "tcp_probe"
	return o
}

func rules(ds []Detection) []string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Rule)
	}
	return out
}

func TestExtScanFiresOnceAtThreshold(t *testing.T) {
	a := New(DefaultConfig())
	var got []Detection
	for p := range uint16(30) {
		got = append(got, a.Observe(syn("198.51.100.7", "192.0.2.1", 40000, 1000+p, time.Duration(p)*time.Second))...)
	}
	if len(got) != 1 || got[0].Rule != RuleExtScan {
		t.Fatalf("detections %v", rules(got))
	}
	d := got[0]
	if d.Count != 15 || len(d.Ports) != 15 || d.Ports[0] != 1000 || d.Ports[14] != 1014 || !d.Time.Equal(t0.Add(14*time.Second)) {
		t.Fatalf("detection %+v", d)
	}
}

func TestExtScanWindow(t *testing.T) {
	a := New(DefaultConfig())
	// 14 ports, then a pause longer than the window, then 14 more: no detection.
	for p := range uint16(14) {
		if ds := a.Observe(syn("198.51.100.7", "192.0.2.1", 1, 1000+p, 0)); len(ds) != 0 {
			t.Fatalf("early detection %v", rules(ds))
		}
	}
	for p := range uint16(14) {
		if ds := a.Observe(syn("198.51.100.7", "192.0.2.1", 1, 2000+p, 2*time.Minute)); len(ds) != 0 {
			t.Fatalf("detection across windows %v", rules(ds))
		}
	}
}

func TestExtScanFiresAgainAfterExpiry(t *testing.T) {
	a := New(DefaultConfig())
	scan := func(at time.Duration) int {
		n := 0
		for p := range uint16(15) {
			n += len(a.Observe(syn("198.51.100.7", "192.0.2.1", 1, 1000+p, at)))
		}
		return n
	}
	if scan(0) != 1 {
		t.Fatal("first scan not detected")
	}
	a.Prune(t0.Add(3 * time.Minute))
	if scan(3*time.Minute) != 1 {
		t.Fatal("second scan not detected after the window")
	}
}

func TestBruteForceAttempts(t *testing.T) {
	a := New(DefaultConfig())
	var got []Detection
	for i := range uint16(25) {
		got = append(got, a.Observe(syn("198.51.100.7", "192.0.2.1", 50000+i, 22, time.Duration(i)*time.Second))...)
	}
	if len(got) != 1 || got[0].Rule != RuleBruteForce || got[0].Count != 20 || got[0].DestinationPort != 22 ||
		got[0].Destination != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("detections %+v", got)
	}
}

func TestBruteForceRetransmitsDoNotCount(t *testing.T) {
	a := New(DefaultConfig())
	for range 40 { // the same SYN again: same source port
		if ds := a.Observe(syn("198.51.100.7", "192.0.2.1", 50000, 22, time.Second)); len(ds) != 0 {
			t.Fatalf("retransmits detected: %v", rules(ds))
		}
	}
}

func TestBruteForceAcrossHosts(t *testing.T) {
	a := New(DefaultConfig())
	var got []Detection
	for h := range 5 {
		dst := netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + h)}).String()
		got = append(got, a.Observe(syn("198.51.100.7", dst, 50000, 18180, 0))...)
	}
	if len(got) != 1 || got[0].Targets != 5 || got[0].Destination.IsValid() {
		t.Fatalf("detections %+v", got)
	}
}

func TestFeedMatch(t *testing.T) {
	a := New(DefaultConfig())
	o := syn("198.51.100.7", "192.0.2.1", 40000, 443, 0)
	o.Kind, o.Direction, o.FeedMask = "feed", "outbound", 1<<3
	got := a.Observe(o)
	if len(got) != 1 || got[0].Rule != RuleFeedMatch || got[0].FeedMask != 1<<3 || got[0].Direction != "outbound" {
		t.Fatalf("detections %+v", got)
	}
}

func TestDisabledDetectors(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ExtScan.Enabled, cfg.BruteForce.Enabled, cfg.FeedMatch.Enabled = false, false, false
	a := New(cfg)
	for p := range uint16(40) {
		o := syn("198.51.100.7", "192.0.2.1", 40000+p, 22+p%2, 0)
		o.FeedMask = 1
		if ds := a.Observe(o); len(ds) != 0 {
			t.Fatalf("detections with all detectors off: %v", rules(ds))
		}
	}
}

func TestStateIsBounded(t *testing.T) {
	a := New(DefaultConfig())
	for i := range MaxKeys + 100 {
		src := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String()
		a.Observe(syn(src, "192.0.2.1", 1, 22, 0))
	}
	if n := len(a.scan.entries); n > MaxKeys {
		t.Fatalf("%d scan keys, limit %d", n, MaxKeys)
	}
}

func udp(src, dst string, sport, dport uint16, at time.Duration) sensor.Observation {
	o := syn(src, dst, sport, dport, at)
	o.Kind, o.Transport = "udp_new", "udp"
	return o
}

// Replies from DNS, NTP, QUIC, and STUN servers to many ephemeral ports are
// not a scan; a UDP scan of service ports from a high port is.
func TestUDPRepliesAreNotScans(t *testing.T) {
	for _, sport := range []uint16{53, 123, 443, 3478, 19302} {
		a := New(DefaultConfig())
		for p := range uint16(40) {
			if got := a.Observe(udp("8.8.8.8", "192.0.2.1", sport, 40000+p, time.Duration(p)*time.Second)); len(got) != 0 {
				t.Fatalf("source port %d: detections %v", sport, rules(got))
			}
		}
	}
	a := New(DefaultConfig())
	var got []Detection
	for p := range uint16(20) {
		got = append(got, a.Observe(udp("198.51.100.7", "192.0.2.1", 51000, 1+p*7, time.Duration(p)*time.Second))...)
	}
	if len(got) != 1 || got[0].Rule != RuleExtScan {
		t.Fatalf("UDP scan of low ports: detections %v", rules(got))
	}
	// A scan of high ports from a high source port is still a scan.
	a = New(DefaultConfig())
	got = nil
	for p := range uint16(20) {
		got = append(got, a.Observe(udp("198.51.100.8", "192.0.2.1", 51000, 3000+p, time.Duration(p)*time.Second))...)
	}
	if len(got) != 1 {
		t.Fatalf("UDP scan of high ports: detections %v", rules(got))
	}
}

// A source that never pauses for 60 s keeps one key. It gets one detection
// at the threshold and a continuing detection every Refresh interval.
func TestContinuousScanRefreshes(t *testing.T) {
	a := New(DefaultConfig())
	var dets []Detection
	// One port every 2 s for 12 minutes, cycling through 30 ports.
	for i := range 360 {
		at := time.Duration(i) * 2 * time.Second
		dets = append(dets, a.Observe(syn("198.51.100.7", "192.0.2.1", 1, 1000+uint16(i%30), at))...)
	}
	var alerts, refreshes int
	for _, d := range dets {
		if d.Continuing {
			refreshes++
			if d.Count == 0 || len(d.Ports) == 0 {
				t.Fatalf("continuing detection without observations or ports: %+v", d)
			}
		} else {
			alerts++
		}
	}
	if alerts != 1 {
		t.Fatalf("alerts %d, want 1", alerts)
	}
	// 150 s apart over about 700 s: 4 refreshes.
	if refreshes < 4 || refreshes > 5 {
		t.Fatalf("continuing detections %d, want 4 or 5", refreshes)
	}
}

func TestRefreshOffWhenZero(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Refresh = 0
	a := New(cfg)
	for i := range 200 {
		for _, d := range a.Observe(syn("198.51.100.7", "192.0.2.1", 1, 1000+uint16(i%30), time.Duration(i)*2*time.Second)) {
			if d.Continuing {
				t.Fatal("continuing detection with refresh off")
			}
		}
	}
}

func TestProbesCountForExtScan(t *testing.T) {
	a := New(DefaultConfig())
	var got []Detection
	for p := range uint16(15) {
		got = append(got, a.Observe(probe("198.51.100.7", "192.0.2.1", 40000, 1000+p, time.Duration(p)*time.Second))...)
	}
	if len(got) != 1 || got[0].Rule != RuleExtScan || got[0].Count != 15 {
		t.Fatalf("detections %+v", got)
	}
}

func TestProbesDoNotCountForBruteForce(t *testing.T) {
	a := New(DefaultConfig())
	var got []Detection
	for i := range uint16(25) {
		got = append(got, a.Observe(probe("198.51.100.7", "192.0.2.1", 50000+i, 22, time.Duration(i)*time.Second))...)
	}
	if len(got) != 0 {
		t.Fatalf("detections %v", rules(got))
	}
}
