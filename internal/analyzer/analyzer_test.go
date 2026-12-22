// SPDX-License-Identifier: GPL-2.0

package analyzer

import (
	"net/netip"
	"slices"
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
	// Count basic detections only. The slow check still holds the source
	// at 3 minutes and reports it as continuing (TestSlowScanAfterBasicScan).
	scan := func(at time.Duration) int {
		n := 0
		for p := range uint16(15) {
			for _, d := range a.Observe(syn("198.51.100.7", "192.0.2.1", 1, 1000+p, at)) {
				if d.Variant == "" {
					n++
				}
			}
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

func variants(ds []Detection) []string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Rule+"/"+d.Variant)
	}
	return out
}

// One port every 5 s stays below the basic check (15 ports in 60 s). The
// slow check reports it at the 30th port.
func TestSlowScanFiresAtThreshold(t *testing.T) {
	a := New(DefaultConfig())
	var got []Detection
	for p := range uint16(40) {
		got = append(got, a.Observe(syn("198.51.100.7", "192.0.2.1", 1, 1000+p, time.Duration(p)*5*time.Second))...)
	}
	if len(got) != 1 || got[0].Variant != VariantSlow || got[0].Continuing {
		t.Fatalf("detections %v", variants(got))
	}
	d := got[0]
	if d.Rule != RuleExtScan || d.Count != 30 || len(d.Ports) != 30 || d.Ports[0] != 1000 || !d.Time.Equal(t0.Add(145*time.Second)) {
		t.Fatalf("detection %+v", d)
	}
}

func TestSlowScanBelowThresholdOrOff(t *testing.T) {
	run := func(cfg Config, ports uint16) []Detection {
		a := New(cfg)
		var got []Detection
		for p := range ports {
			got = append(got, a.Observe(syn("198.51.100.7", "192.0.2.1", 1, 1000+p, time.Duration(p)*5*time.Second))...)
		}
		return got
	}
	if got := run(DefaultConfig(), 29); len(got) != 0 {
		t.Fatalf("29 ports: %v", variants(got))
	}
	off := DefaultConfig()
	off.ExtScan.SlowPorts = 0
	if got := run(off, 40); len(got) != 0 {
		t.Fatalf("slow check off: %v", variants(got))
	}
}

// A fast scan gets the basic detection only. The slow check stays quiet
// while the basic key lives.
func TestSlowScanQuietDuringBasicScan(t *testing.T) {
	a := New(DefaultConfig())
	var got []Detection
	for p := range uint16(40) {
		got = append(got, a.Observe(syn("198.51.100.7", "192.0.2.1", 1, 1000+p, time.Duration(p)*25*time.Millisecond))...)
	}
	if len(got) != 1 || got[0].Variant != "" {
		t.Fatalf("detections %v", variants(got))
	}
}

// A fast scan that slows down after the basic key expires gets continuing
// slow detections, one each Refresh interval.
func TestSlowScanAfterBasicScan(t *testing.T) {
	a := New(DefaultConfig())
	var got []Detection
	for p := range uint16(20) {
		got = append(got, a.Observe(syn("198.51.100.7", "192.0.2.1", 1, 1000+p, 0))...)
	}
	a.Prune(t0.Add(2 * time.Minute))
	// One port every 90 s: the basic key expires between probes.
	for i := range 8 {
		at := 2*time.Minute + time.Duration(i)*90*time.Second
		got = append(got, a.Observe(syn("198.51.100.7", "192.0.2.1", 1, 2000+uint16(i), at))...)
	}
	var basic, slow int
	for _, d := range got {
		switch {
		case d.Variant == "" && !d.Continuing:
			basic++
		case d.Variant == VariantSlow && d.Continuing:
			slow++
		default:
			t.Fatalf("unexpected detection %+v", d)
		}
	}
	// Probes at 120 s to 750 s, refresh 150 s after the last emit.
	if basic != 1 || slow < 3 || slow > 5 {
		t.Fatalf("basic %d, continuing slow %d", basic, slow)
	}
}

// Ten sources of one /24 probe 10 ports each, 100 ms apart. No source
// reaches the basic count. The subnet check reports the network once.
func TestSubnetScanFires(t *testing.T) {
	a := New(DefaultConfig())
	var got []Detection
	at := time.Duration(0)
	for s := range 10 {
		src := netip.AddrFrom4([4]byte{198, 19, 10, byte(s + 1)}).String()
		for p := range uint16(10) {
			got = append(got, a.Observe(syn(src, "192.0.2.1", 1, 1+uint16(s)*10+p, at))...)
			at += 100 * time.Millisecond
		}
	}
	if len(got) != 1 || got[0].Variant != VariantSubnet {
		t.Fatalf("detections %v", variants(got))
	}
	d := got[0]
	if d.SourcePrefix != netip.MustParsePrefix("198.19.10.0/24") || d.Sources < 2 || d.Count != 40 || len(d.Ports) != 40 {
		t.Fatalf("detection %+v", d)
	}
}

func TestSubnetScanNeedsTwoQuietSourcesInOneNetwork(t *testing.T) {
	cases := []struct {
		name string
		obs  func(a *Analyzer) []Detection
		want []string
	}{
		{"one source", func(a *Analyzer) []Detection {
			var got []Detection
			for p := range uint16(40) {
				got = append(got, a.Observe(syn("198.19.10.1", "192.0.2.1", 1, 1+p, time.Duration(p)*time.Second))...)
			}
			return got
		}, []string{"ext_scan/"}},
		{"loud source and a quiet neighbor", func(a *Analyzer) []Detection {
			var got []Detection
			for p := range uint16(40) {
				got = append(got, a.Observe(syn("198.19.10.1", "192.0.2.1", 1, 1+p, 0))...)
			}
			got = append(got, a.Observe(syn("198.19.10.2", "192.0.2.1", 1, 100, time.Second))...)
			return got
		}, []string{"ext_scan/"}},
		{"two networks", func(a *Analyzer) []Detection {
			var got []Detection
			for p := range uint16(14) {
				got = append(got, a.Observe(syn("198.19.10.1", "192.0.2.1", 1, 1+p, 0))...)
				got = append(got, a.Observe(syn("198.19.11.1", "192.0.2.1", 1, 21+p, 0))...)
			}
			return got
		}, nil},
		{"two sources cannot reach the count", func(a *Analyzer) []Detection {
			var got []Detection
			for p := range uint16(14) {
				got = append(got, a.Observe(syn("198.19.10.1", "192.0.2.1", 1, 1+p, 0))...)
				got = append(got, a.Observe(syn("198.19.10.2", "192.0.2.1", 1, 21+p, 0))...)
			}
			return got
		}, nil},
		{"three game servers, 13 NAT ports each", func(a *Analyzer) []Detection {
			var got []Detection
			for i := range 390 {
				srv := netip.AddrFrom4([4]byte{198, 19, 20, byte(11 + i%3)}).String()
				got = append(got, a.Observe(udp(srv, "198.18.10.1", 27015, 40000+uint16(i%39), time.Duration(i)*100*time.Millisecond))...)
			}
			return got
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := variants(c.obs(New(DefaultConfig())))
			if !slices.Equal(got, c.want) {
				t.Fatalf("detections %v, want %v", got, c.want)
			}
		})
	}
}

func TestSubnetScanPrefixIPv6(t *testing.T) {
	a := New(DefaultConfig())
	var got []Detection
	for p := range uint16(14) {
		got = append(got, a.Observe(syn("2001:db8:1:1::1", "2001:db8:ff::1", 1, 1+p, 0))...)
		got = append(got, a.Observe(syn("2001:db8:1:2::1", "2001:db8:ff::1", 1, 21+p, 0))...)
		got = append(got, a.Observe(syn("2001:db8:1:3::1", "2001:db8:ff::1", 1, 41+p, 0))...)
	}
	if len(got) != 1 || got[0].SourcePrefix != netip.MustParsePrefix("2001:db8:1::/48") || got[0].Sources != 3 {
		t.Fatalf("detections %+v", got)
	}
}

func TestVariantStateIsBounded(t *testing.T) {
	a := New(DefaultConfig())
	for i := range 2000 {
		src := netip.AddrFrom4([4]byte{203, byte(i >> 8), byte(i), 1}).String()
		for p := range uint16(MaxVariantPorts + 10) {
			a.Observe(syn(src, "192.0.2.1", 1, 1000+p, time.Duration(i)*time.Millisecond))
		}
	}
	if n := len(a.slow.entries); n > slowMaxKeys {
		t.Fatalf("%d slow keys, limit %d", n, slowMaxKeys)
	}
	if n := len(a.subnet.entries); n > subnetMaxKeys {
		t.Fatalf("%d subnet keys, limit %d", n, subnetMaxKeys)
	}
	if n := len(a.brute.entries); n > MaxKeys {
		t.Fatalf("%d brute_force keys, limit %d", n, MaxKeys)
	}
	for _, e := range a.slow.entries {
		if e.count() > DefaultConfig().ExtScan.SlowPorts {
			t.Fatalf("slow key holds %d ports", e.count())
		}
	}
	for _, e := range a.subnet.entries {
		if e.count() > MaxVariantPorts {
			t.Fatalf("subnet key holds %d pairs", e.count())
		}
	}
}

// A full tracker removes the key with the oldest observation. A key that
// gets a new observation moves to the end.
func TestTrackerEvictsLeastRecentKey(t *testing.T) {
	tr := newTracker[int, int](time.Hour, 3, 4)
	tr.add(1, 0, t0)
	tr.add(2, 0, t0.Add(time.Second))
	tr.add(3, 0, t0.Add(2*time.Second))
	tr.add(1, 1, t0.Add(3*time.Second)) // 1 is now the newest
	tr.add(4, 0, t0.Add(4*time.Second)) // removes 2
	tr.add(5, 0, t0.Add(5*time.Second)) // removes 3
	for _, k := range []int{2, 3} {
		if tr.entries[k] != nil {
			t.Fatalf("key %d kept", k)
		}
	}
	for _, k := range []int{1, 4, 5} {
		if tr.entries[k] == nil {
			t.Fatalf("key %d removed", k)
		}
	}
	tr.prune(t0.Add(time.Hour + 4*time.Second + time.Millisecond)) // 1 and 4 expire
	if len(tr.entries) != 1 || tr.head != tr.entries[5] || tr.tail != tr.entries[5] {
		t.Fatalf("after prune: %d keys, head %v", len(tr.entries), tr.head)
	}
	tr.add(6, 0, t0.Add(2*time.Hour))
	tr.add(7, 0, t0.Add(2*time.Hour))
	tr.add(8, 0, t0.Add(2*time.Hour)) // removes 5
	if tr.entries[5] != nil || len(tr.entries) != 3 {
		t.Fatalf("keys after refill: %d", len(tr.entries))
	}
}

// BenchmarkObserveNewSources sends one SYN from each of many sources, so
// each tracker stays full and removes a key for each packet.
func BenchmarkObserveNewSources(b *testing.B) {
	a := New(DefaultConfig())
	obs := make([]sensor.Observation, 1<<16)
	for i := range obs {
		obs[i] = syn(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String(), "192.0.2.1", 1, uint16(i), time.Duration(i)*time.Microsecond)
	}
	b.ResetTimer()
	for i := range b.N {
		a.Observe(obs[i%len(obs)])
	}
}

func shaped(o sensor.Observation, win uint16, hlen, opt0 uint8) sensor.Observation {
	o.TCPWindow, o.TCPHeaderLen, o.TCPOpt0 = win, hlen, opt0
	return o
}

func TestToolHint(t *testing.T) {
	base := syn("198.51.100.7", "192.0.2.1", 40000, 22, 0)
	cases := []struct {
		name string
		o    sensor.Observation
		want string
	}{
		{"nmap -sS", shaped(base, 1024, 24, 2), "nmap"},
		{"masscan", shaped(base, 1024, 20, 0), "masscan"},
		{"Linux connect()", shaped(base, 64240, 40, 2), ""},
		{"Windows", shaped(base, 64240, 32, 2), ""},
		{"masscan master", shaped(base, 1025, 24, 2), ""},
		{"zmap 4 windows preset", shaped(base, 65535, 32, 2), ""},
		{"no header read", base, ""},
		{"FIN probe with nmap fields", shaped(probe("198.51.100.7", "192.0.2.1", 40000, 22, 0), 1024, 20, 0), ""},
	}
	for _, c := range cases {
		if got := toolHint(c.o); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestScanDetectionCarriesToolHint(t *testing.T) {
	scan := func(shape func(p uint16) (uint16, uint8, uint8)) Detection {
		a := New(DefaultConfig())
		for p := range uint16(20) {
			w, h, o := shape(p)
			for _, d := range a.Observe(shaped(syn("198.51.100.7", "192.0.2.1", 40000, 1000+p, 0), w, h, o)) {
				if d.Variant == "" {
					return d
				}
			}
		}
		t.Fatal("no detection")
		return Detection{}
	}
	if d := scan(func(uint16) (uint16, uint8, uint8) { return 1024, 20, 0 }); d.ToolHint != "masscan" {
		t.Fatalf("masscan scan: hint %q", d.ToolHint)
	}
	mixed := func(p uint16) (uint16, uint8, uint8) {
		if p%2 == 0 {
			return 1024, 20, 0
		}
		return 1024, 24, 2
	}
	if d := scan(mixed); d.ToolHint != "" {
		t.Fatalf("mixed scan: hint %q", d.ToolHint)
	}
	// SYNs without a match do not clear a hint.
	partial := func(p uint16) (uint16, uint8, uint8) {
		if p == 0 {
			return 1024, 24, 2
		}
		return 0, 0, 0
	}
	if d := scan(partial); d.ToolHint != "nmap" {
		t.Fatalf("partial scan: hint %q", d.ToolHint)
	}
}
