// SPDX-License-Identifier: GPL-2.0

package policy

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ecan0/serpent-wrt/internal/analyzer"
	"github.com/ecan0/serpent-wrt/internal/event"
)

var t0 = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func feeds(mask uint32) []string {
	var out []string
	for i, n := range []string{"spamhaus_drop", "feodo"} {
		if mask&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

func newPolicy(cfg Config) *Policy { return New(cfg, event.NewObserver("test", "router"), feeds) }

func scan(src string, at time.Duration, ports ...uint16) analyzer.Detection {
	return analyzer.Detection{
		Rule: analyzer.RuleExtScan, Time: t0.Add(at), Direction: "inbound", Transport: "tcp",
		Source: netip.MustParseAddr(src), Destination: netip.MustParseAddr("192.0.2.1"),
		Ports: ports, Count: len(ports),
	}
}

func TestFirstDetectionAlertsAtOnce(t *testing.T) {
	p := newPolicy(DefaultConfig())
	evs := p.Handle(scan("198.51.100.7", 0, 22, 23, 80))
	if len(evs) != 1 {
		t.Fatalf("got %d events", len(evs))
	}
	e := evs[0]
	if e.Event.Kind != event.KindAlert || e.Event.Action != "ext_scan" || e.Event.Severity != 3 ||
		e.Source.IP.String() != "198.51.100.7" || e.Serpent.Observations != 3 || e.Serpent.Count != 0 || len(e.Serpent.Ports) != 3 ||
		e.Threat.Technique.ID[0] != "T1595" || e.Observer.Hostname != "router" {
		t.Fatalf("event %+v", e)
	}
}

func TestLaterDetectionsFoldIntoOneSummary(t *testing.T) {
	p := newPolicy(DefaultConfig())
	p.Handle(scan("198.51.100.7", 0, 1, 2))
	for i := range 4 {
		if evs := p.Handle(scan("198.51.100.7", time.Duration(i+1)*time.Minute, uint16(100+i))); len(evs) != 0 {
			t.Fatal("second detection in the window made an alert")
		}
	}
	if evs := p.Flush(t0.Add(4 * time.Minute)); len(evs) != 0 {
		t.Fatal("summary before the window ended")
	}
	evs := p.Flush(t0.Add(5 * time.Minute))
	if len(evs) != 1 {
		t.Fatalf("got %d summaries", len(evs))
	}
	s := evs[0]
	if s.Serpent.Observations != 6 || s.Serpent.Count != 4 || len(s.Serpent.Ports) != 6 || s.Event.Start == nil || !s.Event.End.Equal(t0.Add(4*time.Minute)) ||
		!strings.Contains(s.Message, "4 more ext_scan") {
		t.Fatalf("summary %+v / %q", s.Serpent, s.Message)
	}
	if p.Open() != 0 {
		t.Fatal("window still open")
	}
	// A new window alerts again.
	if evs := p.Handle(scan("198.51.100.7", 6*time.Minute, 9)); len(evs) != 1 {
		t.Fatal("no alert in the new window")
	}
}

func TestNoSummaryWithoutLaterDetections(t *testing.T) {
	p := newPolicy(DefaultConfig())
	p.Handle(scan("198.51.100.7", 0, 1))
	if evs := p.Flush(t0.Add(time.Hour)); len(evs) != 0 {
		t.Fatalf("summary for a single detection: %+v", evs)
	}
}

func TestSuppressListAndLocalAddresses(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Suppress = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	p := newPolicy(cfg)
	p.SetLocalAddrs([]netip.Addr{netip.MustParseAddr("203.0.113.1")})
	if evs := p.Handle(scan("198.51.100.7", 0, 1)); len(evs) != 0 {
		t.Fatal("suppressed source made an event")
	}
	if evs := p.Handle(scan("203.0.113.1", 0, 1)); len(evs) != 0 {
		t.Fatal("router address made an event")
	}
	if evs := p.Handle(scan("203.0.113.9", 0, 1)); len(evs) != 1 {
		t.Fatal("other source made no event")
	}
	if p.Suppressed != 2 {
		t.Fatalf("suppressed %d", p.Suppressed)
	}
}

func TestFeedMatchOutbound(t *testing.T) {
	p := newPolicy(DefaultConfig())
	d := analyzer.Detection{
		Rule: analyzer.RuleFeedMatch, Time: t0, Direction: "outbound", Transport: "tcp",
		Source: netip.MustParseAddr("192.168.1.10"), Destination: netip.MustParseAddr("203.0.113.5"),
		DestinationPort: 443, Count: 1, FeedMask: 0b11,
	}
	evs := p.Handle(d)
	if len(evs) != 1 {
		t.Fatalf("got %d events", len(evs))
	}
	e := evs[0]
	if e.Event.Severity != 7 || e.Threat.Indicator.IP.String() != "203.0.113.5" ||
		e.Threat.Indicator.Provider != "spamhaus_drop,feodo" || e.Threat.Technique.ID[0] != "T1071" ||
		e.Destination.Port != 443 {
		t.Fatalf("event %+v %+v", e, e.Threat.Indicator)
	}
	// Another LAN host to the same address is a new key.
	d.Source = netip.MustParseAddr("192.168.1.11")
	if evs := p.Handle(d); len(evs) != 1 {
		t.Fatal("second LAN host made no alert")
	}
}

func TestBoundedWindows(t *testing.T) {
	p := newPolicy(DefaultConfig())
	for i := range maxKeys + 50 {
		src := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String()
		p.Handle(scan(src, time.Duration(i)*time.Millisecond, 1))
	}
	if p.Open() > maxKeys {
		t.Fatalf("%d open windows, limit %d", p.Open(), maxKeys)
	}
}
