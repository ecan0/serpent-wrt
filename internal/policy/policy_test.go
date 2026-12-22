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

// A source that keeps scanning gets one alert, then one summary per window.
// A continuing detection that arrives after a window ended starts the next
// window without an alert.
func TestContinuousSourceAlertsOnceThenSummaries(t *testing.T) {
	p := newPolicy(DefaultConfig())
	var alerts, summaries []event.Event
	collect := func(evs []event.Event) {
		for _, e := range evs {
			if strings.HasPrefix(e.Message, "summary:") {
				summaries = append(summaries, e)
			} else {
				alerts = append(alerts, e)
			}
		}
	}
	feed := func(at time.Duration, continuing bool) {
		d := scan("198.51.100.7", at, 22)
		d.Continuing = continuing
		collect(p.Handle(d))
	}
	feed(0, false)
	feed(150*time.Second, true)
	feed(300*time.Second, true) // window 1 ends: its summary comes out, no new alert
	feed(450*time.Second, true)
	feed(600*time.Second, true) // window 2 ends
	collect(p.Flush(t0.Add(900 * time.Second)))
	if len(alerts) != 1 {
		t.Fatalf("alerts %d, want 1", len(alerts))
	}
	if len(summaries) != 2 {
		t.Fatalf("summaries %d, want 2", len(summaries))
	}
	if !strings.Contains(summaries[0].Message, "still active") {
		t.Fatalf("message %q", summaries[0].Message)
	}
	// After a quiet gap the same source alerts again.
	feed(2000*time.Second, false)
	if len(alerts) != 2 {
		t.Fatalf("no alert after the quiet gap: %d", len(alerts))
	}
}

func brute(src string, at time.Duration, port uint16, targets int) analyzer.Detection {
	return analyzer.Detection{
		Rule: analyzer.RuleBruteForce, Time: t0.Add(at), Direction: "inbound", Transport: "tcp",
		Source: netip.MustParseAddr(src), DestinationPort: port, Targets: targets, Count: targets,
	}
}

// A sweep of many ports across five addresses fires brute_force for each port.
// The source must get one alert, and one summary that lists the ports.
func TestBruteForceSweepAlertsOncePerSource(t *testing.T) {
	p := newPolicy(DefaultConfig())
	alerts := 0
	for i := range 300 {
		alerts += len(p.Handle(brute("198.51.100.7", time.Duration(i)*100*time.Millisecond, uint16(1+i), 5)))
	}
	if alerts != 1 {
		t.Fatalf("got %d alerts for one sweep, want 1", alerts)
	}
	evs := p.Flush(t0.Add(6 * time.Minute))
	if len(evs) != 1 || evs[0].Serpent.Count != 299 || len(evs[0].Serpent.Ports) != maxSummaryPorts {
		t.Fatalf("summary %+v", evs)
	}
	// A second source still gets its own alert.
	if evs := p.Handle(brute("198.51.100.8", 7*time.Minute, 22, 5)); len(evs) != 1 {
		t.Fatalf("second source: %d events", len(evs))
	}
}

// Close is the flush at stop. It ends young windows too, and each summary has
// the stop time, not a time in the future.
func TestCloseStampsSummariesWithTheStopTime(t *testing.T) {
	p := newPolicy(DefaultConfig())
	p.Handle(scan("198.51.100.7", 0, 1, 2))
	p.Handle(scan("198.51.100.7", 10*time.Second, 3))
	p.Handle(scan("198.51.100.9", 20*time.Second, 4)) // one detection: no summary
	stop := t0.Add(30 * time.Second)
	evs := p.Close(stop)
	if len(evs) != 1 || !evs[0].Timestamp.Equal(stop) || evs[0].Serpent.Count != 1 {
		t.Fatalf("close %+v", evs)
	}
	if p.Open() != 0 {
		t.Fatalf("%d windows open after close", p.Open())
	}
}

func subnet(member string, at time.Duration, sources int, ports ...uint16) analyzer.Detection {
	d := scan(member, at, ports...)
	d.Variant = analyzer.VariantSubnet
	d.SourcePrefix = netip.MustParsePrefix("198.19.10.0/24")
	d.Sources = sources
	return d
}

// A subnet scan alerts once for its network. A basic scan from a member
// address has its own key.
func TestSubnetScanAlertsOncePerNetwork(t *testing.T) {
	p := newPolicy(DefaultConfig())
	evs := p.Handle(subnet("198.19.10.4", 0, 4, 1, 2, 3))
	if len(evs) != 1 {
		t.Fatalf("got %d events", len(evs))
	}
	e := evs[0]
	if e.Serpent.Variant != "subnet" || e.Serpent.SourcePrefix != "198.19.10.0/24" || e.Serpent.Sources != 4 ||
		e.Message != "subnet scan: 4 sources in 198.19.10.0/24 probed 3 ports on 192.0.2.1" {
		t.Fatalf("event %+v %q", e.Serpent, e.Message)
	}
	if evs := p.Handle(subnet("198.19.10.9", time.Minute, 6, 4, 5, 6)); len(evs) != 0 {
		t.Fatalf("second subnet detection gave %d events", len(evs))
	}
	if evs := p.Handle(scan("198.19.10.4", 2*time.Minute, 7, 8)); len(evs) != 1 || evs[0].Serpent.Variant != "" {
		t.Fatalf("basic scan from a member: %+v", evs)
	}
	sums := p.Flush(t0.Add(10 * time.Minute))
	if len(sums) != 1 || sums[0].Serpent.Sources != 6 || sums[0].Serpent.SourcePrefix != "198.19.10.0/24" ||
		!strings.Contains(sums[0].Message, "from 198.19.10.0/24 ") {
		t.Fatalf("summaries %+v", sums)
	}
}

// A slow scan folds into the window of a basic scan from the same source.
func TestSlowScanSharesTheSourceWindow(t *testing.T) {
	p := newPolicy(DefaultConfig())
	d := scan("198.51.100.7", 0, 1, 2, 3)
	d.Variant = analyzer.VariantSlow
	evs := p.Handle(d)
	if len(evs) != 1 || evs[0].Serpent.Variant != "slow" || evs[0].Message != "slow scan: 198.51.100.7 probed 3 ports on 192.0.2.1" {
		t.Fatalf("events %+v", evs)
	}
	if evs := p.Handle(scan("198.51.100.7", time.Minute, 4, 5)); len(evs) != 0 {
		t.Fatalf("basic scan in the slow window gave %d events", len(evs))
	}
}

func TestToolHintInAlert(t *testing.T) {
	p := newPolicy(DefaultConfig())
	d := scan("198.51.100.7", 0, 22, 23, 80)
	d.ToolHint = "masscan"
	evs := p.Handle(d)
	if len(evs) != 1 || evs[0].Serpent.ToolHint != "masscan" ||
		evs[0].Message != "198.51.100.7 probed 3 ports on 192.0.2.1 (looks like masscan)" {
		t.Fatalf("events %+v", evs)
	}
	p.Handle(scan("198.51.100.7", time.Minute, 81))
	sums := p.Flush(t0.Add(10 * time.Minute))
	if len(sums) != 1 || sums[0].Serpent.ToolHint != "masscan" {
		t.Fatalf("summaries %+v", sums)
	}
}
