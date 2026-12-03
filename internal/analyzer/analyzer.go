// SPDX-License-Identifier: GPL-2.0

// Package analyzer turns observations into detections. It is a pure function
// of the observations and its own state: it needs no kernel, bpffs, or
// network, and it is not safe for concurrent use.
package analyzer

import (
	"net/netip"
	"slices"
	"time"

	"github.com/ecan0/serpent-wrt/internal/sensor"
)

// Rule names.
const (
	RuleExtScan    = "ext_scan"
	RuleBruteForce = "brute_force"
	RuleFeedMatch  = "feed_match"
)

// Config holds the detector settings.
type Config struct {
	ExtScan    ExtScanConfig
	BruteForce BruteForceConfig
	FeedMatch  FeedMatchConfig
}

// ExtScanConfig: one source probes many ports on one inbound destination.
type ExtScanConfig struct {
	Enabled       bool
	DistinctPorts int
	Window        time.Duration
}

// BruteForceConfig: one source opens many connections to one port, or
// tries the same port on many destinations.
type BruteForceConfig struct {
	Enabled       bool
	Attempts      int // distinct (destination, source port) pairs
	DistinctHosts int
	Window        time.Duration
}

// FeedMatchConfig: traffic from or to a feed entry.
type FeedMatchConfig struct {
	Enabled bool
}

// DefaultConfig returns the defaults of the UCI configuration.
func DefaultConfig() Config {
	return Config{
		ExtScan:    ExtScanConfig{Enabled: true, DistinctPorts: 15, Window: time.Minute},
		BruteForce: BruteForceConfig{Enabled: true, Attempts: 20, DistinctHosts: 5, Window: time.Minute},
		FeedMatch:  FeedMatchConfig{Enabled: true},
	}
}

// MaxKeys bounds the state of each detector. The oldest key goes first.
const MaxKeys = 4096

// maxValues bounds the values kept for one key.
const maxValues = 256

// Detection is one detector result.
type Detection struct {
	Rule            string
	Time            time.Time
	Interface       string
	Direction       string // "inbound" or "outbound"
	Transport       string
	Source          netip.Addr
	Destination     netip.Addr // zero for brute force across hosts
	DestinationPort uint16     // zero for a port scan
	Ports           []uint16   // distinct destination ports (ext_scan), sorted
	Targets         int        // distinct destinations (brute_force)
	Count           int        // distinct ports, attempts, or 1 for a feed match
	FeedMask        uint32
}

// Analyzer runs the enabled detectors.
type Analyzer struct {
	cfg   Config
	scan  *tracker[scanKey, uint16]
	brute *tracker[bruteKey, attempt]
}

type scanKey struct{ src, dst netip.Addr }

type bruteKey struct {
	src  netip.Addr
	port uint16
}

type attempt struct {
	dst   netip.Addr
	sport uint16
}

// New returns an Analyzer for cfg.
func New(cfg Config) *Analyzer {
	return &Analyzer{
		cfg:   cfg,
		scan:  newTracker[scanKey, uint16](cfg.ExtScan.Window),
		brute: newTracker[bruteKey, attempt](cfg.BruteForce.Window),
	}
}

// Observe returns the detections that o completes.
func (a *Analyzer) Observe(o sensor.Observation) []Detection {
	var out []Detection
	if o.FeedMask != 0 && a.cfg.FeedMatch.Enabled {
		out = append(out, Detection{
			Rule: RuleFeedMatch, Time: o.Time, Interface: o.Interface, Direction: o.Direction,
			Transport: o.Transport, Source: o.Source, Destination: o.Destination,
			DestinationPort: o.DestinationPort, Count: 1, FeedMask: o.FeedMask,
		})
	}
	if o.Direction != "inbound" || (o.Kind != "tcp_syn" && o.Kind != "udp_new") {
		return out
	}
	if o.Kind == "udp_new" && udpReply(o.SourcePort, o.DestinationPort) {
		return out
	}
	if a.cfg.ExtScan.Enabled {
		if d, ok := a.extScan(o); ok {
			out = append(out, d)
		}
	}
	if a.cfg.BruteForce.Enabled && o.Kind == "tcp_syn" {
		if d, ok := a.bruteForce(o); ok {
			out = append(out, d)
		}
	}
	return out
}

// udpServicePorts are UDP source ports of services above 1023 whose replies
// reach many local ports: STUN/TURN, IPsec NAT-T, mDNS, and Google STUN.
var udpServicePorts = map[uint16]bool{3478: true, 4500: true, 5349: true, 5353: true, 19302: true}

// udpReply reports whether a UDP packet looks like a reply: it comes from a
// service port and goes to an ephemeral port. The sensor sees packets before
// conntrack, so replies to DNS, NTP, and QUIC from one server to many
// local or NAT ports would otherwise look like a UDP port scan. A scan that
// sends from port 53 to high ports is missed; a scan of service ports is not.
func udpReply(sport, dport uint16) bool {
	return dport >= 1024 && (sport < 1024 || udpServicePorts[sport])
}

func (a *Analyzer) extScan(o sensor.Observation) (Detection, bool) {
	k := scanKey{o.Source, o.Destination}
	e := a.scan.add(k, o.DestinationPort, o.Time)
	n := e.count()
	if e.fired || n < a.cfg.ExtScan.DistinctPorts {
		return Detection{}, false
	}
	e.fired = true
	ports := e.keys()
	slices.Sort(ports)
	return Detection{
		Rule: RuleExtScan, Time: o.Time, Interface: o.Interface, Direction: o.Direction,
		Transport: o.Transport, Source: o.Source, Destination: o.Destination,
		Ports: ports, Count: n, FeedMask: o.FeedMask,
	}, true
}

func (a *Analyzer) bruteForce(o sensor.Observation) (Detection, bool) {
	k := bruteKey{o.Source, o.DestinationPort}
	e := a.brute.add(k, attempt{o.Destination, o.SourcePort}, o.Time)
	attempts := e.count()
	hosts := map[netip.Addr]bool{}
	for v := range e.values {
		hosts[v.dst] = true
	}
	cfg := a.cfg.BruteForce
	if e.fired || (attempts < cfg.Attempts && len(hosts) < cfg.DistinctHosts) {
		return Detection{}, false
	}
	e.fired = true
	d := Detection{
		Rule: RuleBruteForce, Time: o.Time, Interface: o.Interface, Direction: o.Direction,
		Transport: o.Transport, Source: o.Source, DestinationPort: o.DestinationPort,
		Targets: len(hosts), Count: attempts, FeedMask: o.FeedMask,
	}
	if len(hosts) == 1 {
		d.Destination = o.Destination
	}
	return d, true
}

// Prune removes state older than the detector windows.
func (a *Analyzer) Prune(now time.Time) {
	a.scan.prune(now)
	a.brute.prune(now)
}

// Keys returns the number of tracked keys, for status.
func (a *Analyzer) Keys() int { return len(a.scan.entries) + len(a.brute.entries) }

// tracker keeps, for each key, the values seen in a sliding window.
type tracker[K comparable, V comparable] struct {
	window  time.Duration
	entries map[K]*entry[V]
}

type entry[V comparable] struct {
	values map[V]time.Time
	last   time.Time
	fired  bool // the detection fired; it fires again after the key expires
}

func newTracker[K comparable, V comparable](window time.Duration) *tracker[K, V] {
	return &tracker[K, V]{window: window, entries: map[K]*entry[V]{}}
}

func (t *tracker[K, V]) add(k K, v V, now time.Time) *entry[V] {
	e := t.entries[k]
	if e == nil {
		if len(t.entries) >= MaxKeys {
			t.evictOldest()
		}
		e = &entry[V]{values: map[V]time.Time{}}
		t.entries[k] = e
	}
	for old, seen := range e.values {
		if now.Sub(seen) > t.window {
			delete(e.values, old)
		}
	}
	if _, ok := e.values[v]; ok || len(e.values) < maxValues {
		e.values[v] = now
	}
	e.last = now
	return e
}

func (e *entry[V]) count() int { return len(e.values) }

func (e *entry[V]) keys() []V {
	out := make([]V, 0, len(e.values))
	for v := range e.values {
		out = append(out, v)
	}
	return out
}

func (t *tracker[K, V]) prune(now time.Time) {
	for k, e := range t.entries {
		if now.Sub(e.last) > t.window {
			delete(t.entries, k)
		}
	}
}

func (t *tracker[K, V]) evictOldest() {
	var (
		oldest K
		at     time.Time
		found  bool
	)
	for k, e := range t.entries {
		if !found || e.last.Before(at) {
			oldest, at, found = k, e.last, true
		}
	}
	if found {
		delete(t.entries, oldest)
	}
}
