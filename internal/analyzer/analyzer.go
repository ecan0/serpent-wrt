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
	// Refresh is the interval of continuing detections for a source that
	// stays active after its first detection. Zero turns them off. The
	// daemon sets it to half the summary window.
	Refresh time.Duration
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
		Refresh:    150 * time.Second,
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
	// Continuing is set for a refresh of a source that is still active.
	// Count is then the observations since the previous detection.
	Continuing bool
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
	// Inbound SYNs, new UDP tuples, and TCP probes count for ext_scan.
	if o.Direction != "inbound" || (o.Kind != "tcp_syn" && o.Kind != "udp_new" && o.Kind != "tcp_probe") {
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
	// Only SYNs count as brute force attempts. A probe is not a logon attempt.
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
// local or NAT ports would otherwise look like a UDP port scan. The check
// exempts every source port below 1024, not only those services, so a UDP
// scan from such a port to high ports is missed. A scan from any other
// source port is reported, and so is any scan of ports below 1024.
func udpReply(sport, dport uint16) bool {
	return dport >= 1024 && (sport < 1024 || udpServicePorts[sport])
}

func (a *Analyzer) extScan(o sensor.Observation) (Detection, bool) {
	k := scanKey{o.Source, o.Destination}
	e := a.scan.add(k, o.DestinationPort, o.Time)
	if e.fired {
		obs, ok := e.due(o.Time, a.cfg.Refresh)
		if !ok {
			return Detection{}, false
		}
		ports := e.keys()
		slices.Sort(ports)
		return Detection{
			Rule: RuleExtScan, Time: o.Time, Interface: o.Interface, Direction: o.Direction,
			Transport: o.Transport, Source: o.Source, Destination: o.Destination,
			Ports: ports, Count: obs, FeedMask: o.FeedMask, Continuing: true,
		}, true
	}
	n := e.count()
	if n < a.cfg.ExtScan.DistinctPorts {
		return Detection{}, false
	}
	e.fire(o.Time)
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
	cfg := a.cfg.BruteForce
	hosts := map[netip.Addr]bool{}
	for v := range e.values {
		hosts[v.dst] = true
	}
	if e.fired {
		obs, ok := e.due(o.Time, a.cfg.Refresh)
		if !ok {
			return Detection{}, false
		}
		d := Detection{
			Rule: RuleBruteForce, Time: o.Time, Interface: o.Interface, Direction: o.Direction,
			Transport: o.Transport, Source: o.Source, DestinationPort: o.DestinationPort,
			Targets: len(hosts), Count: obs, FeedMask: o.FeedMask, Continuing: true,
		}
		if len(hosts) == 1 {
			d.Destination = o.Destination
		}
		return d, true
	}
	attempts := e.count()
	if attempts < cfg.Attempts && len(hosts) < cfg.DistinctHosts {
		return Detection{}, false
	}
	e.fire(o.Time)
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

// fire marks the key as detected at now. Continuing detections start from
// now.
func (e *entry[V]) fire(now time.Time) {
	e.fired = true
	e.lastEmit = now
	e.obs = 0
}

// due reports whether a continuing detection is due. When it is, it returns
// the observations since the last detection and resets the count.
func (e *entry[V]) due(now time.Time, every time.Duration) (int, bool) {
	if every <= 0 || now.Sub(e.lastEmit) < every {
		return 0, false
	}
	obs := e.obs
	e.obs = 0
	e.lastEmit = now
	return obs, true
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
	values   map[V]time.Time
	last     time.Time
	fired    bool      // the detection fired; it fires again after the key expires
	lastEmit time.Time // time of the last detection for this key
	obs      int       // observations since lastEmit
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
	e.obs++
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
