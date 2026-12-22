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
// Two variants use the same rule: the slow check counts the ports of one
// source over SlowWindow, and the subnet check counts the ports that two or
// more sources of one network probe on one destination in Window.
type ExtScanConfig struct {
	Enabled       bool
	DistinctPorts int
	Window        time.Duration
	// SlowPorts is the port count of the slow check. Zero turns it off.
	SlowPorts  int
	SlowWindow time.Duration
	// SubnetPorts is the port count of the subnet check. Zero turns it off.
	SubnetPorts int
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
		ExtScan: ExtScanConfig{
			Enabled: true, DistinctPorts: 15, Window: time.Minute,
			SlowPorts: 30, SlowWindow: 10 * time.Minute, SubnetPorts: 40,
		},
		BruteForce: BruteForceConfig{Enabled: true, Attempts: 20, DistinctHosts: 5, Window: time.Minute},
		FeedMatch:  FeedMatchConfig{Enabled: true},
		Refresh:    150 * time.Second,
	}
}

// MaxKeys bounds the state of each detector. The oldest key goes first.
const MaxKeys = 4096

// MaxValues is the largest threshold of the basic checks. A key keeps as many
// values as its threshold needs, so a larger threshold could never be reached
// in bounded memory.
const MaxValues = 256

// minValues is the least number of values for a key of the basic checks. It
// equals the port list of an alert.
const minValues = 32

// ext_scan variants.
const (
	VariantSlow   = "slow"
	VariantSubnet = "subnet"
)

// Bounds of the variant state. The slow check keeps SlowPorts values for
// each key. The subnet check keeps MaxVariantPorts (source, port) pairs for
// each key. With all keys full of IPv6 values, the two trackers use about
// 2.5 MB of heap at slow_ports 30 and 3.8 MB at 64 (measured on amd64).
const (
	slowMaxKeys     = 512
	subnetMaxKeys   = 128
	MaxVariantPorts = 64
)

// Network sizes of the subnet check.
const (
	subnetBits4 = 24
	subnetBits6 = 48
)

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
	// Variant is VariantSlow or VariantSubnet for an ext_scan variant, and
	// empty for the basic checks.
	Variant string
	// SourcePrefix is the source network of a subnet scan. Source is then
	// the member address of the last observation.
	SourcePrefix netip.Prefix
	// Sources is the number of distinct sources of a subnet scan.
	Sources int
	// ToolHint names the scan tool that the SYNs of an ext_scan key look
	// like ("nmap" or "masscan"). It is empty when no SYN matched or the
	// SYNs matched different tools.
	ToolHint string
}

// Analyzer runs the enabled detectors.
type Analyzer struct {
	cfg    Config
	scan   *tracker[scanKey, uint16]
	brute  *tracker[bruteKey, attempt]
	slow   *tracker[scanKey, uint16]    // nil when the slow check is off
	subnet *tracker[subnetKey, srcPort] // nil when the subnet check is off
}

type scanKey struct{ src, dst netip.Addr }

type subnetKey struct {
	pfx netip.Prefix
	dst netip.Addr
}

type srcPort struct {
	src  netip.Addr
	port uint16
}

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
	a := &Analyzer{
		cfg:   cfg,
		scan:  newTracker[scanKey, uint16](cfg.ExtScan.Window, MaxKeys, max(cfg.ExtScan.DistinctPorts, minValues)),
		brute: newTracker[bruteKey, attempt](cfg.BruteForce.Window, MaxKeys, max(cfg.BruteForce.Attempts, cfg.BruteForce.DistinctHosts, minValues)),
	}
	if cfg.ExtScan.SlowPorts > 0 {
		a.slow = newTracker[scanKey, uint16](cfg.ExtScan.SlowWindow, slowMaxKeys, cfg.ExtScan.SlowPorts)
	}
	if cfg.ExtScan.SubnetPorts > 0 {
		a.subnet = newTracker[subnetKey, srcPort](cfg.ExtScan.Window, subnetMaxKeys, MaxVariantPorts)
	}
	return a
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
		// The basic check runs first: the variants stay quiet for a source
		// that the basic check reports.
		if d, ok := a.extScan(o); ok {
			out = append(out, d)
		}
		if a.slow != nil {
			if d, ok := a.slowScan(o); ok {
				out = append(out, d)
			}
		}
		if a.subnet != nil {
			if d, ok := a.subnetScan(o); ok {
				out = append(out, d)
			}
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
	e.noteHint(toolHint(o))
	if e.fired {
		obs, ok := e.due(o.Time, a.cfg.Refresh)
		if !ok {
			return Detection{}, false
		}
		return Detection{
			Rule: RuleExtScan, Time: o.Time, Interface: o.Interface, Direction: o.Direction,
			Transport: o.Transport, Source: o.Source, Destination: o.Destination,
			Ports: sortedKeys(e), Count: obs, FeedMask: o.FeedMask, Continuing: true,
			ToolHint: e.toolHint(),
		}, true
	}
	n := e.count()
	if n < a.cfg.ExtScan.DistinctPorts {
		return Detection{}, false
	}
	e.fire(o.Time)
	return Detection{
		Rule: RuleExtScan, Time: o.Time, Interface: o.Interface, Direction: o.Direction,
		Transport: o.Transport, Source: o.Source, Destination: o.Destination,
		Ports: sortedKeys(e), Count: n, FeedMask: o.FeedMask, ToolHint: e.toolHint(),
	}, true
}

// basicFired reports whether the basic check reported src to dst and its key
// is still live.
func (a *Analyzer) basicFired(src, dst netip.Addr) bool {
	e := a.scan.entries[scanKey{src, dst}]
	return e != nil && e.fired
}

// slowScan finds one source that probes SlowPorts ports on one destination
// in SlowWindow, at a rate below the basic check.
func (a *Analyzer) slowScan(o sensor.Observation) (Detection, bool) {
	k := scanKey{o.Source, o.Destination}
	e := a.slow.add(k, o.DestinationPort, o.Time)
	e.noteHint(toolHint(o))
	if a.basicFired(o.Source, o.Destination) {
		// The basic check reports this pair. Start the slow refresh again
		// from now, so that it does not repeat the basic detections.
		e.fire(o.Time)
		return Detection{}, false
	}
	d := Detection{
		Rule: RuleExtScan, Time: o.Time, Interface: o.Interface, Direction: o.Direction,
		Transport: o.Transport, Source: o.Source, Destination: o.Destination,
		FeedMask: o.FeedMask, Variant: VariantSlow, ToolHint: e.toolHint(),
	}
	if e.fired {
		obs, ok := e.due(o.Time, a.cfg.Refresh)
		if !ok {
			return Detection{}, false
		}
		d.Ports, d.Count, d.Continuing = sortedKeys(e), obs, true
		return d, true
	}
	n := e.count()
	if n < a.cfg.ExtScan.SlowPorts {
		return Detection{}, false
	}
	e.fire(o.Time)
	d.Ports, d.Count = sortedKeys(e), n
	return d, true
}

// subnetScan finds two or more sources of one /24 (IPv4) or /48 (IPv6)
// network that together probe SubnetPorts ports on one destination in
// Window. Sources that the basic check reports do not count, so one loud
// scanner and a quiet neighbor do not give a second alert.
func (a *Analyzer) subnetScan(o sensor.Observation) (Detection, bool) {
	src := o.Source.Unmap()
	bits := subnetBits6
	if src.Is4() {
		bits = subnetBits4
	}
	pfx, err := src.Prefix(bits)
	if err != nil {
		return Detection{}, false
	}
	e := a.subnet.add(subnetKey{pfx, o.Destination}, srcPort{o.Source, o.DestinationPort}, o.Time)
	e.noteHint(toolHint(o))
	d := Detection{
		Rule: RuleExtScan, Time: o.Time, Interface: o.Interface, Direction: o.Direction,
		Transport: o.Transport, Source: o.Source, Destination: o.Destination,
		FeedMask: o.FeedMask, Variant: VariantSubnet, SourcePrefix: pfx, ToolHint: e.toolHint(),
	}
	if e.fired {
		obs, ok := e.due(o.Time, a.cfg.Refresh)
		if !ok {
			return Detection{}, false
		}
		ports, sources := a.subnetSpread(e, o.Destination, false)
		d.Ports, d.Sources, d.Count, d.Continuing = ports, sources, obs, true
		return d, true
	}
	// Each port needs one pair or more, so fewer pairs than SubnetPorts
	// cannot reach the count. This skips the spread for most observations.
	if e.count() < a.cfg.ExtScan.SubnetPorts {
		return Detection{}, false
	}
	ports, sources := a.subnetSpread(e, o.Destination, true)
	if len(ports) < a.cfg.ExtScan.SubnetPorts || sources < 2 {
		return Detection{}, false
	}
	e.fire(o.Time)
	d.Ports, d.Sources, d.Count = ports, sources, len(ports)
	return d, true
}

// subnetSpread returns the sorted distinct ports and the distinct sources
// of a subnet key. With quiet set, it skips the sources that the basic check
// reports for dst.
func (a *Analyzer) subnetSpread(e *entry[srcPort], dst netip.Addr, quiet bool) ([]uint16, int) {
	var ports []uint16
	var srcs []netip.Addr
	for _, s := range e.values {
		v := s.v
		if quiet && a.basicFired(v.src, dst) {
			continue
		}
		if !slices.Contains(ports, v.port) {
			ports = append(ports, v.port)
		}
		if !slices.Contains(srcs, v.src) {
			srcs = append(srcs, v.src)
		}
	}
	slices.Sort(ports)
	return ports, len(srcs)
}

func sortedKeys(e *entry[uint16]) []uint16 {
	ports := e.keys()
	slices.Sort(ports)
	return ports
}

func (a *Analyzer) bruteForce(o sensor.Observation) (Detection, bool) {
	k := bruteKey{o.Source, o.DestinationPort}
	e := a.brute.add(k, attempt{o.Destination, o.SourcePort}, o.Time)
	cfg := a.cfg.BruteForce
	hosts := map[netip.Addr]bool{}
	for _, s := range e.values {
		hosts[s.v.dst] = true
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
	if a.slow != nil {
		a.slow.prune(now)
	}
	if a.subnet != nil {
		a.subnet.prune(now)
	}
}

// Keys returns the number of tracked keys, for status.
func (a *Analyzer) Keys() int {
	n := len(a.scan.entries) + len(a.brute.entries)
	if a.slow != nil {
		n += len(a.slow.entries)
	}
	if a.subnet != nil {
		n += len(a.subnet.entries)
	}
	return n
}

// tracker keeps, for each key, the values seen in a sliding window. It keeps
// at most maxKeys keys and maxVals values for each key. A list in the order
// of the last observation gives the key to remove when the tracker is full,
// with no scan of all keys. Many new sources (a flood or a distributed scan)
// thus cost the same for each packet as one source.
type tracker[K comparable, V comparable] struct {
	window  time.Duration
	maxKeys int
	maxVals int
	base    time.Time // time of the first observation; seen.at counts from it
	entries map[K]*node[K, V]
	// head has the oldest last observation, tail the newest.
	head, tail *node[K, V]
}

// node is the list element of one key.
type node[K comparable, V comparable] struct {
	entry[V]
	key        K
	prev, next *node[K, V]
}

// seen is one value and the time of its last observation. A slice of seen uses
// much less memory than a map for the few values of one key.
type seen[V comparable] struct {
	v  V
	at time.Duration // from tracker.base
}

type entry[V comparable] struct {
	values   []seen[V]
	last     time.Time
	fired    bool      // the detection fired; it fires again after the key expires
	lastEmit time.Time // time of the last detection for this key
	obs      int       // observations since lastEmit
	hint     string    // tool hint of the first SYN that matched a tool
	mixed    bool      // SYNs of this key matched different tools
}

// noteHint records the tool hint of one observation. An empty hint (no
// match, or not a SYN) changes nothing.
func (e *entry[V]) noteHint(h string) {
	switch {
	case h == "" || h == e.hint:
	case e.hint == "":
		e.hint = h
	default:
		e.mixed = true
	}
}

// toolHint returns the tool hint of the key, or "" when its SYNs matched
// different tools.
func (e *entry[V]) toolHint() string {
	if e.mixed {
		return ""
	}
	return e.hint
}

func newTracker[K comparable, V comparable](window time.Duration, maxKeys, maxVals int) *tracker[K, V] {
	return &tracker[K, V]{window: window, maxKeys: maxKeys, maxVals: maxVals, entries: map[K]*node[K, V]{}}
}

func (t *tracker[K, V]) add(k K, v V, now time.Time) *entry[V] {
	if t.base.IsZero() {
		t.base = now
	}
	n := t.entries[k]
	if n == nil {
		if len(t.entries) >= t.maxKeys {
			t.evictOldest()
		}
		n = &node[K, V]{key: k}
		t.entries[k] = n
	} else {
		t.unlink(n)
	}
	t.pushBack(n)
	e := &n.entry
	at, known := now.Sub(t.base), false
	live := e.values[:0]
	for _, s := range e.values {
		if s.v == v {
			s.at, known = at, true
		}
		if at-s.at <= t.window {
			live = append(live, s)
		}
	}
	if !known && len(live) < t.maxVals {
		live = append(live, seen[V]{v, at})
	}
	e.values = live
	e.last = now
	e.obs++
	return e
}

func (e *entry[V]) count() int { return len(e.values) }

func (e *entry[V]) keys() []V {
	out := make([]V, 0, len(e.values))
	for _, s := range e.values {
		out = append(out, s.v)
	}
	return out
}

// prune removes the keys with no observation in the window. It checks each
// key, so an observation time that goes back does not keep an old key.
func (t *tracker[K, V]) prune(now time.Time) {
	for k, n := range t.entries {
		if now.Sub(n.last) > t.window {
			t.unlink(n)
			delete(t.entries, k)
		}
	}
}

// evictOldest removes the key with the oldest observation.
func (t *tracker[K, V]) evictOldest() {
	if n := t.head; n != nil {
		t.unlink(n)
		delete(t.entries, n.key)
	}
}

func (t *tracker[K, V]) unlink(n *node[K, V]) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		t.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		t.tail = n.prev
	}
	n.prev, n.next = nil, nil
}

func (t *tracker[K, V]) pushBack(n *node[K, V]) {
	n.prev = t.tail
	if t.tail != nil {
		t.tail.next = n
	} else {
		t.head = n
	}
	t.tail = n
}
