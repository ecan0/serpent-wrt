// SPDX-License-Identifier: GPL-2.0

package bpf

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
)

// Event is one ring buffer record. Layout matches struct event in bpf/serpent.h.
type Event = serpentEvent

// ParseDiag is one parse error sample. Layout matches struct parse_diag in bpf/serpent.h.
type ParseDiag = serpentParseDiag

// Event kinds (enum event_kind).
const (
	KindTCPSyn   uint8 = 1
	KindUDPNew   uint8 = 2
	KindFeed     uint8 = 3
	KindTCPProbe uint8 = 4
)

// Directions (enum direction).
const (
	DirInbound  uint8 = 0
	DirOutbound uint8 = 1
)

// Interface flags (enum iface_flag).
const (
	flagL3  uint32 = 1
	flagLAN uint32 = 2
)

// MaxFeeds is the number of feeds that fit in the feed bit mask.
const MaxFeeds = 32

// Counter indexes (enum counter).
const (
	CounterPackets = iota
	CounterIPv4
	CounterIPv6
	CounterOther
	CounterFragments
	CounterParseErrors
	CounterEvents
	CounterRingbufDrops
	CounterRateLimited
	CounterGlobalCapped
	CounterFeedHits
	CounterParseETH
	CounterParseVLAN
	CounterParseIP4
	CounterParseIP6
	CounterParseEXT
	CounterParseFRAG
	CounterParseTCP
	CounterParseUDP
	CounterDiagSent
	counterMax
)

// Counters holds the per-CPU counters summed over all CPUs.
type Counters struct {
	Packets      uint64 `json:"packets"`
	IPv4         uint64 `json:"ipv4"`
	IPv6         uint64 `json:"ipv6"`
	Other        uint64 `json:"other"`
	Fragments    uint64 `json:"fragments"`
	ParseErrors  uint64 `json:"parse_errors"`
	Events       uint64 `json:"events"`
	RingbufDrops uint64 `json:"ringbuf_drops"`
	RateLimited  uint64 `json:"rate_limited"`
	GlobalCapped uint64 `json:"global_capped"`
	FeedHits     uint64 `json:"feed_hits"`
	// ParseSites splits ParseErrors by the check that failed. The fields sum to ParseErrors.
	ParseSites ParseSites `json:"parse_sites"`
}

// ParseSites counts parse errors by the header check that failed.
type ParseSites struct {
	Ethernet uint64 `json:"ethernet"`
	VLAN     uint64 `json:"vlan"`
	IPv4     uint64 `json:"ipv4"`
	IPv6     uint64 `json:"ipv6"`
	Ext      uint64 `json:"ipv6_ext"`
	Fragment uint64 `json:"ipv6_frag"`
	TCP      uint64 `json:"tcp"`
	UDP      uint64 `json:"udp"`
}

// Params are the load-time settings of the program.
type Params struct {
	RatePerSource   uint64        // events per second for each source
	BurstPerSource  uint64        // bucket size for each source
	GlobalPerSecond uint64        // events per second for each CPU
	RepeatWindow    time.Duration // a UDP tuple or a feed tuple is reported once per window
	FeedV4Max       uint32        // capacity of the IPv4 feed trie
	FeedV6Max       uint32        // capacity of the IPv6 feed trie
}

// DefaultParams returns the defaults of the UCI configuration.
func DefaultParams() Params {
	return Params{
		RatePerSource:   50,
		BurstPerSource:  100,
		GlobalPerSecond: 5000,
		RepeatWindow:    time.Minute,
		FeedV4Max:       262144,
		FeedV6Max:       65536,
	}
}

// Objects is the loaded program and its maps.
type Objects struct {
	objs serpentObjects
	feed map[netip.Prefix]uint32 // copy of the feed tries, to compute changes
}

// Load verifies and loads the program with p.
func Load(p Params) (*Objects, error) {
	if p.RatePerSource == 0 || p.BurstPerSource == 0 || p.GlobalPerSecond == 0 || p.RepeatWindow <= 0 ||
		p.FeedV4Max == 0 || p.FeedV6Max == 0 {
		return nil, errors.New("bpf: all params must be positive")
	}
	spec, err := loadSerpent()
	if err != nil {
		return nil, fmt.Errorf("bpf: spec: %w", err)
	}
	vars := map[string]uint64{
		"rate_per_src":   p.RatePerSource,
		"burst_per_src":  p.BurstPerSource,
		"global_per_sec": p.GlobalPerSecond,
		"seen_window_ns": uint64(p.RepeatWindow.Nanoseconds()),
	}
	for name, v := range vars {
		if err := spec.Variables[name].Set(v); err != nil {
			return nil, fmt.Errorf("bpf: set %s: %w", name, err)
		}
	}
	spec.Maps["feed_v4"].MaxEntries = p.FeedV4Max
	spec.Maps["feed_v6"].MaxEntries = p.FeedV6Max
	o := &Objects{feed: map[netip.Prefix]uint32{}}
	if err := spec.LoadAndAssign(&o.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("bpf: load: %+v", ve)
		}
		return nil, fmt.Errorf("bpf: load: %w", err)
	}
	return o, nil
}

// Program returns the TCX ingress program.
func (o *Objects) Program() *ebpf.Program { return o.objs.SerpentIngress }

// Events returns the ring buffer map.
func (o *Objects) Events() *ebpf.Map { return o.objs.Events }

// Diag returns the ring buffer of parse error samples.
func (o *Objects) Diag() *ebpf.Map { return o.objs.Diag }

// SetInterface records the device type of ifindex: l3 when it has no
// Ethernet header, lan when it is a LAN device (outbound feed matches only).
func (o *Objects) SetInterface(ifindex uint32, l3, lan bool) error {
	var flags uint32
	if l3 {
		flags |= flagL3
	}
	if lan {
		flags |= flagLAN
	}
	return o.objs.IfaceCfg.Put(ifindex, flags)
}

// RemoveInterface forgets ifindex.
func (o *Objects) RemoveInterface(ifindex uint32) error {
	err := o.objs.IfaceCfg.Delete(ifindex)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// SyncFeeds makes the feed tries hold exactly want (prefix -> feed bit mask).
// It adds and changes entries first and removes old entries last, so a
// prefix that stays in a feed is never missing during the update.
func (o *Objects) SyncFeeds(want map[netip.Prefix]uint32) (added, removed int, err error) {
	for p, mask := range want {
		if cur, ok := o.feed[p]; ok && cur == mask {
			continue
		}
		if err := o.putPrefix(p, mask); err != nil {
			return added, removed, fmt.Errorf("bpf: feed %s: %w", p, err)
		}
		o.feed[p] = mask
		added++
	}
	for p := range o.feed {
		if _, ok := want[p]; ok {
			continue
		}
		if err := o.deletePrefix(p); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return added, removed, fmt.Errorf("bpf: feed %s: %w", p, err)
		}
		delete(o.feed, p)
		removed++
	}
	return added, removed, nil
}

func (o *Objects) putPrefix(p netip.Prefix, mask uint32) error {
	if p.Addr().Is4() {
		return o.objs.FeedV4.Put(v4Key(p), mask)
	}
	return o.objs.FeedV6.Put(v6Key(p), mask)
}

func (o *Objects) deletePrefix(p netip.Prefix) error {
	if p.Addr().Is4() {
		return o.objs.FeedV4.Delete(v4Key(p))
	}
	return o.objs.FeedV6.Delete(v6Key(p))
}

func v4Key(p netip.Prefix) serpentLpmV4Key {
	return serpentLpmV4Key{Prefixlen: uint32(p.Bits()), Addr: p.Masked().Addr().As4()}
}

func v6Key(p netip.Prefix) serpentLpmV6Key {
	return serpentLpmV6Key{Prefixlen: uint32(p.Bits()), Addr: p.Masked().Addr().As16()}
}

// Counters reads and sums the per-CPU counters.
func (o *Objects) Counters() (Counters, error) {
	var sums [counterMax]uint64
	for i := range sums {
		var vals []uint64
		if err := o.objs.Counters.Lookup(uint32(i), &vals); err != nil {
			return Counters{}, fmt.Errorf("bpf: counter %d: %w", i, err)
		}
		for _, v := range vals {
			sums[i] += v
		}
	}
	return Counters{
		Packets:      sums[CounterPackets],
		IPv4:         sums[CounterIPv4],
		IPv6:         sums[CounterIPv6],
		Other:        sums[CounterOther],
		Fragments:    sums[CounterFragments],
		ParseErrors:  sums[CounterParseErrors],
		Events:       sums[CounterEvents],
		RingbufDrops: sums[CounterRingbufDrops],
		RateLimited:  sums[CounterRateLimited],
		GlobalCapped: sums[CounterGlobalCapped],
		FeedHits:     sums[CounterFeedHits],
		ParseSites: ParseSites{
			Ethernet: sums[CounterParseETH],
			VLAN:     sums[CounterParseVLAN],
			IPv4:     sums[CounterParseIP4],
			IPv6:     sums[CounterParseIP6],
			Ext:      sums[CounterParseEXT],
			Fragment: sums[CounterParseFRAG],
			TCP:      sums[CounterParseTCP],
			UDP:      sums[CounterParseUDP],
		},
	}, nil
}

// Close releases the program and maps.
func (o *Objects) Close() error { return o.objs.Close() }
