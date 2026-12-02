// SPDX-License-Identifier: GPL-2.0

package bpf

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
)

// Event is one ring buffer record. Layout matches struct event in bpf/serpent.h.
type Event = serpentEvent

// Event kinds (enum event_kind).
const (
	KindTCPSyn uint8 = 1
	KindUDPNew uint8 = 2
)

// Interface flags (enum iface_flag).
const flagL3 uint32 = 1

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
}

// Params are the load-time settings of the program.
type Params struct {
	RatePerSource   uint64        // events per second for each source
	BurstPerSource  uint64        // bucket size for each source
	GlobalPerSecond uint64        // events per second for each CPU
	UDPWindow       time.Duration // a UDP (source, port) tuple is reported once per window
}

// DefaultParams returns the defaults of the UCI configuration.
func DefaultParams() Params {
	return Params{RatePerSource: 50, BurstPerSource: 100, GlobalPerSecond: 5000, UDPWindow: time.Minute}
}

// Objects is the loaded program and its maps.
type Objects struct {
	objs serpentObjects
}

// Load verifies and loads the program with p.
func Load(p Params) (*Objects, error) {
	if p.RatePerSource == 0 || p.BurstPerSource == 0 || p.GlobalPerSecond == 0 || p.UDPWindow <= 0 {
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
		"udp_window_ns":  uint64(p.UDPWindow.Nanoseconds()),
	}
	for name, v := range vars {
		if err := spec.Variables[name].Set(v); err != nil {
			return nil, fmt.Errorf("bpf: set %s: %w", name, err)
		}
	}
	o := &Objects{}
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

// SetInterface records whether ifindex has no Ethernet header (l3).
func (o *Objects) SetInterface(ifindex uint32, l3 bool) error {
	var flags uint32
	if l3 {
		flags = flagL3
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
	}, nil
}

// Close releases the program and maps.
func (o *Objects) Close() error { return o.objs.Close() }
