// SPDX-License-Identifier: GPL-2.0

// Package sensor is the eBPF Source: it attaches the TCX program to the WAN
// devices, keeps the attachments current, and reads the ring buffer.
package sensor

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/ecan0/serpent-wrt/internal/bpf"
	"github.com/ecan0/serpent-wrt/internal/netdev"
)

// Observation is one record from the kernel program.
type Observation struct {
	Time      time.Time `json:"time"`
	Interface string    `json:"interface"`
	Kind      string    `json:"kind"`      // "tcp_syn", "udp_new", "tcp_probe", or "feed"
	Direction string    `json:"direction"` // "inbound" or "outbound"
	Transport string    `json:"transport"` // "tcp", "udp", "icmp", "ipv6-icmp", or the protocol number
	TCPFlags  uint8     `json:"tcp_flags,omitempty"`
	// TCPWindow, TCPHeaderLen (bytes), and TCPOpt0 (first option kind of a
	// SYN) are 0 when the kernel did not read a full TCP header.
	TCPWindow       uint16     `json:"tcp_window,omitempty"`
	TCPHeaderLen    uint8      `json:"tcp_header_len,omitempty"`
	TCPOpt0         uint8      `json:"tcp_opt0,omitempty"`
	Source          netip.Addr `json:"source"`
	SourcePort      uint16     `json:"source_port"`
	Destination     netip.Addr `json:"destination"`
	DestinationPort uint16     `json:"destination_port"`
	// FeedMask has bit n set when the source (inbound) or the destination
	// (outbound) is in feed n.
	FeedMask uint32 `json:"feed_mask,omitempty"`
}

// DeviceState is the attach state of one device.
type DeviceState struct {
	Name    string `json:"name"`
	Role    string `json:"role"` // "wan" or "lan"
	Ifindex int    `json:"ifindex,omitempty"`
	// L3 is set only while the device is attached: true for a raw IP device
	// (PPPoE, WireGuard), false for Ethernet. Nil when detached.
	L3       *bool  `json:"l3,omitempty"`
	Attached bool   `json:"attached"`
	Error    string `json:"error,omitempty"`
}

// Health is a snapshot of the sensor state.
type Health struct {
	Devices    []DeviceState `json:"devices"`
	IdleReason string        `json:"idle_reason,omitempty"`
	Counters   bpf.Counters  `json:"counters"`
	EventsRead uint64        `json:"events_read"`
	LastEvent  *time.Time    `json:"last_event,omitempty"`
}

// Target is a device to attach to.
type Target struct {
	Name string
	LAN  bool // LAN devices report outbound feed matches only
}

// Resolve returns the devices to attach to.
type Resolve func(ctx context.Context) ([]Target, error)

// ReconcileInterval is the longest time between two device checks.
const ReconcileInterval = 30 * time.Second

type attachment struct {
	state DeviceState
	link  link.Link
}

// Sensor owns the TCX links and the ring buffer reader.
type Sensor struct {
	objs        *bpf.Objects
	resolve     Resolve
	log         *slog.Logger
	sysClassNet string

	reload     chan struct{}
	mu         sync.Mutex
	devices    map[string]*attachment
	idle       string
	eventsRead atomic.Uint64
	lastEvent  atomic.Int64 // unix nanoseconds
}

// New makes a Sensor for loaded objects.
func New(objs *bpf.Objects, resolve Resolve, log *slog.Logger) *Sensor {
	return &Sensor{
		objs:        objs,
		resolve:     resolve,
		log:         log,
		sysClassNet: netdev.SysClassNet,
		reload:      make(chan struct{}, 1),
		devices:     map[string]*attachment{},
	}
}

// Reload asks Run to resolve the devices again.
func (s *Sensor) Reload() {
	select {
	case s.reload <- struct{}{}:
	default:
	}
}

// Run attaches, reads events until ctx ends, then detaches.
func (s *Sensor) Run(ctx context.Context, emit func(Observation)) error {
	rd, err := ringbuf.NewReader(s.objs.Events())
	if err != nil {
		return fmt.Errorf("ring buffer: %w", err)
	}
	diagRd, err := ringbuf.NewReader(s.objs.Diag())
	if err != nil {
		rd.Close()
		return fmt.Errorf("parse diagnostic ring buffer: %w", err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.read(rd, emit)
	}()
	go func() {
		defer wg.Done()
		s.readDiag(diagRd)
	}()

	links, err := watchLinks(ctx)
	if err != nil {
		s.log.Warn("link events not available; using the periodic check only", "err", err)
	}
	s.reconcile(ctx)
	tick := time.NewTicker(ReconcileInterval)
	defer tick.Stop()
	var debounce <-chan time.Time
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-s.reload:
			s.reconcile(ctx)
		case <-tick.C:
			s.reconcile(ctx)
		case <-links:
			// A device can appear in several steps. Wait for it to settle.
			debounce = time.After(500 * time.Millisecond)
		case <-debounce:
			debounce = nil
			s.reconcile(ctx)
		}
	}
	s.detachAll()
	rd.Close()
	diagRd.Close()
	wg.Wait()
	return nil
}

// Health returns the current state.
func (s *Sensor) Health() Health {
	h := Health{EventsRead: s.eventsRead.Load()}
	s.mu.Lock()
	h.IdleReason = s.idle
	for _, a := range s.devices {
		h.Devices = append(h.Devices, a.state)
	}
	s.mu.Unlock()
	slices.SortFunc(h.Devices, func(a, b DeviceState) int { return cmp.Compare(a.Name, b.Name) })
	if ns := s.lastEvent.Load(); ns != 0 {
		t := time.Unix(0, ns)
		h.LastEvent = &t
	}
	c, err := s.objs.Counters()
	if err != nil {
		s.log.Warn("read counters", "err", err)
	}
	h.Counters = c
	return h
}

// reconcile makes the attachments match the resolved devices.
func (s *Sensor) reconcile(ctx context.Context) {
	targets, err := s.resolve(ctx)
	if ctx.Err() != nil {
		return // shutting down; the partial result is not useful
	}
	if err != nil {
		s.log.Warn("resolve devices", "err", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	wan := 0
	for _, t := range targets {
		if !t.LAN {
			wan++
		}
	}
	if wan == 0 {
		s.idle = "no WAN device found"
		if err != nil {
			s.idle += ": " + err.Error()
		}
	} else {
		s.idle = ""
	}

	want := map[string]bool{}
	for _, t := range targets {
		want[t.Name] = true
		s.ensure(t)
	}
	for name, a := range s.devices {
		if !want[name] {
			s.detach(a)
			delete(s.devices, name)
			s.log.Info("detached", "device", name, "reason", "no longer a WAN or LAN device")
		}
	}
}

// ensure attaches t, or attaches it again when its ifindex or role changed
// (a device such as pppoe-wan is created again on each reconnect).
func (s *Sensor) ensure(t Target) {
	role := "wan"
	if t.LAN {
		role = "lan"
	}
	a := s.devices[t.Name]
	if a == nil {
		a = &attachment{state: DeviceState{Name: t.Name, Role: role}}
		s.devices[t.Name] = a
	}
	ifc, err := net.InterfaceByName(t.Name)
	if err != nil {
		if a.state.Attached {
			s.log.Warn("device gone", "device", t.Name)
		}
		s.detach(a)
		a.state.Role = role
		a.state.Error = "device not found"
		return
	}
	if a.state.Attached && a.state.Ifindex == ifc.Index && a.state.Role == role {
		return
	}
	s.detach(a)
	a.state.Role = role

	l3, err := netdev.IsL3(s.sysClassNet, t.Name)
	if err != nil {
		a.state.Error = err.Error()
		return
	}
	if err := s.objs.SetInterface(uint32(ifc.Index), l3, t.LAN); err != nil {
		a.state.Error = err.Error()
		return
	}
	l, err := link.AttachTCX(link.TCXOptions{
		Interface: ifc.Index,
		Program:   s.objs.Program(),
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		a.state.Error = fmt.Sprintf("attach: %v", err)
		s.log.Error("attach failed", "device", t.Name, "err", err)
		return
	}
	a.link = l
	a.state = DeviceState{Name: t.Name, Role: role, Ifindex: ifc.Index, L3: &l3, Attached: true}
	s.log.Info("attached", "device", t.Name, "role", role, "ifindex", ifc.Index, "l3", l3)
}

func (s *Sensor) detach(a *attachment) {
	if a.link != nil {
		// The link can already be gone with its device.
		_ = a.link.Close()
		a.link = nil
	}
	if a.state.Ifindex != 0 {
		_ = s.objs.RemoveInterface(uint32(a.state.Ifindex))
	}
	a.state = DeviceState{Name: a.state.Name}
}

func (s *Sensor) detachAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.devices {
		s.detach(a)
	}
}

// siteNames maps the parse site counter index to its check, for the log.
var siteNames = map[uint32]string{
	bpf.CounterParseETH:  "ethernet",
	bpf.CounterParseVLAN: "vlan",
	bpf.CounterParseIP4:  "ipv4",
	bpf.CounterParseIP6:  "ipv6",
	bpf.CounterParseEXT:  "ipv6_ext",
	bpf.CounterParseFRAG: "ipv6_frag",
	bpf.CounterParseTCP:  "tcp",
	bpf.CounterParseUDP:  "udp",
}

// readDiag logs each parse error sample with the leading frame bytes in hex.
func (s *Sensor) readDiag(rd *ringbuf.Reader) {
	for {
		rec, err := rd.Read()
		if err != nil {
			if !errors.Is(err, ringbuf.ErrClosed) {
				s.log.Error("parse sample read", "err", err)
			}
			return
		}
		var d bpf.ParseDiag
		if _, err := binary.Decode(rec.RawSample, binary.NativeEndian, &d); err != nil {
			s.log.Warn("decode parse sample", "err", err)
			continue
		}
		s.log.Warn("parse sample",
			"site", siteNames[d.Site],
			"ifindex", d.Ifindex,
			"pkt_len", d.PktLen,
			"len", d.Len,
			"hex", hex.EncodeToString(d.Data[:d.Len]))
	}
}

func (s *Sensor) read(rd *ringbuf.Reader, emit func(Observation)) {
	names := map[uint32]string{}
	for {
		rec, err := rd.Read()
		if err != nil {
			if !errors.Is(err, ringbuf.ErrClosed) {
				s.log.Error("ring buffer read", "err", err)
			}
			return
		}
		var ev bpf.Event
		if _, err := binary.Decode(rec.RawSample, binary.NativeEndian, &ev); err != nil {
			s.log.Warn("decode event", "err", err)
			continue
		}
		o := Decode(ev, monotonicNow(), time.Now())
		if name, ok := names[ev.Ifindex]; ok {
			o.Interface = name
		} else if ifc, err := net.InterfaceByIndex(int(ev.Ifindex)); err == nil {
			names[ev.Ifindex] = ifc.Name
			o.Interface = ifc.Name
		}
		s.eventsRead.Add(1)
		s.lastEvent.Store(o.Time.UnixNano())
		emit(o)
	}
}

// Decode converts a kernel record. monoNow is CLOCK_MONOTONIC (the clock of
// bpf_ktime_get_ns) read at wallNow.
func Decode(ev bpf.Event, monoNow time.Duration, wallNow time.Time) Observation {
	o := Observation{
		Time:            wallNow.Add(time.Duration(ev.TsNs) - monoNow),
		TCPFlags:        ev.TcpFlags,
		TCPWindow:       ev.TcpWindow,
		TCPHeaderLen:    ev.TcpHlen,
		TCPOpt0:         ev.TcpOpt0,
		SourcePort:      ev.Sport,
		DestinationPort: ev.Dport,
		FeedMask:        ev.FeedMask,
		Direction:       "inbound",
		Transport:       transport(ev.Proto),
	}
	if ev.Direction == bpf.DirOutbound {
		o.Direction = "outbound"
	}
	switch ev.Kind {
	case bpf.KindTCPSyn:
		o.Kind = "tcp_syn"
	case bpf.KindUDPNew:
		o.Kind = "udp_new"
	case bpf.KindTCPProbe:
		o.Kind = "tcp_probe"
	case bpf.KindFeed:
		o.Kind = "feed"
	default:
		o.Kind = fmt.Sprintf("unknown_%d", ev.Kind)
	}
	if ev.Family == 4 {
		o.Source = netip.AddrFrom4([4]byte(ev.Saddr[:4]))
		o.Destination = netip.AddrFrom4([4]byte(ev.Daddr[:4]))
	} else {
		o.Source = netip.AddrFrom16(ev.Saddr)
		o.Destination = netip.AddrFrom16(ev.Daddr)
	}
	return o
}

func transport(proto uint8) string {
	switch proto {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "ipv6-icmp"
	}
	return strconv.Itoa(int(proto))
}

func monotonicNow() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}
