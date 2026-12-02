// SPDX-License-Identifier: GPL-2.0

// Package sensor is the eBPF Source: it attaches the TCX program to the WAN
// devices, keeps the attachments current, and reads the ring buffer.
package sensor

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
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

// Observation is one new inbound attempt seen by the kernel program.
type Observation struct {
	Time            time.Time  `json:"time"`
	Interface       string     `json:"interface"`
	Kind            string     `json:"kind"` // "tcp_syn" or "udp_new"
	Source          netip.Addr `json:"source"`
	SourcePort      uint16     `json:"source_port"`
	Destination     netip.Addr `json:"destination"`
	DestinationPort uint16     `json:"destination_port"`
}

// DeviceState is the attach state of one device.
type DeviceState struct {
	Name     string `json:"name"`
	Ifindex  int    `json:"ifindex,omitempty"`
	L3       bool   `json:"l3"`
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

// Resolve returns the names of the devices to attach to.
type Resolve func(ctx context.Context) ([]string, error)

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
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.read(rd, emit)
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
	names, err := s.resolve(ctx)
	if err != nil {
		s.log.Warn("resolve devices", "err", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(names) == 0 {
		s.idle = "no WAN device found"
		if err != nil {
			s.idle += ": " + err.Error()
		}
	} else {
		s.idle = ""
	}

	want := map[string]bool{}
	for _, name := range names {
		want[name] = true
		s.ensure(name)
	}
	for name, a := range s.devices {
		if !want[name] {
			s.detach(a)
			delete(s.devices, name)
			s.log.Info("detached", "device", name, "reason", "no longer a WAN device")
		}
	}
}

// ensure attaches name, or attaches it again when its ifindex changed (a
// device such as pppoe-wan is created again on each reconnect).
func (s *Sensor) ensure(name string) {
	a := s.devices[name]
	if a == nil {
		a = &attachment{state: DeviceState{Name: name}}
		s.devices[name] = a
	}
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		if a.state.Attached {
			s.log.Warn("device gone", "device", name)
		}
		s.detach(a)
		a.state.Error = "device not found"
		return
	}
	if a.state.Attached && a.state.Ifindex == ifc.Index {
		return
	}
	s.detach(a)

	l3, err := netdev.IsL3(s.sysClassNet, name)
	if err != nil {
		a.state.Error = err.Error()
		return
	}
	if err := s.objs.SetInterface(uint32(ifc.Index), l3); err != nil {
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
		s.log.Error("attach failed", "device", name, "err", err)
		return
	}
	a.link = l
	a.state = DeviceState{Name: name, Ifindex: ifc.Index, L3: l3, Attached: true}
	s.log.Info("attached", "device", name, "ifindex", ifc.Index, "l3", l3)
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
		SourcePort:      ev.Sport,
		DestinationPort: ev.Dport,
	}
	switch ev.Kind {
	case bpf.KindTCPSyn:
		o.Kind = "tcp_syn"
	case bpf.KindUDPNew:
		o.Kind = "udp_new"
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

func monotonicNow() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}
