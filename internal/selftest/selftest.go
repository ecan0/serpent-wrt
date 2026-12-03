// SPDX-License-Identifier: GPL-2.0

// Package selftest proves on a router that the kernel program and the
// detection pipeline work. It loads the program, runs crafted packets through
// BPF_PROG_TEST_RUN, and checks the alerts that the detectors and the policy
// make. It never attaches the program and sends no network traffic.
package selftest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/ecan0/serpent-wrt/internal/analyzer"
	"github.com/ecan0/serpent-wrt/internal/bpf"
	"github.com/ecan0/serpent-wrt/internal/event"
	"github.com/ecan0/serpent-wrt/internal/policy"
	"github.com/ecan0/serpent-wrt/internal/sensor"
)

// Status values. They match the doctor command.
const (
	OK   = "ok"
	Fail = "fail"
)

// Result is the outcome of one check.
type Result struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

const (
	tcxNext = -1 // TCX_NEXT as returned in the 32-bit retval

	// testPrefix is the feed entry that the test packets match.
	testPrefix = "203.0.113.0/24"
	testBit    = 1
	testMask   = 1 << testBit
	feedName   = "selftest"

	// quiet is how long the ring buffer may stay empty before reading ends.
	// BPF_PROG_TEST_RUN returns after the records are in the buffer, so this
	// only has to outwait the reader.
	quiet = 200 * time.Millisecond
)

// Failed reports whether any result failed.
func Failed(rs []Result) bool {
	for _, r := range rs {
		if r.Status == Fail {
			return true
		}
	}
	return false
}

// Run runs every check and returns one result per check. It stops early when
// a step that the later checks need fails, and returns that failure.
func Run(ctx context.Context) []Result {
	if os.Geteuid() != 0 {
		return []Result{failure("privileges", errors.New("run as root: loading the program needs CAP_BPF and CAP_NET_ADMIN"))}
	}
	var rs []Result

	objs, err := bpf.Load(bpf.DefaultParams())
	if err != nil {
		return append(rs, failure("load", err))
	}
	defer objs.Close()
	rd, err := ringbuf.NewReader(objs.Events())
	if err != nil {
		return append(rs, failure("load", err))
	}
	defer rd.Close()
	rs = append(rs, Result{Name: "load", Status: OK, Detail: "program and maps loaded, not attached"})

	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return append(rs, failure("test_run", err))
	}
	ifindex := uint32(lo.Index)

	if _, _, err := objs.SyncFeeds(map[netip.Prefix]uint32{netip.MustParsePrefix(testPrefix): testMask}); err != nil {
		return append(rs, failure("feed", err))
	}
	rs = append(rs, Result{Name: "feed", Status: OK, Detail: fmt.Sprintf("%s in feed bit %d", testPrefix, testBit)})

	sent, err := sendPackets(objs, ifindex)
	if err != nil {
		return append(rs, failure("test_run", err))
	}
	rs = append(rs, Result{Name: "test_run", Status: OK, Detail: fmt.Sprintf("%d packets, all returned TCX_NEXT", sent)})

	raw, err := readEvents(ctx, rd)
	if err != nil {
		return append(rs, failure("events", err))
	}
	mono, err := monotonic()
	if err != nil {
		return append(rs, failure("events", err))
	}
	wall := time.Now()
	obs := make([]sensor.Observation, len(raw))
	for i, ev := range raw {
		obs[i] = sensor.Decode(ev, mono, wall)
	}

	c, err := objs.Counters()
	if err != nil {
		return append(rs, failure("counters", err))
	}
	rs = append(rs, countersCheck(c, sent, len(raw)))

	alerts := detect(obs)
	rs = append(rs,
		alertCheck("ext_scan", alerts, expect{
			action: analyzer.RuleExtScan, direction: "inbound",
			src: netip.MustParseAddr("198.51.100.10"), dst: netip.MustParseAddr("192.0.2.1"),
		}),
		alertCheck("brute_force", alerts, expect{
			action: analyzer.RuleBruteForce, direction: "inbound",
			src: netip.MustParseAddr("198.51.100.11"), dst: netip.MustParseAddr("192.0.2.1"), dport: 22,
		}),
		alertCheck("feed_match_inbound", alerts, expect{
			action: analyzer.RuleFeedMatch, direction: "inbound",
			src: netip.MustParseAddr("203.0.113.5"), dst: netip.MustParseAddr("192.0.2.1"),
		}),
		alertCheck("feed_match_outbound", alerts, expect{
			action: analyzer.RuleFeedMatch, direction: "outbound",
			src: netip.MustParseAddr("192.168.1.20"), dst: netip.MustParseAddr("203.0.113.9"),
		}),
	)

	if _, removed, err := objs.SyncFeeds(nil); err != nil {
		rs = append(rs, failure("cleanup", err))
	} else if err := objs.RemoveInterface(ifindex); err != nil {
		rs = append(rs, failure("cleanup", err))
	} else {
		rs = append(rs, Result{Name: "cleanup", Status: OK, Detail: fmt.Sprintf("removed %d feed prefix, interface flags cleared", removed)})
	}
	return rs
}

func failure(name string, err error) Result {
	return Result{Name: name, Status: Fail, Detail: err.Error()}
}

// sendPackets runs the WAN packets, then one LAN packet. It returns the
// number of packets that ran.
func sendPackets(objs *bpf.Objects, ifindex uint32) (int, error) {
	if err := objs.SetInterface(ifindex, false, false); err != nil {
		return 0, err
	}
	n, err := runAll(objs, wanPackets())
	if err != nil {
		return n, err
	}
	if err := objs.SetInterface(ifindex, false, true); err != nil {
		return n, err
	}
	m, err := runAll(objs, [][]byte{lanPacket()})
	return n + m, err
}

func runAll(objs *bpf.Objects, pkts [][]byte) (int, error) {
	for i, pkt := range pkts {
		ret, err := objs.Program().Run(&ebpf.RunOptions{Data: pkt})
		if err != nil {
			return i, err
		}
		if int32(ret) != tcxNext {
			return i, fmt.Errorf("packet %d: return value %d, want TCX_NEXT", i, int32(ret))
		}
	}
	return len(pkts), nil
}

// readEvents returns the records in the ring buffer. It stops after quiet
// without a record.
func readEvents(ctx context.Context, rd *ringbuf.Reader) ([]bpf.Event, error) {
	var out []bpf.Event
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rd.SetDeadline(time.Now().Add(quiet))
		rec, err := rd.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		var ev bpf.Event
		if _, err := binary.Decode(rec.RawSample, binary.NativeEndian, &ev); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
}

func monotonic() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return time.Duration(ts.Nano()), nil
}

// detect runs the detectors and the policy over obs as the daemon does. It
// returns the alert events.
func detect(obs []sensor.Observation) []event.Event {
	an := analyzer.New(analyzer.DefaultConfig())
	pol := policy.New(policy.DefaultConfig(), event.NewObserver("selftest", ""), func(mask uint32) []string {
		if mask&testMask != 0 {
			return []string{feedName}
		}
		return nil
	})
	var alerts []event.Event
	for _, o := range obs {
		for _, d := range an.Observe(o) {
			alerts = append(alerts, pol.Handle(d)...)
		}
	}
	return alerts
}

// countersCheck verifies that every packet ran, every packet made an event,
// every event reached the ring buffer reader, and nothing was dropped or
// limited. The test parameters let every crafted packet through.
func countersCheck(c bpf.Counters, sent, decoded int) Result {
	want := uint64(sent)
	switch {
	case c.Packets != want:
		return Result{Name: "counters", Status: Fail, Detail: fmt.Sprintf("counted %d packets, want %d", c.Packets, want)}
	case c.Events != want || decoded != sent:
		return Result{Name: "counters", Status: Fail, Detail: fmt.Sprintf("%d events counted, %d read, want %d", c.Events, decoded, want)}
	case c.ParseErrors != 0:
		return Result{Name: "counters", Status: Fail, Detail: fmt.Sprintf("%d parse errors", c.ParseErrors)}
	case c.RingbufDrops != 0, c.RateLimited != 0, c.GlobalCapped != 0:
		return Result{Name: "counters", Status: Fail, Detail: fmt.Sprintf("ringbuf drops %d, rate limited %d, global capped %d", c.RingbufDrops, c.RateLimited, c.GlobalCapped)}
	}
	return Result{Name: "counters", Status: OK, Detail: fmt.Sprintf("%d packets, %d events, no parse errors or drops", c.Packets, c.Events)}
}

// expect describes one alert. dport 0 means the port is not checked.
type expect struct {
	action    string
	direction string
	src, dst  netip.Addr
	dport     uint16
}

func (x expect) matches(e event.Event) bool {
	return e.Event.Action == x.action &&
		e.Network != nil && e.Network.Direction == x.direction &&
		e.Source != nil && e.Source.IP == x.src &&
		e.Destination != nil && e.Destination.IP == x.dst &&
		(x.dport == 0 || e.Destination.Port == x.dport)
}

// alertCheck passes when one alert matches x. The detail is the alert message.
func alertCheck(name string, alerts []event.Event, x expect) Result {
	for _, e := range alerts {
		if x.matches(e) {
			return Result{Name: name, Status: OK, Detail: e.Message}
		}
	}
	return Result{Name: name, Status: Fail, Detail: fmt.Sprintf("no matching alert among %d alerts", len(alerts))}
}
