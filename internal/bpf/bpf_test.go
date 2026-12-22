// SPDX-License-Identifier: GPL-2.0

package bpf

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

// T1 tests run crafted packets through BPF_PROG_TEST_RUN. They need root
// (CAP_BPF and CAP_NET_ADMIN): run them with `make test-bpf`.

const tcxNext = -1 // TCX_NEXT as returned in the 32-bit retval

func load(t *testing.T, p Params) (*Objects, *ringbuf.Reader) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: run `make test-bpf`")
	}
	o, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	rd, err := ringbuf.NewReader(o.Events())
	if err != nil {
		o.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { rd.Close(); o.Close() })
	return o, rd
}

func run(t *testing.T, o *Objects, pkt []byte) {
	t.Helper()
	ret, err := o.Program().Run(&ebpf.RunOptions{Data: pkt})
	if err != nil {
		t.Fatal(err)
	}
	if int32(ret) != tcxNext {
		t.Fatalf("return value %d, want TCX_NEXT", int32(ret))
	}
}

// drain returns all events that are in the ring buffer now.
func drain(t *testing.T, rd *ringbuf.Reader) []Event {
	t.Helper()
	var out []Event
	for {
		rd.SetDeadline(time.Now().Add(50 * time.Millisecond))
		rec, err := rd.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		var ev Event
		if _, err := binary.Decode(rec.RawSample, binary.NativeEndian, &ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
}

func counters(t *testing.T, o *Objects) Counters {
	t.Helper()
	c, err := o.Counters()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Packet builders. Checksums are not set: the program does not check them.

type vlan uint16 // outer-to-inner TPID for each tag

func eth(etherType uint16, tags ...vlan) []byte {
	b := make([]byte, 12, 64) // destination and source MAC
	for _, tpid := range tags {
		b = binary.BigEndian.AppendUint16(b, uint16(tpid))
		b = binary.BigEndian.AppendUint16(b, 100) // TCI
	}
	return binary.BigEndian.AppendUint16(b, etherType)
}

func ipv4(proto byte, src, dst string, fragOff uint16) []byte {
	h := make([]byte, 20)
	h[0] = 0x45
	h[8] = 64
	h[9] = proto
	binary.BigEndian.PutUint16(h[6:], fragOff)
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(h[12:], s[:])
	copy(h[16:], d[:])
	return h
}

func ipv6(next byte, src, dst string) []byte {
	h := make([]byte, 40)
	h[0] = 0x60
	h[6] = next
	h[7] = 64
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	return h
}

func tcp(sport, dport uint16, flags byte) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h, sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	h[12] = 5 << 4
	h[13] = flags
	return h
}

func udp(sport, dport uint16) []byte {
	h := make([]byte, 8)
	binary.BigEndian.PutUint16(h, sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	return h
}

func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

const (
	syn    = 0x02
	synAck = 0x12
	ack    = 0x10
)

func TestTCPSynIPv4(t *testing.T) {
	o, rd := load(t, DefaultParams())
	run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0), tcp(40000, 22, syn)))

	evs := drain(t, rd)
	if len(evs) != 1 {
		t.Fatalf("got %d events, want 1", len(evs))
	}
	ev := evs[0]
	if ev.Kind != KindTCPSyn || ev.Family != 4 || ev.Proto != 6 || ev.Sport != 40000 || ev.Dport != 22 {
		t.Fatalf("unexpected event %+v", ev)
	}
	if got := netip.AddrFrom4([4]byte(ev.Saddr[:4])); got.String() != "198.51.100.7" {
		t.Fatalf("source %s", got)
	}
	c := counters(t, o)
	if c.Packets != 1 || c.IPv4 != 1 || c.Events != 1 {
		t.Fatalf("counters %+v", c)
	}
}

func TestTCPNonSynIsNotReported(t *testing.T) {
	o, rd := load(t, DefaultParams())
	run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0), tcp(40000, 22, ack)))
	run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0), tcp(443, 50000, synAck)))
	if evs := drain(t, rd); len(evs) != 0 {
		t.Fatalf("got %d events, want 0", len(evs))
	}
}

func TestVLANTags(t *testing.T) {
	o, rd := load(t, DefaultParams())
	run(t, o, cat(eth(0x0800, 0x8100), ipv4(6, "198.51.100.8", "192.0.2.1", 0), tcp(1, 23, syn)))
	run(t, o, cat(eth(0x0800, 0x88a8, 0x8100), ipv4(6, "198.51.100.9", "192.0.2.1", 0), tcp(1, 23, syn)))
	if evs := drain(t, rd); len(evs) != 2 {
		t.Fatalf("got %d events, want 2", len(evs))
	}
}

func TestIPv6WithExtensionHeaders(t *testing.T) {
	o, rd := load(t, DefaultParams())
	hopByHop := []byte{6, 0, 0, 0, 0, 0, 0, 0} // next header TCP, length 8
	run(t, o, cat(eth(0x86dd), ipv6(0, "2001:db8::7", "2001:db8::1"), hopByHop, tcp(40000, 443, syn)))

	evs := drain(t, rd)
	if len(evs) != 1 || evs[0].Family != 6 || evs[0].Dport != 443 {
		t.Fatalf("events %+v", evs)
	}
	if got := netip.AddrFrom16(evs[0].Saddr); got.String() != "2001:db8::7" {
		t.Fatalf("source %s", got)
	}
}

func TestFragmentsAreCountedNotReported(t *testing.T) {
	o, rd := load(t, DefaultParams())
	run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 185), tcp(1, 2, syn)))
	frag := []byte{6, 0, 0, 0x08, 0, 0, 0, 1} // offset 1 (non-first), next header TCP
	run(t, o, cat(eth(0x86dd), ipv6(44, "2001:db8::7", "2001:db8::1"), frag, tcp(1, 2, syn)))

	if evs := drain(t, rd); len(evs) != 0 {
		t.Fatalf("got %d events, want 0", len(evs))
	}
	if c := counters(t, o); c.Fragments != 2 {
		t.Fatalf("fragments %d, want 2", c.Fragments)
	}
}

func TestTCPProbesAreReported(t *testing.T) {
	o, rd := load(t, DefaultParams())
	probes := []byte{0x00, 0x01, 0x29} // NULL, FIN, Xmas (FIN|PSH|URG)
	for i, flags := range probes {
		run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0), tcp(40000, uint16(1000+i), flags)))
	}

	evs := drain(t, rd)
	if len(evs) != len(probes) {
		t.Fatalf("got %d events, want %d: %+v", len(evs), len(probes), evs)
	}
	for i, ev := range evs {
		if ev.Kind != KindTCPProbe || ev.TcpFlags != probes[i] || ev.Dport != uint16(1000+i) {
			t.Fatalf("event %d: %+v", i, ev)
		}
	}
}

func TestTCPWithAckOrRstIsNotProbe(t *testing.T) {
	o, rd := load(t, DefaultParams())
	for _, flags := range []byte{0x11, ack, 0x04, 0x14} { // FIN|ACK, ACK, RST, RST|ACK
		run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0), tcp(40000, 22, flags)))
	}
	if evs := drain(t, rd); len(evs) != 0 {
		t.Fatalf("got %d events, want 0: %+v", len(evs), evs)
	}
}

func TestTinyFirstFragment(t *testing.T) {
	o, rd := load(t, DefaultParams())
	// IPv4 first fragment (More Fragments set) with only 8 bytes of TCP header.
	run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0x2000), tcp(40000, 22, syn)[:8]))
	// IPv6 first fragment: fragment header offset 0, M flag set.
	frag := []byte{6, 0, 0, 0x01, 0, 0, 0, 1}
	run(t, o, cat(eth(0x86dd), ipv6(44, "2001:db8::7", "2001:db8::1"), frag, tcp(40001, 443, syn)[:8]))

	evs := drain(t, rd)
	if len(evs) != 2 {
		t.Fatalf("got %d events, want 2: %+v", len(evs), evs)
	}
	if ev := evs[0]; ev.Kind != KindTCPProbe || ev.Family != 4 || ev.Sport != 40000 || ev.Dport != 22 || ev.TcpFlags != 0 {
		t.Fatalf("IPv4 tiny fragment: %+v", ev)
	}
	if ev := evs[1]; ev.Kind != KindTCPProbe || ev.Family != 6 || ev.Dport != 443 {
		t.Fatalf("IPv6 tiny fragment: %+v", ev)
	}
	if c := counters(t, o); c.ParseErrors != 0 {
		t.Fatalf("parse errors %d, want 0", c.ParseErrors)
	}
}

func TestShortTCPIsNotReportedWithoutFirstFragment(t *testing.T) {
	o, rd := load(t, DefaultParams())
	// Non-first fragment (offset 185, More Fragments set): counted only.
	run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0x2000|185), tcp(1, 2, 0)[:8]))
	// Not a fragment: 8 bytes of TCP header is a parse error.
	run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0), tcp(1, 2, 0)[:8]))

	if evs := drain(t, rd); len(evs) != 0 {
		t.Fatalf("got %d events, want 0: %+v", len(evs), evs)
	}
	c := counters(t, o)
	if c.Fragments != 1 || c.ParseErrors != 1 || c.ParseSites.TCP != 1 {
		t.Fatalf("counters %+v", c)
	}
}

func TestUDPReportedOncePerWindow(t *testing.T) {
	o, rd := load(t, DefaultParams())
	pkt := cat(eth(0x0800), ipv4(17, "198.51.100.7", "192.0.2.1", 0), udp(5000, 53))
	for range 3 {
		run(t, o, pkt)
	}
	run(t, o, cat(eth(0x0800), ipv4(17, "198.51.100.7", "192.0.2.1", 0), udp(5000, 123)))

	evs := drain(t, rd)
	if len(evs) != 2 || evs[0].Kind != KindUDPNew || evs[1].Dport != 123 {
		t.Fatalf("events %+v", evs)
	}
}

func TestRateLimitPerSource(t *testing.T) {
	p := DefaultParams()
	p.RatePerSource, p.BurstPerSource = 1, 5
	o, rd := load(t, p)
	for port := range uint16(20) {
		run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0), tcp(40000, 1000+port, syn)))
	}
	run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.99", "192.0.2.1", 0), tcp(40000, 22, syn)))

	evs := drain(t, rd)
	if len(evs) != 6 { // a burst of 5 from the first source, 1 from the second
		t.Fatalf("got %d events, want 6", len(evs))
	}
	if c := counters(t, o); c.RateLimited != 15 {
		t.Fatalf("rate limited %d, want 15", c.RateLimited)
	}
}

func TestGlobalCap(t *testing.T) {
	p := DefaultParams()
	p.GlobalPerSecond = 3
	o, rd := load(t, p)
	for i := range 10 {
		src := netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + i)}).String()
		run(t, o, cat(eth(0x0800), ipv4(6, src, "192.0.2.1", 0), tcp(40000, 22, syn)))
	}
	if evs := drain(t, rd); len(evs) != 3 {
		t.Fatalf("got %d events, want 3", len(evs))
	}
	if c := counters(t, o); c.GlobalCapped != 7 {
		t.Fatalf("global capped %d, want 7", c.GlobalCapped)
	}
}

func TestNonIPAndTruncated(t *testing.T) {
	o, rd := load(t, DefaultParams())
	run(t, o, cat(eth(0x0806), make([]byte, 28)))                        // ARP
	run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0))) // no TCP header
	if evs := drain(t, rd); len(evs) != 0 {
		t.Fatalf("got %d events, want 0", len(evs))
	}
	c := counters(t, o)
	if c.Other != 1 || c.ParseErrors != 1 {
		t.Fatalf("counters %+v", c)
	}
}

func icmpEcho() []byte { return []byte{8, 0, 0, 0, 0, 1, 0, 1} }

func syncFeeds(t *testing.T, o *Objects, want map[string]uint32) {
	t.Helper()
	m := map[netip.Prefix]uint32{}
	for p, mask := range want {
		m[netip.MustParsePrefix(p)] = mask
	}
	if _, _, err := o.SyncFeeds(m); err != nil {
		t.Fatal(err)
	}
}

func TestFeedInbound(t *testing.T) {
	o, rd := load(t, DefaultParams())
	syncFeeds(t, o, map[string]uint32{"198.51.100.0/24": 1 << 2, "2001:db8:bad::/48": 1})

	run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0), tcp(40000, 22, syn)))
	for range 3 { // reported once per window
		run(t, o, cat(eth(0x0800), ipv4(1, "198.51.100.8", "192.0.2.1", 0), icmpEcho()))
	}
	run(t, o, cat(eth(0x0800), ipv4(1, "203.0.113.9", "192.0.2.1", 0), icmpEcho())) // not listed
	run(t, o, cat(eth(0x86dd), ipv6(6, "2001:db8:bad::7", "2001:db8::1"), tcp(1, 443, ack)))

	evs := drain(t, rd)
	if len(evs) != 3 {
		t.Fatalf("got %d events, want 3: %+v", len(evs), evs)
	}
	if evs[0].Kind != KindTCPSyn || evs[0].FeedMask != 1<<2 || evs[0].Direction != DirInbound {
		t.Fatalf("SYN from feed source: %+v", evs[0])
	}
	if evs[1].Kind != KindFeed || evs[1].FeedMask != 1<<2 || evs[1].Proto != 1 {
		t.Fatalf("ICMP from feed source: %+v", evs[1])
	}
	if evs[2].Kind != KindFeed || evs[2].Family != 6 || evs[2].FeedMask != 1 {
		t.Fatalf("IPv6 ACK from feed source: %+v", evs[2])
	}
	if c := counters(t, o); c.FeedHits != 5 {
		t.Fatalf("feed hits %d, want 5", c.FeedHits)
	}
}

func TestFeedOutboundOnLAN(t *testing.T) {
	o, rd := load(t, DefaultParams())
	syncFeeds(t, o, map[string]uint32{"203.0.113.0/24": 1 << 5})
	// BPF_PROG_TEST_RUN runs the program on the loopback device.
	if err := o.SetInterface(1, false, true); err != nil {
		t.Fatal(err)
	}
	run(t, o, cat(eth(0x0800), ipv4(6, "192.168.1.10", "203.0.113.5", 0), tcp(50000, 443, syn)))
	run(t, o, cat(eth(0x0800), ipv4(6, "192.168.1.10", "203.0.113.5", 0), tcp(50000, 443, ack)))  // same tuple
	run(t, o, cat(eth(0x0800), ipv4(6, "192.168.1.10", "198.51.100.5", 0), tcp(50001, 443, syn))) // not listed

	evs := drain(t, rd)
	if len(evs) != 1 {
		t.Fatalf("got %d events, want 1: %+v", len(evs), evs)
	}
	ev := evs[0]
	if ev.Kind != KindFeed || ev.Direction != DirOutbound || ev.FeedMask != 1<<5 || ev.Dport != 443 {
		t.Fatalf("event %+v", ev)
	}
}

func TestSyncFeedsChanges(t *testing.T) {
	o, rd := load(t, DefaultParams())
	syncFeeds(t, o, map[string]uint32{"198.51.100.0/24": 1, "203.0.113.0/24": 1})
	syncFeeds(t, o, map[string]uint32{"203.0.113.0/24": 3})

	run(t, o, cat(eth(0x0800), ipv4(1, "198.51.100.7", "192.0.2.1", 0), icmpEcho())) // removed
	run(t, o, cat(eth(0x0800), ipv4(1, "203.0.113.7", "192.0.2.1", 0), icmpEcho()))  // mask changed
	evs := drain(t, rd)
	if len(evs) != 1 || evs[0].FeedMask != 3 {
		t.Fatalf("events %+v", evs)
	}
}

// tcpOpts returns a TCP header with window win and the given options. The
// options must be a multiple of 4 bytes.
func tcpOpts(sport, dport uint16, flags byte, win uint16, opts ...byte) []byte {
	h := tcp(sport, dport, flags)
	h[12] = byte((20+len(opts))/4) << 4
	binary.BigEndian.PutUint16(h[14:], win)
	return append(h, opts...)
}

func TestTCPHeaderFieldsForToolHint(t *testing.T) {
	o, rd := load(t, DefaultParams())
	mss := []byte{2, 4, 0x05, 0xb4}
	pkts := [][]byte{
		tcpOpts(40000, 22, syn, 1024),                              // masscan shape
		tcpOpts(40000, 23, syn, 1024, mss...),                      // nmap -sS shape
		tcpOpts(40000, 24, syn, 64240, append(mss, 4, 2, 1, 1)...), // MSS, SACK permitted, NOP, NOP
		tcpOpts(40000, 25, 0x01, 1024, mss...),                     // FIN probe: no option read
	}
	for _, p := range pkts {
		run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.7", "192.0.2.1", 0), p))
	}
	// First fragment with 16 TCP bytes (nmap --mtu 16): flags, no window.
	run(t, o, cat(eth(0x0800), ipv4(6, "198.51.100.8", "192.0.2.1", 0x2000), tcpOpts(40000, 26, syn, 1024, mss...)[:16]))

	evs := drain(t, rd)
	want := []struct {
		kind       uint8
		win        uint16
		hlen, opt0 uint8
	}{
		{KindTCPSyn, 1024, 20, 0},
		{KindTCPSyn, 1024, 24, 2},
		{KindTCPSyn, 64240, 28, 2},
		{KindTCPProbe, 1024, 24, 0},
		{KindTCPSyn, 0, 0, 0},
	}
	if len(evs) != len(want) {
		t.Fatalf("got %d events, want %d: %+v", len(evs), len(want), evs)
	}
	for i, w := range want {
		ev := evs[i]
		if ev.Kind != w.kind || ev.TcpWindow != w.win || ev.TcpHlen != w.hlen || ev.TcpOpt0 != w.opt0 {
			t.Errorf("event %d: kind %d window %d hlen %d opt0 %d, want %+v", i, ev.Kind, ev.TcpWindow, ev.TcpHlen, ev.TcpOpt0, w)
		}
	}
}
