// SPDX-License-Identifier: GPL-2.0

package sensor

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ecan0/serpent-wrt/internal/bpf"
)

func TestDecode(t *testing.T) {
	wall := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	ev := bpf.Event{TsNs: uint64(90 * time.Second), Kind: bpf.KindTCPSyn, Family: 6, Sport: 40000, Dport: 22,
		TcpWindow: 1024, TcpHlen: 24, TcpOpt0: 2}
	ev.Saddr = netip.MustParseAddr("2001:db8::7").As16()
	ev.Daddr = netip.MustParseAddr("2001:db8::1").As16()

	o := Decode(ev, 100*time.Second, wall)
	if !o.Time.Equal(wall.Add(-10*time.Second)) || o.Kind != "tcp_syn" ||
		o.Source.String() != "2001:db8::7" || o.Destination.String() != "2001:db8::1" ||
		o.SourcePort != 40000 || o.DestinationPort != 22 ||
		o.TCPWindow != 1024 || o.TCPHeaderLen != 24 || o.TCPOpt0 != 2 {
		t.Fatalf("got %+v", o)
	}

	ev = bpf.Event{Kind: bpf.KindUDPNew, Family: 4}
	copy(ev.Saddr[:], []byte{198, 51, 100, 7})
	if o := Decode(ev, 0, wall); o.Kind != "udp_new" || o.Source.String() != "198.51.100.7" {
		t.Fatalf("got %+v", o)
	}
}

// TestAttachLifecycle needs root. It attaches to one end of a veth pair,
// sends a SYN from the other end, removes and creates the device again, and
// checks that the sensor attaches to the new device.
func TestAttachLifecycle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run `make test-bpf`")
	}
	const dev, peer = "srpt0", "srpt1"
	addVeth := func() {
		t.Helper()
		for _, args := range [][]string{
			{"link", "add", dev, "type", "veth", "peer", "name", peer},
			{"link", "set", dev, "up"},
			{"link", "set", peer, "up"},
		} {
			if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
				t.Fatalf("ip %v: %v: %s", args, err, out)
			}
		}
	}
	delVeth := func() { _ = exec.Command("ip", "link", "del", dev).Run() }
	delVeth()
	addVeth()
	t.Cleanup(delVeth)

	objs, err := bpf.Load(bpf.DefaultParams())
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(objs, func(context.Context) ([]Target, error) { return []Target{{Name: dev}}, nil }, log)

	ctx, cancel := context.WithCancel(context.Background())
	obs := make(chan Observation, 16)
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, func(o Observation) { obs <- o }) }()

	first := waitAttached(t, s, 0)
	sendSYN(t, peer, 2222)
	select {
	case o := <-obs:
		if o.Interface != dev || o.Kind != "tcp_syn" || o.DestinationPort != 2222 {
			t.Fatalf("observation %+v", o)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no observation")
	}

	delVeth()
	addVeth()
	second := waitAttached(t, s, first)
	if second == first {
		t.Fatal("ifindex did not change")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if h := s.Health(); len(h.Devices) != 1 || h.Devices[0].Attached {
		t.Fatalf("still attached after stop: %+v", h.Devices)
	}
}

// TestAttachL3Device needs root. It attaches to a tun device, which has no
// Ethernet header (ARPHRD_NONE, the same path as PPP, raw-IP LTE, and
// WireGuard). A packet written to the tun file descriptor is received by the
// kernel on that device, so it passes TCX ingress.
func TestAttachL3Device(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run `make test-bpf`")
	}
	const dev = "srpttun0"
	tun := openTun(t, dev)
	if out, err := exec.Command("ip", "link", "set", dev, "up").CombinedOutput(); err != nil {
		t.Fatalf("ip link set up: %v: %s", err, out)
	}

	objs, err := bpf.Load(bpf.DefaultParams())
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(objs, func(context.Context) ([]Target, error) { return []Target{{Name: dev}}, nil }, log)

	ctx, cancel := context.WithCancel(context.Background())
	obs := make(chan Observation, 16)
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, func(o Observation) { obs <- o }) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	waitAttached(t, s, 0)
	if h := s.Health(); h.Devices[0].L3 == nil || !*h.Devices[0].L3 {
		t.Fatalf("tun device not detected as L3: %+v", h.Devices[0])
	}

	write := func(pkt []byte) {
		t.Helper()
		if _, err := tun.Write(pkt); err != nil {
			t.Fatal(err)
		}
	}
	write(ipv4SYN("198.51.100.7", "192.0.2.1", 40000, 2222))
	write(ipv6SYN("2001:db8::7", "2001:db8::1", 40001, 3333))

	want := map[uint16]string{2222: "198.51.100.7", 3333: "2001:db8::7"}
	for len(want) > 0 {
		select {
		case o := <-obs:
			src, ok := want[o.DestinationPort]
			if !ok || o.Interface != dev || o.Kind != "tcp_syn" || o.Source.String() != src {
				t.Fatalf("observation %+v", o)
			}
			delete(want, o.DestinationPort)
		case <-time.After(3 * time.Second):
			t.Fatalf("no observation for ports %v", want)
		}
	}
	if c := s.Health().Counters; c.ParseErrors != 0 || c.IPv4 == 0 || c.IPv6 == 0 {
		t.Fatalf("counters %+v", c)
	}
}

// openTun creates a tun device without packet information headers. The
// device goes away when the test closes the file.
func openTun(t *testing.T, name string) *os.File {
	t.Helper()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "tun")
	t.Cleanup(func() { f.Close() })
	return f
}

func tcpSYNHeader(sport, dport uint16) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h, sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	h[12], h[13] = 5<<4, 0x02
	return h
}

func ipv4SYN(src, dst string, sport, dport uint16) []byte {
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(ip[2:], 40)
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	return append(ip, tcpSYNHeader(sport, dport)...)
}

func ipv6SYN(src, dst string, sport, dport uint16) []byte {
	ip := make([]byte, 40)
	ip[0], ip[6], ip[7] = 0x60, 6, 64
	binary.BigEndian.PutUint16(ip[4:], 20)
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(ip[8:], s[:])
	copy(ip[24:], d[:])
	return append(ip, tcpSYNHeader(sport, dport)...)
}

// waitAttached waits until dev is attached with an ifindex other than not.
func waitAttached(t *testing.T, s *Sensor, not int) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		h := s.Health()
		if len(h.Devices) == 1 && h.Devices[0].Attached && h.Devices[0].Ifindex != not {
			return h.Devices[0].Ifindex
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("not attached: %+v", s.Health())
	return 0
}

// sendSYN writes an Ethernet frame with an IPv4 TCP SYN to ifname.
func sendSYN(t *testing.T, ifname string, dport uint16) {
	t.Helper()
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)

	frame := make([]byte, 14+20+20)
	for i := range 6 {
		frame[i] = 0xff
	}
	binary.BigEndian.PutUint16(frame[12:], 0x0800)
	ip := frame[14:]
	ip[0], ip[8], ip[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(ip[2:], 40)
	copy(ip[12:], []byte{198, 51, 100, 7})
	copy(ip[16:], []byte{192, 0, 2, 1})
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp, 40000)
	binary.BigEndian.PutUint16(tcp[2:], dport)
	tcp[12], tcp[13] = 5<<4, 0x02

	addr := &unix.SockaddrLinklayer{Ifindex: ifc.Index, Halen: 6}
	if err := unix.Sendto(fd, frame, 0, addr); err != nil {
		t.Fatal(err)
	}
}

// l3 is reported only while a device is attached; a detached device has no
// link type, so the field is left out rather than reported as Ethernet.
func TestDeviceStateL3JSON(t *testing.T) {
	l3 := true
	for _, tc := range []struct {
		name string
		st   DeviceState
		want string
	}{
		{"attached l3", DeviceState{Name: "wg0", Role: "wan", Attached: true, L3: &l3}, `"l3":true`},
		{"detached", DeviceState{Name: "eth1", Role: "wan"}, ``},
	} {
		b, err := json.Marshal(tc.st)
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == "" {
			if strings.Contains(string(b), `"l3"`) {
				t.Errorf("%s: l3 present in %s", tc.name, b)
			}
		} else if !strings.Contains(string(b), tc.want) {
			t.Errorf("%s: want %s in %s", tc.name, tc.want, b)
		}
	}
}
