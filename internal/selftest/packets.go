// SPDX-License-Identifier: GPL-2.0

package selftest

import (
	"encoding/binary"
	"net/netip"
)

const (
	etherTypeIPv4 = 0x0800
	protoTCP      = 6
	tcpSyn        = 0x02
	tcpAck        = 0x10
)

// frame returns an Ethernet frame with an IPv4 TCP segment. The addresses
// are literals. Checksums are not set: the program does not check them.
func frame(src, dst string, sport, dport uint16, flags byte) []byte {
	b := make([]byte, 12, 54) // destination and source MAC
	b = binary.BigEndian.AppendUint16(b, etherTypeIPv4)

	ip := make([]byte, 20)
	ip[0] = 0x45 // version 4, header length 20
	ip[8] = 64   // TTL
	ip[9] = protoTCP
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp, sport)
	binary.BigEndian.PutUint16(tcp[2:], dport)
	tcp[12] = 5 << 4 // data offset 20 bytes
	tcp[13] = flags

	b = append(b, ip...)
	return append(b, tcp...)
}

// wanPackets are inbound packets. Each group feeds one detector.
func wanPackets() [][]byte {
	var out [][]byte
	// ext_scan: one source probes 20 ports on one host.
	for port := uint16(1000); port < 1020; port++ {
		out = append(out, frame("198.51.100.10", "192.0.2.1", 40000, port, tcpSyn))
	}
	// brute_force: one source opens 25 connections to port 22.
	for sport := uint16(41000); sport < 41025; sport++ {
		out = append(out, frame("198.51.100.11", "192.0.2.1", sport, 22, tcpSyn))
	}
	// feed_match inbound: a packet from an address in the test feed.
	return append(out, frame("203.0.113.5", "192.0.2.1", 443, 50000, tcpAck))
}

// lanPacket is an outbound packet from a LAN host to an address in the test feed.
func lanPacket() []byte {
	return frame("192.168.1.20", "203.0.113.9", 50001, 443, tcpSyn)
}
