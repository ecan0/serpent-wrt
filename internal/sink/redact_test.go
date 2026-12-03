// SPDX-License-Identifier: GPL-2.0

package sink

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"testing"

	"github.com/ecan0/serpent-wrt/internal/event"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

func TestIsLAN(t *testing.T) {
	for addr, want := range map[string]bool{
		"10.1.2.3":           true,
		"172.16.0.1":         true,
		"172.31.255.255":     true,
		"192.168.1.10":       true,
		"169.254.1.1":        true,
		"127.0.0.1":          true,
		"::ffff:192.168.1.1": true,
		"fd12:3456::1":       true,
		"fc00::1":            true,
		"fe80::1%br-lan":     true,
		"::1":                true,
		"100.64.0.1":         false, // CGNAT
		"100.127.255.254":    false,
		"172.32.0.1":         false,
		"198.51.100.7":       false,
		"8.8.8.8":            false,
		"2001:db8::1":        false,
		"2606:4700::1111":    false,
	} {
		if got := IsLAN(netip.MustParseAddr(addr)); got != want {
			t.Errorf("IsLAN(%s) = %v, want %v", addr, got, want)
		}
	}
	if IsLAN(netip.Addr{}) {
		t.Error("IsLAN(zero) = true")
	}
}

func redactEvent(src, dst string) event.Event {
	return event.Event{
		Event:       event.Meta{Kind: event.KindAlert, Action: event.ActionExtScan},
		Source:      &event.Endpoint{IP: netip.MustParseAddr(src), Port: 40000},
		Destination: &event.Endpoint{IP: netip.MustParseAddr(dst), Port: 22},
	}
}

func wantHash(addr string) string {
	m := hmac.New(sha256.New, testKey)
	m.Write(netip.MustParseAddr(addr).AsSlice())
	return "lan-" + hex.EncodeToString(m.Sum(nil))[:8]
}

func TestRedactor(t *testing.T) {
	cases := []struct {
		src, dst string
		lanDst   bool
		lanSrc   bool
	}{
		{"198.51.100.7", "192.168.1.10", true, false},
		{"100.64.1.1", "10.0.0.5", true, false}, // CGNAT source stays visible
		{"2001:db8::7", "fd00::10", true, false},
		{"2001:db8::7", "fe80::1", true, false},
		{"203.0.113.9", "198.51.100.1", false, false},
		{"192.168.1.20", "2001:db8::1", false, true},
	}
	omit, err := NewRedactor(RedactOmit, nil)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := NewRedactor(RedactHash, testKey)
	if err != nil {
		t.Fatal(err)
	}
	none, err := NewRedactor("", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		in := redactEvent(tc.src, tc.dst)
		check := func(mode string, got, orig *event.Endpoint, lan bool, addr string) {
			t.Helper()
			if got.Port != orig.Port {
				t.Errorf("%s %s: port %d", mode, addr, got.Port)
			}
			switch {
			case !lan || mode == "none":
				if got.IP != orig.IP || got.Address != "" {
					t.Errorf("%s %s: changed to %+v", mode, addr, got)
				}
			case mode == "omit":
				if got.IP.IsValid() || got.Address != "" {
					t.Errorf("omit %s: got %+v", addr, got)
				}
			case mode == "hash":
				if got.IP.IsValid() || got.Address != wantHash(addr) {
					t.Errorf("hash %s: got %+v, want address %s", addr, got, wantHash(addr))
				}
			}
		}
		for mode, r := range map[string]Redactor{"none": none, "omit": omit, "hash": hash} {
			out := r.Apply(in)
			check(mode, out.Source, in.Source, tc.lanSrc, tc.src)
			check(mode, out.Destination, in.Destination, tc.lanDst, tc.dst)
		}
		// Apply must not change the input endpoints.
		if in.Source.IP.String() != tc.src || in.Destination.IP.String() != tc.dst {
			t.Errorf("input changed: %+v %+v", in.Source, in.Destination)
		}
	}
}

func TestRedactorHashIsStableAndKeyed(t *testing.T) {
	r1, _ := NewRedactor(RedactHash, testKey)
	r2, _ := NewRedactor(RedactHash, []byte("another key with 16+ bytes"))
	a := r1.Apply(redactEvent("198.51.100.7", "192.168.1.10")).Destination.Address
	b := r1.Apply(redactEvent("203.0.113.1", "192.168.1.10")).Destination.Address
	c := r1.Apply(redactEvent("198.51.100.7", "192.168.1.11")).Destination.Address
	d := r2.Apply(redactEvent("198.51.100.7", "192.168.1.10")).Destination.Address
	if a != b {
		t.Errorf("same address, different hash: %s %s", a, b)
	}
	if a == c || a == d {
		t.Errorf("hash collision: %s %s %s", a, c, d)
	}
	// A 4in6 address and its IPv4 form give the same hash.
	e := r1.Apply(redactEvent("198.51.100.7", "::ffff:192.168.1.10")).Destination.Address
	if e != a {
		t.Errorf("4in6 hash %s, want %s", e, a)
	}
}

func TestNewRedactorErrors(t *testing.T) {
	if _, err := NewRedactor(RedactHash, []byte("short")); err == nil {
		t.Error("short key: no error")
	}
	if _, err := NewRedactor("mask", nil); err == nil {
		t.Error("unknown mode: no error")
	}
}

func TestWrap(t *testing.T) {
	m := &memSink{}
	if Wrap(m, Redactor{}) != Sink(m) {
		t.Error("Wrap with mode none did not return the sink")
	}
	r, _ := NewRedactor(RedactOmit, nil)
	w := Wrap(m, r)
	w.Handle(redactEvent("198.51.100.7", "192.168.1.10"))
	got := m.events()
	if len(got) != 1 || got[0].Destination.IP.IsValid() || got[0].Source.IP.String() != "198.51.100.7" {
		t.Fatalf("got %+v", got)
	}
	if w.Health().Name != "mem" {
		t.Errorf("health %+v", w.Health())
	}
	if err := w.Close(); err != nil || !m.closed {
		t.Errorf("close: %v %v", err, m.closed)
	}
}
