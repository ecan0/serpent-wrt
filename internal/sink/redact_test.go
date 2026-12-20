// SPDX-License-Identifier: GPL-2.0

package sink

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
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

func TestRedactorIndicator(t *testing.T) {
	omit, _ := NewRedactor(RedactOmit, nil)
	hash, _ := NewRedactor(RedactHash, testKey)
	for _, r := range []Redactor{omit, hash} {
		for addr, lan := range map[string]bool{"192.168.1.10": true, "fd00::5": true, "198.51.100.7": false, "100.64.0.9": false} {
			in := redactEvent("198.51.100.7", "203.0.113.1")
			in.Threat = &event.Threat{
				Indicator: &event.Indicator{IP: netip.MustParseAddr(addr), Provider: "feed"},
				Technique: &event.Technique{ID: []string{"T1595"}},
			}
			out := r.Apply(in)
			got := out.Threat.Indicator
			if lan && got.IP.IsValid() || !lan && got.IP.String() != addr {
				t.Errorf("%s %s: indicator ip %v", r.Mode(), addr, got.IP)
			}
			if got.Provider != "feed" || out.Threat.Technique != in.Threat.Technique {
				t.Errorf("%s %s: other threat fields changed: %+v", r.Mode(), addr, out.Threat)
			}
			if in.Threat.Indicator.IP.String() != addr {
				t.Errorf("%s %s: input changed to %v", r.Mode(), addr, in.Threat.Indicator.IP)
			}
		}
	}
}

func TestRedactorMessage(t *testing.T) {
	omit, _ := NewRedactor(RedactOmit, nil)
	hash, _ := NewRedactor(RedactHash, testKey)
	none, _ := NewRedactor(RedactNone, nil)
	cases := []struct {
		src, dst, ind string
		msg           string
		want          string // "X" stands for the replacement of the hidden address
	}{
		{
			src: "198.51.100.7", dst: "192.168.1.1",
			msg:  "scan from 198.51.100.7 to 192.168.1.1, not 192.168.1.10 or 10.192.168.1.1; port 192.168.1.1:22 dst=192.168.1.1.",
			want: "scan from 198.51.100.7 to X, not 192.168.1.10 or 10.192.168.1.1; port X:22 dst=X.",
		},
		{
			src: "2001:db8::7", dst: "fd00::1",
			msg:  "to fd00::1 not fd00::10, fd00::1:5, or afd00::1; [fd00::1]:22",
			want: "to X not fd00::10, fd00::1:5, or afd00::1; [X]:22",
		},
		{
			src: "198.51.100.7", dst: "fe80::1%br-lan",
			msg:  "to fe80::1%br-lan and fe80::1",
			want: "to X and X",
		},
		{
			src: "198.51.100.7", dst: "::ffff:192.168.1.5",
			msg:  "host 192.168.1.5 (::ffff:192.168.1.5) is up",
			want: "host X (X) is up",
		},
		{
			src: "100.64.0.1", dst: "198.51.100.1", ind: "172.16.0.4",
			msg:  "CGNAT 100.64.0.1 matched 172.16.0.4",
			want: "CGNAT 100.64.0.1 matched X",
		},
	}
	for _, tc := range cases {
		in := redactEvent(tc.src, tc.dst)
		hiddenAddr := tc.dst
		if tc.ind != "" {
			in.Threat = &event.Threat{Indicator: &event.Indicator{IP: netip.MustParseAddr(tc.ind), Provider: "feed"}}
			hiddenAddr = tc.ind
		}
		in.Message = tc.msg
		a := netip.MustParseAddr(hiddenAddr)
		if got := omit.Apply(in).Message; got != strings.ReplaceAll(tc.want, "X", "[lan]") {
			t.Errorf("omit:\ngot  %q\nwant %q", got, strings.ReplaceAll(tc.want, "X", "[lan]"))
		}
		h := hash.Apply(in)
		if want := strings.ReplaceAll(tc.want, "X", wantHash(a.WithZone("").Unmap().String())); h.Message != want {
			t.Errorf("hash:\ngot  %q\nwant %q", h.Message, want)
		}
		if got := none.Apply(in).Message; got != tc.msg {
			t.Errorf("none: message changed to %q", got)
		}
		if in.Message != tc.msg {
			t.Errorf("input message changed to %q", in.Message)
		}
	}
}

func TestReplaceAddrSeveral(t *testing.T) {
	// Source and destination are both LAN. Each one gets its own hash.
	hash, _ := NewRedactor(RedactHash, testKey)
	in := redactEvent("192.168.1.1", "192.168.1.10")
	in.Message = "192.168.1.1 -> 192.168.1.10"
	want := wantHash("192.168.1.1") + " -> " + wantHash("192.168.1.10")
	if got := hash.Apply(in).Message; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRedactorSourcePrefix(t *testing.T) {
	hash, _ := NewRedactor(RedactHash, testKey)
	cases := []struct {
		pfx  string
		keep bool
	}{
		{"10.1.2.0/24", false},
		{"fd00:1:2::/48", false},
		{"198.19.10.0/24", true},
	}
	for _, c := range cases {
		addr := netip.MustParsePrefix(c.pfx).Addr()
		in := event.Event{
			Source:  &event.Endpoint{IP: addr.Next()},
			Serpent: &event.SerpentInfo{SourcePrefix: c.pfx, Sources: 3},
			Message: "subnet scan: 3 sources in " + c.pfx + " probed 30 ports on 192.0.2.1",
		}
		out := hash.Apply(in)
		if in.Serpent.SourcePrefix != c.pfx {
			t.Fatalf("%s: input changed", c.pfx)
		}
		if c.keep {
			if out.Serpent.SourcePrefix != c.pfx || out.Message != in.Message {
				t.Errorf("%s: changed to %q, %q", c.pfx, out.Serpent.SourcePrefix, out.Message)
			}
			continue
		}
		if out.Serpent.SourcePrefix != "" || out.Serpent.Sources != 3 || strings.Contains(out.Message, addr.String()) {
			t.Errorf("%s: not hidden: %+v %q", c.pfx, out.Serpent, out.Message)
		}
	}
}
