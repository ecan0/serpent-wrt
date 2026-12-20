// SPDX-License-Identifier: GPL-2.0

package sink

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"

	"github.com/ecan0/serpent-wrt/internal/event"
)

// RedactMode selects how a Redactor hides LAN addresses.
type RedactMode string

// Redact modes.
const (
	// RedactNone sends events without change.
	RedactNone RedactMode = "none"
	// RedactOmit removes LAN addresses.
	RedactOmit RedactMode = "omit"
	// RedactHash replaces a LAN address with a keyed hash in
	// Endpoint.Address, for example "lan-3f9a1c2b". The same address and
	// key always give the same hash, so a SIEM can correlate events
	// without the real address.
	RedactHash RedactMode = "hash"
)

// MinRedactKeyLen is the minimum key length for RedactHash, in bytes.
const MinRedactKeyLen = 16

// Redactor hides LAN identifiers before an event leaves the router. A LAN
// address is an address for which IsLAN is true. Redactor hides LAN
// addresses in source.ip, destination.ip, and threat.indicator.ip. It
// also replaces the text of each hidden address in the message.
type Redactor struct {
	mode RedactMode
	key  []byte
}

// NewRedactor returns a Redactor. An empty mode is RedactNone. RedactHash
// needs a key of MinRedactKeyLen bytes or more.
func NewRedactor(mode RedactMode, key []byte) (Redactor, error) {
	switch mode {
	case "", RedactNone:
		return Redactor{mode: RedactNone}, nil
	case RedactOmit:
		return Redactor{mode: mode}, nil
	case RedactHash:
		if len(key) < MinRedactKeyLen {
			return Redactor{}, fmt.Errorf("redact: hash key has %d bytes, need %d or more", len(key), MinRedactKeyLen)
		}
		return Redactor{mode: mode, key: append([]byte(nil), key...)}, nil
	default:
		return Redactor{}, fmt.Errorf("redact: unknown mode %q", mode)
	}
}

// Mode returns the redact mode.
func (r Redactor) Mode() RedactMode {
	if r.mode == "" {
		return RedactNone
	}
	return r.mode
}

// IsLAN reports whether a is a LAN address: private IPv4 (RFC 1918), IPv6
// unique local (fc00::/7), link-local, or loopback. Carrier-grade NAT
// space (100.64.0.0/10) is not LAN: it is the ISP side of the router.
func IsLAN(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLoopback()
}

// Apply returns e with LAN addresses hidden:
//
//   - source.ip and destination.ip: omit clears the IP. hash clears the IP
//     and puts the hash in the address field.
//   - threat.indicator.ip: both modes clear it. ECS has no indicator
//     address field for the hash.
//   - serpent.source_prefix: both modes clear a LAN network.
//   - message: each hidden address in the text becomes "[lan]" (omit) or
//     the hash (hash). Only a complete address matches: hiding
//     192.168.1.1 does not change 192.168.1.10.
//
// Apply does not change the structs that e points to: it makes new ones.
func (r Redactor) Apply(e event.Event) event.Event {
	if r.Mode() == RedactNone {
		return e
	}
	var buf [4]netip.Addr
	hidden := buf[:0]
	e.Source, hidden = r.endpoint(e.Source, hidden)
	e.Destination, hidden = r.endpoint(e.Destination, hidden)
	if e.Threat != nil && e.Threat.Indicator != nil && IsLAN(e.Threat.Indicator.IP) {
		hidden = append(hidden, e.Threat.Indicator.IP)
		th, ind := *e.Threat, *e.Threat.Indicator
		ind.IP = netip.Addr{}
		th.Indicator = &ind
		e.Threat = &th
	}
	if e.Serpent != nil && e.Serpent.SourcePrefix != "" {
		if pfx, err := netip.ParsePrefix(e.Serpent.SourcePrefix); err == nil && IsLAN(pfx.Addr()) {
			hidden = append(hidden, pfx.Addr())
			s := *e.Serpent
			s.SourcePrefix = ""
			e.Serpent = &s
		}
	}
	if e.Message != "" {
		for _, a := range hidden {
			e.Message = r.scrub(e.Message, a)
		}
	}
	return e
}

func (r Redactor) endpoint(p *event.Endpoint, hidden []netip.Addr) (*event.Endpoint, []netip.Addr) {
	if p == nil || !IsLAN(p.IP) {
		return p, hidden
	}
	ep := *p
	if r.mode == RedactHash {
		ep.Address = r.hash(p.IP)
	}
	ep.IP = netip.Addr{}
	return &ep, append(hidden, p.IP)
}

// scrub replaces the text of a in msg. It replaces the full form first,
// for example "fe80::1%br-lan" or "::ffff:192.168.1.1", and then the form
// without a zone and without the IPv4-mapped prefix.
func (r Redactor) scrub(msg string, a netip.Addr) string {
	repl := "[lan]"
	if r.mode == RedactHash {
		repl = r.hash(a)
	}
	full, bare := a.String(), a.WithZone("").Unmap().String()
	msg = replaceAddr(msg, full, repl)
	if bare != full {
		msg = replaceAddr(msg, bare, repl)
	}
	return msg
}

// replaceAddr replaces each occurrence of the address text addr in s that
// is not part of a longer address. A port after an IPv4 address
// ("192.168.1.1:22") and a full stop at the end of a sentence are not
// part of the address.
func replaceAddr(s, addr, repl string) string {
	if !strings.Contains(s, addr) {
		return s
	}
	v6 := strings.IndexByte(addr, ':') >= 0
	var b strings.Builder
	i := 0
	for {
		j := strings.Index(s[i:], addr)
		if j < 0 {
			break
		}
		j += i
		end := j + len(addr)
		if addrStart(s, j, v6) && addrEnd(s, end, v6) {
			b.WriteString(s[i:j])
			b.WriteString(repl)
			i = end
			continue
		}
		b.WriteString(s[i : j+1])
		i = j + 1
	}
	b.WriteString(s[i:])
	return b.String()
}

// addrStart reports whether an address can start at s[i].
func addrStart(s string, i int, v6 bool) bool {
	if i == 0 {
		return true
	}
	c := s[i-1]
	if v6 {
		return !isHex(c) && c != ':' && c != '.'
	}
	return !isDigit(c) && c != '.'
}

// addrEnd reports whether an address can end before s[i].
func addrEnd(s string, i int, v6 bool) bool {
	if i == len(s) {
		return true
	}
	switch c := s[i]; {
	case c == '.':
		return i+1 == len(s) || !isDigit(s[i+1])
	case v6:
		return !isHex(c) && c != ':'
	default:
		return !isDigit(c)
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isHex(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

// hash returns "lan-" and the first 8 hex digits of
// HMAC-SHA256(key, address bytes). The address bytes are the 4-byte or
// 16-byte form, without a zone.
func (r Redactor) hash(a netip.Addr) string {
	m := hmac.New(sha256.New, r.key)
	m.Write(a.Unmap().WithZone("").AsSlice())
	sum := m.Sum(nil)
	return "lan-" + hex.EncodeToString(sum[:4])
}

// Wrap returns a Sink that applies r to each event before s gets it. If r
// is RedactNone, Wrap returns s.
func Wrap(s Sink, r Redactor) Sink {
	if r.Mode() == RedactNone {
		return s
	}
	return redacted{s: s, r: r}
}

type redacted struct {
	s Sink
	r Redactor
}

func (w redacted) Handle(e event.Event) { w.s.Handle(w.r.Apply(e)) }
func (w redacted) Health() Health       { return w.s.Health() }
func (w redacted) Close() error         { return w.s.Close() }
