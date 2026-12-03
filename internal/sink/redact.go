// SPDX-License-Identifier: GPL-2.0

package sink

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"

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

// Redactor hides LAN identifiers before an event leaves the router. It
// changes source.ip and destination.ip when the address is a LAN address
// (see IsLAN). It does not change threat.indicator.ip, because a feed
// lists public addresses, and it does not change the message text.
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

// Apply returns e with LAN addresses hidden. It does not change the
// endpoints that e points to: it makes new ones.
func (r Redactor) Apply(e event.Event) event.Event {
	if r.Mode() == RedactNone {
		return e
	}
	e.Source = r.endpoint(e.Source)
	e.Destination = r.endpoint(e.Destination)
	return e
}

func (r Redactor) endpoint(p *event.Endpoint) *event.Endpoint {
	if p == nil || !IsLAN(p.IP) {
		return p
	}
	ep := *p
	if r.mode == RedactHash {
		ep.Address = r.hash(p.IP)
	}
	ep.IP = netip.Addr{}
	return &ep
}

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
