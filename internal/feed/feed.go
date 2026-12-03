// SPDX-License-Identifier: GPL-2.0

// Package feed loads threat intelligence feeds. It parses and validates
// feed bodies, fetches them over HTTPS, caches the validated lists on disk,
// and refreshes them on a schedule.
package feed

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
)

// DefaultMaxEntries is the entry limit when ParseOptions.MaxEntries is zero
// or less. It fits the built-in feeds with a large margin and keeps the
// kernel tries router-sized.
const DefaultMaxEntries = 65536

// MaxRejections is the number of Rejection records that Parse keeps. Parse
// counts all rejections in Result.RejectedTotal.
const MaxRejections = 1000

// maxRejectionText is the number of bytes of a rejected line that Parse
// keeps in Rejection.Text.
const maxRejectionText = 120

// Rejection reasons. Rejection.Reason starts with one of these values. Some
// reasons add ": " and a detail, for example the allowlist prefix.
const (
	ReasonSyntax    = "not an IP address or prefix"
	ReasonJSON      = "invalid JSON line"
	ReasonTrailing  = "unexpected text after entry"
	ReasonZone      = "address has a zone"
	ReasonDefault   = "default route"
	ReasonTooShort  = "prefix too short"
	ReasonNonGlobal = "non-global address range"
	ReasonAllowlist = "overlaps allowlist"
)

// ErrTooManyEntries means that a feed has more unique entries than the
// limit. Parse rejects the whole feed, so a bad feed never loads in part.
var ErrTooManyEntries = errors.New("feed has too many entries")

// ParseOptions controls validation.
type ParseOptions struct {
	// MaxEntries is the maximum number of unique accepted prefixes. Past
	// the limit, Parse returns ErrTooManyEntries and no prefixes. Zero or
	// less means DefaultMaxEntries.
	MaxEntries int

	// Allowlist holds prefixes that must never match. Parse rejects each
	// entry that overlaps an allowlist prefix: the entry contains the
	// allowlist prefix, or the allowlist prefix contains the entry.
	Allowlist []netip.Prefix

	// AllowNonGlobal turns off the non-global range check. Use it only for
	// local lists in a lab that uses private addresses.
	AllowNonGlobal bool
}

// Result is the output of Parse.
type Result struct {
	// Prefixes is the canonical list: masked, unique, IPv4 before IPv6,
	// and sorted by address and then by length.
	Prefixes []netip.Prefix
	// Rejected holds the first MaxRejections rejected lines.
	Rejected []Rejection
	// RejectedTotal is the number of rejected lines.
	RejectedTotal int
	// Lines is the number of lines read, including comments and blank lines.
	Lines int
}

// Rejection is one line that Parse did not accept.
type Rejection struct {
	Line   int    `json:"line"`
	Text   string `json:"text"`
	Reason string `json:"reason"`
}

// Parse reads a feed body. It accepts these line formats:
//
//   - a plain address or CIDR prefix, for example FireHOL netsets and the
//     abuse.ch Feodo Tracker list;
//   - comment lines that start with '#' or ';';
//   - an entry followed by a '#' or ';' comment, for example the Spamhaus
//     DROP text format "1.2.3.0/24 ; SBL123";
//   - Spamhaus DROP JSON lines, for example {"cidr":"1.2.3.0/24"}. Parse
//     skips JSON lines that have a "type" field, such as the metadata line.
//
// A single address becomes a /32 or /128 prefix. An IPv4-mapped IPv6 entry
// becomes an IPv4 prefix. Parse masks the host bits.
//
// Parse rejects an entry when it is not a valid address or prefix, when it
// is a default route (0.0.0.0/0 or ::/0), when it is shorter than /8 (IPv4)
// or /16 (IPv6), when it overlaps a non-global range, or when it overlaps
// the allowlist. The non-global ranges are the IPv4 special-purpose blocks
// (this network, private, shared address space, loopback, link-local,
// documentation, benchmarking, multicast, and reserved) and all IPv6
// space outside global unicast 2000::/3, plus the IPv6 documentation block.
// An entry in these ranges would match LAN or local traffic and cause false
// alerts.
//
// A rejected line does not fail the feed. Parse returns an error only for a
// read error, a line longer than 64 KiB, or more entries than MaxEntries.
func Parse(r io.Reader, opt ParseOptions) (Result, error) {
	maxEntries := opt.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	allow := make([]netip.Prefix, 0, len(opt.Allowlist))
	for _, a := range opt.Allowlist {
		if a.IsValid() {
			allow = append(allow, a.Masked())
		}
	}

	var res Result
	seen := make(map[netip.Prefix]struct{})
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		res.Lines++
		raw := sc.Text()
		if res.Lines == 1 {
			raw = strings.TrimPrefix(raw, "\ufeff")
		}
		p, reason, ok := parseLine(raw)
		if !ok {
			continue
		}
		if reason == "" {
			reason = validate(p, allow, opt.AllowNonGlobal)
		}
		if reason != "" {
			res.reject(raw, reason)
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		if len(seen) == maxEntries {
			return Result{}, fmt.Errorf("%w: limit %d, exceeded at line %d", ErrTooManyEntries, maxEntries, res.Lines)
		}
		seen[p] = struct{}{}
		res.Prefixes = append(res.Prefixes, p)
	}
	if err := sc.Err(); err != nil {
		return Result{}, fmt.Errorf("read feed at line %d: %w", res.Lines+1, err)
	}
	slices.SortFunc(res.Prefixes, comparePrefix)
	return res, nil
}

func (r *Result) reject(raw, reason string) {
	r.RejectedTotal++
	if len(r.Rejected) >= MaxRejections {
		return
	}
	text := strings.TrimSpace(raw)
	if len(text) > maxRejectionText {
		text = text[:maxRejectionText]
	}
	r.Rejected = append(r.Rejected, Rejection{Line: r.Lines, Text: text, Reason: reason})
}

// parseLine returns ok=false for a line without an entry. For a line with an
// entry, it returns the canonical prefix, or a non-empty syntax reason.
func parseLine(raw string) (p netip.Prefix, reason string, ok bool) {
	line := strings.TrimSpace(raw)
	if line == "" || line[0] == '#' || line[0] == ';' {
		return netip.Prefix{}, "", false
	}
	if line[0] == '{' {
		var rec struct {
			CIDR string `json:"cidr"`
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return netip.Prefix{}, ReasonJSON, true
		}
		if rec.Type != "" {
			return netip.Prefix{}, "", false
		}
		if rec.CIDR == "" {
			return netip.Prefix{}, ReasonJSON + ": no cidr field", true
		}
		line = strings.TrimSpace(rec.CIDR)
	} else if i := strings.IndexAny(line, "#;"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if strings.ContainsAny(line, " \t") {
		return netip.Prefix{}, ReasonTrailing, true
	}
	p, reason = parseEntry(line)
	return p, reason, true
}

func parseEntry(s string) (netip.Prefix, string) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			if strings.Contains(s, "%") {
				return netip.Prefix{}, ReasonZone
			}
			return netip.Prefix{}, ReasonSyntax
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, ReasonSyntax
		}
		if a.Zone() != "" {
			return netip.Prefix{}, ReasonZone
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, ReasonNonGlobal + ": IPv4-mapped prefix shorter than /96"
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), ""
}

// Non-global ranges. See Parse.
var (
	nonGlobal4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	globalUnicast6 = netip.MustParsePrefix("2000::/3")
	documentation6 = netip.MustParsePrefix("2001:db8::/32")
)

func validate(p netip.Prefix, allow []netip.Prefix, allowNonGlobal bool) string {
	if p.Bits() == 0 {
		return ReasonDefault
	}
	if p.Addr().Is4() {
		if p.Bits() < 8 {
			return ReasonTooShort + ": shorter than /8"
		}
	} else if p.Bits() < 16 {
		return ReasonTooShort + ": shorter than /16"
	}
	if !allowNonGlobal {
		if r, ok := nonGlobalOverlap(p); ok {
			return ReasonNonGlobal + ": " + r
		}
	}
	for _, a := range allow {
		if p.Overlaps(a) {
			return ReasonAllowlist + ": " + a.String()
		}
	}
	return ""
}

func nonGlobalOverlap(p netip.Prefix) (string, bool) {
	if p.Addr().Is4() {
		for _, n := range nonGlobal4 {
			if p.Overlaps(n) {
				return n.String(), true
			}
		}
		return "", false
	}
	if !globalUnicast6.Contains(p.Addr()) {
		return "outside " + globalUnicast6.String(), true
	}
	if p.Overlaps(documentation6) {
		return documentation6.String(), true
	}
	return "", false
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}
