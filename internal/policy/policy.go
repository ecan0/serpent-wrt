// SPDX-License-Identifier: GPL-2.0

// Package policy turns detections into events. It drops suppressed and
// router-own sources, sends the first detection of a key at once, and folds
// later detections of the same key into one summary at the end of the
// summary window. It is not safe for concurrent use.
package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ecan0/serpent-wrt/internal/analyzer"
	"github.com/ecan0/serpent-wrt/internal/event"
)

// Config holds the policy settings.
type Config struct {
	SummaryWindow time.Duration
	Suppress      []netip.Prefix // sources that never make an event
}

// DefaultConfig returns the defaults of the UCI configuration.
func DefaultConfig() Config { return Config{SummaryWindow: 5 * time.Minute} }

// maxSummaryPorts caps the port list of a summary event.
const maxSummaryPorts = 32

// maxKeys bounds the open summary windows.
const maxKeys = 4096

// Policy holds the open summary windows.
type Policy struct {
	cfg       Config
	observer  event.Observer
	feedNames func(mask uint32) []string
	local     map[netip.Addr]bool
	open      map[key]*window

	// Suppressed counts detections dropped by the suppress list or because
	// the source is a router address.
	Suppressed uint64
}

type key struct {
	rule      string
	direction string
	variant   string // VariantSubnet, else empty
	src, dst  netip.Addr
	port      uint16
}

type window struct {
	first analyzer.Detection
	start time.Time
	last  time.Time
	extra int // detections after the first
	// continuing is set when the source stayed active in this window.
	continuing bool
	ports      map[uint16]bool
	targets    int
	sources    int
	feedMask   uint32
	count      int
}

// New returns a Policy. feedNames maps a feed bit mask to feed names.
func New(cfg Config, observer event.Observer, feedNames func(uint32) []string) *Policy {
	if feedNames == nil {
		feedNames = func(uint32) []string { return nil }
	}
	return &Policy{cfg: cfg, observer: observer, feedNames: feedNames, local: map[netip.Addr]bool{}, open: map[key]*window{}}
}

// SetLocalAddrs sets the router's own addresses. Detections from them are dropped.
func (p *Policy) SetLocalAddrs(addrs []netip.Addr) {
	p.local = make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		p.local[a.Unmap()] = true
	}
}

// Handle returns the events for d: one alert for the first detection of a key
// in a summary window, none for later detections in that window.
func (p *Policy) Handle(d analyzer.Detection) []event.Event {
	if p.suppressed(d.Source) {
		p.Suppressed++
		return nil
	}
	k := key{rule: d.Rule, direction: d.Direction, src: d.Source}
	switch d.Rule {
	case analyzer.RuleFeedMatch:
		k.dst = d.Destination
		if d.Direction == "outbound" {
			k.port = d.DestinationPort
		}
	case analyzer.RuleExtScan:
		// A subnet scan keys on its network, so its members give one alert.
		// A slow scan keeps the source key and folds into the window of a
		// basic scan from the same source.
		if d.Variant == analyzer.VariantSubnet {
			k.variant, k.src = d.Variant, d.SourcePrefix.Addr()
		}
	}
	// brute_force and ext_scan key on the source only. A sweep of one port on
	// several addresses fires brute_force for each port, so a key with the port
	// gave one alert for each port of a sweep. The summary lists the ports.
	var out []event.Event
	if w := p.open[k]; w != nil {
		if d.Time.Sub(w.start) < p.cfg.SummaryWindow {
			w.add(d)
			return nil
		}
		// The window ended before this detection: close it first.
		if w.extra > 0 {
			out = append(out, p.summary(w, d.Time))
		}
		delete(p.open, k)
	}
	if len(p.open) >= maxKeys {
		p.evictOldest()
	}
	w := &window{first: d, start: d.Time, last: d.Time, ports: map[uint16]bool{}, continuing: d.Continuing}
	w.merge(d)
	p.open[k] = w
	if d.Continuing {
		// The source was alerted earlier and is still active: no new alert.
		return out
	}
	return append(out, p.alert(d))
}

// Flush closes the windows that ended at now and returns one summary event
// for each window that had more detections after the first.
func (p *Policy) Flush(now time.Time) []event.Event {
	var out []event.Event
	for k, w := range p.open {
		if now.Sub(w.start) < p.cfg.SummaryWindow {
			continue
		}
		if w.extra > 0 {
			out = append(out, p.summary(w, now))
		}
		delete(p.open, k)
	}
	slices.SortFunc(out, func(a, b event.Event) int { return a.Timestamp.Compare(b.Timestamp) })
	return out
}

// Close ends every open window at now and returns one summary event for each
// window that had more detections after the first. The daemon calls it when it
// stops. Each summary has the stop time as its time, not a time in the future.
func (p *Policy) Close(now time.Time) []event.Event {
	var out []event.Event
	for k, w := range p.open {
		if w.extra > 0 {
			out = append(out, p.summary(w, now))
		}
		delete(p.open, k)
	}
	slices.SortFunc(out, func(a, b event.Event) int { return a.Timestamp.Compare(b.Timestamp) })
	return out
}

// Open returns the number of open summary windows, for status.
func (p *Policy) Open() int { return len(p.open) }

func (p *Policy) suppressed(src netip.Addr) bool {
	src = src.Unmap()
	if p.local[src] {
		return true
	}
	for _, pfx := range p.cfg.Suppress {
		if pfx.Contains(src) {
			return true
		}
	}
	return false
}

func (p *Policy) evictOldest() {
	var (
		oldest key
		at     time.Time
		found  bool
	)
	for k, w := range p.open {
		if !found || w.last.Before(at) {
			oldest, at, found = k, w.last, true
		}
	}
	delete(p.open, oldest)
}

func (w *window) add(d analyzer.Detection) {
	w.extra++
	w.last = d.Time
	if d.Continuing {
		w.continuing = true
	}
	w.merge(d)
}

func (w *window) merge(d analyzer.Detection) {
	w.count += d.Count
	w.feedMask |= d.FeedMask
	if d.Targets > w.targets {
		w.targets = d.Targets
	}
	if d.Sources > w.sources {
		w.sources = d.Sources
	}
	for _, pt := range d.Ports {
		if len(w.ports) < maxSummaryPorts {
			w.ports[pt] = true
		}
	}
	if d.DestinationPort != 0 && len(w.ports) < maxSummaryPorts && d.Rule != analyzer.RuleExtScan {
		w.ports[d.DestinationPort] = true
	}
}

// alert makes the event for the first detection of a window.
func (p *Policy) alert(d analyzer.Detection) event.Event {
	e := p.base(d, d.Time)
	e.Serpent = &event.SerpentInfo{
		Observations: uint64(d.Count), Ports: capPorts(d.Ports), Targets: d.Targets,
		WindowSec: int(p.cfg.SummaryWindow / time.Second), Interface: d.Interface,
	}
	variantInfo(e.Serpent, d, d.Sources)
	e.Message = message(d, p.feedNames(d.FeedMask))
	return e
}

// variantInfo sets the ext_scan variant and tool hint fields of s.
func variantInfo(s *event.SerpentInfo, d analyzer.Detection, sources int) {
	s.Variant = d.Variant
	s.ToolHint = d.ToolHint
	if d.SourcePrefix.IsValid() {
		s.SourcePrefix = d.SourcePrefix.String()
		s.Sources = sources
	}
}

// origin is the source text of a summary: the network of a subnet scan, else
// the source address.
func origin(d analyzer.Detection) string {
	if d.SourcePrefix.IsValid() {
		return d.SourcePrefix.String()
	}
	return d.Source.String()
}

// summary makes the event that folds the later detections of a window.
func (p *Policy) summary(w *window, now time.Time) event.Event {
	d := w.first
	e := p.base(d, now)
	start, end := w.start, w.last
	e.Event.Start, e.Event.End = &start, &end
	ports := make([]uint16, 0, len(w.ports))
	for pt := range w.ports {
		ports = append(ports, pt)
	}
	slices.Sort(ports)
	e.Serpent = &event.SerpentInfo{
		Count: uint64(w.extra), Observations: uint64(w.count), Ports: ports, Targets: w.targets,
		WindowSec: int(p.cfg.SummaryWindow / time.Second), Interface: d.Interface,
	}
	variantInfo(e.Serpent, d, w.sources)
	if names := p.feedNames(w.feedMask); len(names) > 0 && e.Threat != nil && e.Threat.Indicator != nil {
		e.Threat.Indicator.Provider = strings.Join(names, ",")
	}
	if w.continuing {
		e.Message = fmt.Sprintf("summary: %s from %s still active: %d more detection(s) between %s and %s",
			d.Rule, origin(d), w.extra, start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339))
	} else {
		e.Message = fmt.Sprintf("summary: %d more %s detection(s) from %s between %s and %s",
			w.extra, d.Rule, origin(d), start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339))
	}
	return e
}

func (p *Policy) base(d analyzer.Detection, ts time.Time) event.Event {
	e := event.Event{
		Timestamp: ts,
		Event: event.Meta{
			Kind:     event.KindAlert,
			Category: []string{"network", "intrusion_detection"},
			Action:   d.Rule,
			Severity: severity(d),
		},
		Rule:     &event.Rule{Name: d.Rule},
		Network:  &event.Network{Direction: d.Direction, Transport: d.Transport},
		Source:   &event.Endpoint{IP: d.Source},
		Observer: p.observer,
		Threat:   &event.Threat{Technique: &event.Technique{ID: techniques(d)}},
	}
	if d.Destination.IsValid() || d.DestinationPort != 0 {
		e.Destination = &event.Endpoint{IP: d.Destination, Port: d.DestinationPort}
	}
	if d.Rule == analyzer.RuleFeedMatch {
		ind := d.Source
		if d.Direction == "outbound" {
			ind = d.Destination
		}
		e.Threat.Indicator = &event.Indicator{IP: ind, Provider: strings.Join(p.feedNames(d.FeedMask), ",")}
	}
	return e
}

func severity(d analyzer.Detection) int {
	switch {
	case d.Rule == analyzer.RuleFeedMatch && d.Direction == "outbound":
		return 7
	case d.Rule == analyzer.RuleBruteForce:
		return 5
	case d.Rule == analyzer.RuleFeedMatch:
		return 4
	}
	return 3
}

func techniques(d analyzer.Detection) []string {
	switch {
	case d.Rule == analyzer.RuleExtScan:
		return []string{"T1595", "T1046"}
	case d.Rule == analyzer.RuleBruteForce:
		return []string{"T1110"}
	case d.Direction == "outbound":
		return []string{"T1071"}
	}
	return []string{"T1595"}
}

func message(d analyzer.Detection, feeds []string) string {
	switch d.Rule {
	case analyzer.RuleExtScan:
		var m string
		switch d.Variant {
		case analyzer.VariantSlow:
			m = fmt.Sprintf("slow scan: %s probed %d ports on %s", d.Source, d.Count, d.Destination)
		case analyzer.VariantSubnet:
			m = fmt.Sprintf("subnet scan: %d sources in %s probed %d ports on %s",
				d.Sources, d.SourcePrefix, d.Count, d.Destination)
		default:
			m = fmt.Sprintf("%s probed %d ports on %s", d.Source, d.Count, d.Destination)
		}
		if d.ToolHint != "" {
			m += " (looks like " + d.ToolHint + ")"
		}
		return m
	case analyzer.RuleBruteForce:
		if d.Targets > 1 {
			return fmt.Sprintf("%s tried port %d on %d hosts", d.Source, d.DestinationPort, d.Targets)
		}
		return fmt.Sprintf("%s made %d connection attempts to port %d", d.Source, d.Count, d.DestinationPort)
	}
	list := strings.Join(feeds, ",")
	if d.Direction == "outbound" {
		return fmt.Sprintf("%s contacted %s (feed %s)", d.Source, d.Destination, list)
	}
	return fmt.Sprintf("traffic from %s (feed %s)", d.Source, list)
}

func capPorts(ports []uint16) []uint16 {
	if len(ports) > maxSummaryPorts {
		return ports[:maxSummaryPorts]
	}
	return ports
}
