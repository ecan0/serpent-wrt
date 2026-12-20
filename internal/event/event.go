// SPDX-License-Identifier: GPL-2.0

// Package event defines the ECS subset that serpent writes. Detectors and
// system code make Events; sinks write them.
package event

import (
	"net/netip"
	"time"
)

// Kinds (event.kind).
const (
	KindAlert = "alert" // a detection
	KindEvent = "event" // health, heartbeat, and system events
)

// Actions (event.action). Detector actions equal the rule name.
const (
	ActionExtScan    = "ext_scan"
	ActionBruteForce = "brute_force"
	ActionFeedMatch  = "feed_match"
	ActionHeartbeat  = "heartbeat"
)

// Event is one ECS document. Field names follow ECS 8.x.
type Event struct {
	Timestamp   time.Time    `json:"@timestamp"`
	Event       Meta         `json:"event"`
	Rule        *Rule        `json:"rule,omitempty"`
	Network     *Network     `json:"network,omitempty"`
	Source      *Endpoint    `json:"source,omitempty"`
	Destination *Endpoint    `json:"destination,omitempty"`
	Threat      *Threat      `json:"threat,omitempty"`
	Observer    Observer     `json:"observer"`
	Serpent     *SerpentInfo `json:"serpent,omitempty"`
	Message     string       `json:"message,omitempty"`
}

// Meta is the ECS event field set.
type Meta struct {
	Kind     string     `json:"kind"`
	Category []string   `json:"category,omitempty"`
	Action   string     `json:"action"`
	Severity int        `json:"severity,omitempty"`
	Start    *time.Time `json:"start,omitempty"` // first observation in the window
	End      *time.Time `json:"end,omitempty"`   // last observation in the window
}

// Rule names the detector.
type Rule struct {
	Name string `json:"name"`
}

// Network describes the traffic.
type Network struct {
	Direction string `json:"direction"` // "inbound" or "outbound"
	Transport string `json:"transport,omitempty"`
}

// Endpoint is an ECS source or destination. Port is 0 when it does not apply.
type Endpoint struct {
	IP   netip.Addr `json:"ip,omitzero"`
	Port uint16     `json:"port,omitempty"`
	// Address replaces IP when a sink hides LAN identifiers: it holds a
	// keyed hash such as "lan-3f9a1c2b", and IP is left empty.
	Address string `json:"address,omitempty"`
}

// Threat holds feed and ATT&CK details.
type Threat struct {
	Indicator *Indicator `json:"indicator,omitempty"`
	Technique *Technique `json:"technique,omitempty"`
}

// Indicator is the feed entry that matched.
type Indicator struct {
	IP       netip.Addr `json:"ip,omitzero"`
	Provider string     `json:"provider"` // feed name
}

// Technique holds MITRE ATT&CK IDs.
type Technique struct {
	ID []string `json:"id"`
}

// Observer identifies this sensor.
type Observer struct {
	Type     string `json:"type"`    // "ids"
	Product  string `json:"product"` // "serpent"
	Version  string `json:"version"`
	Hostname string `json:"hostname,omitempty"`
}

// SerpentInfo holds serpent fields that have no ECS equivalent. Summary
// events use them: one event stands for Count observations in the window.
type SerpentInfo struct {
	// Count is the number of folded detections in a summary. Alerts leave it out.
	Count uint64 `json:"count,omitempty"`
	// Observations is the number of observations behind the event: ports probed
	// or attempts made, summed over the detections in a summary.
	Observations uint64   `json:"observations,omitempty"`
	Ports        []uint16 `json:"ports,omitempty"`   // distinct destination ports, capped
	Targets      int      `json:"targets,omitempty"` // distinct destination addresses
	WindowSec    int      `json:"window_seconds,omitempty"`
	Interface    string   `json:"interface,omitempty"`
	// Variant is the ext_scan variant: "slow" or "subnet". The basic check
	// leaves it out.
	Variant string `json:"variant,omitempty"`
	// SourcePrefix is the source network of a subnet scan, for example
	// "198.51.100.0/24". source.ip is then one member of the network.
	SourcePrefix string `json:"source_prefix,omitempty"`
	// Sources is the number of distinct sources of a subnet scan.
	Sources int `json:"sources,omitempty"`
	// ToolHint names the scan tool that the SYNs look like, for example
	// "nmap". It is a guess from TCP header fields that a tool can change.
	ToolHint string `json:"tool_hint,omitempty"`
}

// NewObserver returns the observer block for this build.
func NewObserver(version, hostname string) Observer {
	return Observer{Type: "ids", Product: "serpent", Version: version, Hostname: hostname}
}
