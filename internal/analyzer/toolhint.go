// SPDX-License-Identifier: GPL-2.0

package analyzer

import "github.com/ecan0/serpent-wrt/internal/sensor"

// TCP option kind of the maximum segment size.
const tcpOptMSS = 2

// toolRule is the SYN shape of one scan tool in raw-packet mode. The rows
// come from the tool source code. No common Linux, Windows, or macOS stack
// sends a SYN with window 1024, and each of them sends options.
type toolRule struct {
	name   string
	window uint16
	hlen   uint8
	opt0   uint8
}

var toolRules = [...]toolRule{
	// nmap 7.95 -sS: window 1024, one MSS option (header 24 bytes).
	{"nmap", 1024, 24, tcpOptMSS},
	// masscan 1.3.2: window 1024, no options (header 20 bytes).
	{"masscan", 1024, 20, 0},
}

// toolHint returns the name of the scan tool that a SYN looks like, or ""
// when the observation is not a SYN or matches no rule. A connect() scan
// uses the SYN of the host stack, so it gets no hint.
func toolHint(o sensor.Observation) string {
	if o.Kind != "tcp_syn" {
		return ""
	}
	for _, r := range toolRules {
		if o.TCPWindow == r.window && o.TCPHeaderLen == r.hlen && o.TCPOpt0 == r.opt0 {
			return r.name
		}
	}
	return ""
}
