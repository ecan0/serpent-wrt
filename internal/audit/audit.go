// SPDX-License-Identifier: GPL-2.0

// Package audit checks how exposed a router is to the internet and how its
// configuration affects serpent. It reads UCI files and changes nothing.
package audit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ecan0/serpent-wrt/internal/config"
	"github.com/ecan0/serpent-wrt/internal/netdev"
	"github.com/ecan0/serpent-wrt/internal/uci"
)

// Result states.
const (
	OK   = "ok"
	Warn = "warn"
	Info = "info"
)

// Result is the outcome of one check.
type Result struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Env holds the inputs of the checks. Root is "/" on a router. Tests use a
// temp dir and replace the device lookups.
type Env struct {
	Root        string
	ZoneDevices func(ctx context.Context, zone string) ([]string, error)
	DeviceAddrs func(name string) ([]netip.Addr, error)
}

// System returns the environment of this host. The UCI files are read below
// root.
func System(root string) Env {
	resolver := netdev.Resolver{FirewallPath: configPath(root, "firewall"), Ubus: netdev.ExecUbus}
	return Env{Root: root, ZoneDevices: resolver.ZoneDevices, DeviceAddrs: netdev.DeviceAddrs}
}

// watched are the ports that a firewall rule from the WAN must not open.
var watched = []struct {
	port int
	name string
}{{22, "SSH"}, {80, "HTTP"}, {443, "HTTPS"}}

// Run runs all checks in order. It does not fail: a check whose input file is
// missing reports Info, and a file that does not parse reports Warn.
func Run(ctx context.Context, env Env) []Result {
	cfg, out := loadConfig(configPath(env.Root, "serpent"))
	fw := readFile(configPath(env.Root, "firewall"))
	db := readFile(configPath(env.Root, "dropbear"))
	up := readFile(configPath(env.Root, "upnpd"))
	devs, devErr := wanDevices(ctx, env, cfg)
	return append(out,
		cgnat(env, devs, devErr),
		wanInput(cfg.WANZone, fw),
		portForwards(cfg.WANZone, fw),
		wanServices(cfg.WANZone, fw),
		sshPassword(cfg.WANZone, db, fw),
		upnp(up),
		feeds(cfg),
		syslog(cfg),
	)
}

func configPath(root, name string) string {
	return filepath.Join(root, "etc", "config", name)
}

// loadConfig reads the serpent configuration. A missing file gives the
// defaults. A file that does not parse gives a Warn result.
func loadConfig(path string) (config.Config, []Result) {
	secs, err := uci.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return config.Default(), []Result{{"config", Info, "no serpent config at " + path + ": checks use the defaults"}}
	case err != nil:
		return config.Default(), []Result{configWarn(path, err)}
	}
	cfg, err := config.FromSections(secs)
	if err != nil {
		return cfg, []Result{configWarn(path, err)}
	}
	return cfg, nil
}

func configWarn(path string, err error) Result {
	msg := strings.ReplaceAll(err.Error(), "\n", "; ")
	return Result{"config", Warn, msg + ": checks use the defaults where a value is missing. Action: fix " + path + ", then run serpent doctor."}
}

// wanDevices returns the WAN devices. Explicit devices win over the zone, as in
// the daemon.
func wanDevices(ctx context.Context, env Env, cfg config.Config) ([]string, error) {
	if len(cfg.Devices) > 0 {
		return cfg.Devices, nil
	}
	return env.ZoneDevices(ctx, cfg.WANZone)
}

// file is a parsed UCI file, or the error that stopped the read.
type file struct {
	path string
	secs []uci.Section
	err  error
}

func readFile(path string) file {
	secs, err := uci.ReadFile(path)
	return file{path: path, secs: secs, err: err}
}

// skip is the result of a check whose input file cannot be read. A missing
// file is Info: this host has no such config.
func (f file) skip(name string) Result {
	if errors.Is(f.err, fs.ErrNotExist) {
		return Result{name, Info, "no config at " + f.path + ": check skipped"}
	}
	return Result{name, Warn, fmt.Sprintf("cannot read config: %v: check skipped. Action: fix the file, then run serpent audit again.", f.err)}
}

// cgnat warns when a WAN address is in carrier-grade NAT space. Then no scan
// from the internet reaches the router.
func cgnat(env Env, devs []string, devErr error) Result {
	const name = "cgnat"
	if len(devs) == 0 {
		detail := "no WAN device: carrier-grade NAT check skipped"
		if devErr != nil {
			detail += " (" + devErr.Error() + ")"
		}
		return Result{name, Info, detail}
	}
	var found, unread []string
	for _, n := range devs {
		addrs, err := env.DeviceAddrs(n)
		if err != nil {
			unread = append(unread, n)
			continue
		}
		for _, a := range addrs {
			if netdev.IsCGNAT(a) {
				found = append(found, n+" "+a.String())
			}
		}
	}
	if len(found) > 0 {
		return Result{name, Warn, fmt.Sprintf("WAN address in carrier-grade NAT (100.64.0.0/10): %s. Inbound internet scans cannot reach this router; detections show LAN and VPN activity only. Action: ask the ISP for a public IPv4 address.", strings.Join(found, ", "))}
	}
	if len(unread) == len(devs) {
		return Result{name, Info, "cannot read addresses of WAN devices " + strings.Join(unread, ", ") + ": check skipped"}
	}
	detail := "no carrier-grade NAT address on WAN"
	if len(unread) > 0 {
		detail += "; cannot read " + strings.Join(unread, ", ")
	}
	return Result{name, OK, detail}
}

// wanInput warns when the firewall zone of the WAN accepts input by default.
func wanInput(zone string, fw file) Result {
	const name = "wan_input"
	if fw.err != nil {
		return fw.skip(name)
	}
	for _, s := range fw.secs {
		if s.Type != "zone" || s.Option("name", "") != zone {
			continue
		}
		policy := s.Option("input", "")
		if strings.EqualFold(policy, "ACCEPT") {
			return Result{name, Warn, fmt.Sprintf("firewall zone %q has input ACCEPT: services on this router accept traffic from the internet by default. Action: set input to REJECT for zone %q and restart the firewall.", zone, zone)}
		}
		if policy == "" {
			policy = "not set"
		}
		return Result{name, OK, fmt.Sprintf("firewall zone %q input is %s", zone, policy)}
	}
	return Result{name, Info, fmt.Sprintf("no firewall zone %q: input policy not checked", zone)}
}

// portForwards lists the enabled DNAT forwards from the WAN. Each one makes a
// LAN service reachable from the internet.
func portForwards(zone string, fw file) Result {
	const name = "port_forwards"
	if fw.err != nil {
		return fw.skip(name)
	}
	fwds := forwards(zone, fw.secs)
	if len(fwds) == 0 {
		return Result{name, OK, fmt.Sprintf("no enabled DNAT port forward from zone %q", zone)}
	}
	parts := make([]string, 0, len(fwds))
	for _, f := range fwds {
		parts = append(parts, f.String())
	}
	return Result{name, Info, fmt.Sprintf("%d enabled DNAT port forward(s) from zone %q make LAN services reachable from the internet: %s", len(fwds), zone, strings.Join(parts, ", "))}
}

// wanServices warns when a firewall rule from the WAN accepts SSH, HTTP, or
// HTTPS.
func wanServices(zone string, fw file) Result {
	const name = "wan_services"
	if fw.err != nil {
		return fw.skip(name)
	}
	rules := wanRules(zone, fw.secs)
	var parts []string
	for _, w := range watched {
		if names := rules[w.port]; len(names) > 0 {
			parts = append(parts, fmt.Sprintf("%s (%d) by %s", w.name, w.port, strings.Join(names, ", ")))
		}
	}
	if len(parts) == 0 {
		return Result{name, OK, fmt.Sprintf("no rule accepts SSH, HTTP, or HTTPS input from zone %q", zone)}
	}
	return Result{name, Warn, fmt.Sprintf("rules accept input from zone %q on %s: SSH or LuCI is open to the internet. Action: delete these rules, or set src_ip in each one to your own address.", zone, strings.Join(parts, "; "))}
}

// sshPassword warns when SSH password logins can come from the internet. It
// notes password logins on the LAN when port 22 is closed to the WAN.
func sshPassword(zone string, db, fw file) Result {
	const name = "ssh_password"
	if db.err != nil {
		return db.skip(name)
	}
	if fw.err != nil {
		return fw.skip(name)
	}
	var sections, passwords bool
	for _, s := range db.secs {
		if s.Type != "dropbear" {
			continue
		}
		sections = true
		if on(s, "PasswordAuth", true) || on(s, "RootPasswordAuth", true) {
			passwords = true
		}
	}
	if !sections {
		return Result{name, Info, "no dropbear section: SSH password logins not checked"}
	}
	if !passwords {
		return Result{name, OK, "SSH password logins are off"}
	}
	var via []string
	via = append(via, wanRules(zone, fw.secs)[22]...)
	for _, f := range forwards(zone, fw.secs) {
		if portOpens(f.port, 22) {
			via = append(via, "port forward "+f.String())
		}
	}
	if len(via) > 0 {
		return Result{name, Warn, fmt.Sprintf("SSH password logins are on and port 22 is open from zone %q (%s): anyone on the internet can guess passwords. Action: set PasswordAuth and RootPasswordAuth to 'off' in dropbear and log in with keys.", zone, strings.Join(via, ", "))}
	}
	return Result{name, Info, fmt.Sprintf("SSH password logins are on; port 22 is not open from zone %q, so only hosts inside the network can try them", zone)}
}

// upnp notes that UPnP is on: LAN devices can then open ports on the router.
func upnp(up file) Result {
	const name = "upnp"
	if errors.Is(up.err, fs.ErrNotExist) {
		return Result{name, OK, "no upnpd config: UPnP is not set up"}
	}
	if up.err != nil {
		return up.skip(name)
	}
	for _, s := range up.secs {
		if s.Type == "upnpd" && s.Name == "config" && on(s, "enabled", false) {
			return Result{name, Info, "UPnP is enabled: LAN devices can open inbound ports on this router by themselves"}
		}
	}
	return Result{name, OK, "UPnP is off"}
}

// feeds notes that no threat feed is enabled. Feed matches cannot happen then.
func feeds(cfg config.Config) Result {
	const name = "feeds"
	var enabled []string
	for _, s := range cfg.Feeds.Sources {
		if s.Enabled {
			enabled = append(enabled, s.Name)
		}
	}
	if len(enabled) == 0 {
		return Result{name, Info, "no threat feed is enabled: feed matches cannot happen. Enable a feed in Settings."}
	}
	return Result{name, OK, "enabled: " + strings.Join(enabled, ", ")}
}

// syslog checks what the syslog sink sends off the router.
func syslog(cfg config.Config) Result {
	const name = "syslog_privacy"
	sl := cfg.Sinks.Syslog
	switch {
	case !sl.Enabled:
		return Result{name, OK, "syslog sink is off"}
	case sl.LANIdentifiers == "none":
		return Result{name, Warn, fmt.Sprintf("syslog sink sends LAN addresses to %s in clear (lan_identifiers none). Action: set lan_identifiers to 'hash' or 'omit'.", sl.Address)}
	case sl.Protocol != "tls":
		return Result{name, Info, fmt.Sprintf("syslog sink sends events over %s without encryption to %s. Use protocol tls if the server supports it.", sl.Protocol, sl.Address)}
	}
	return Result{name, OK, fmt.Sprintf("syslog sink sends events over tls to %s with lan_identifiers %s", sl.Address, sl.LANIdentifiers)}
}

// forward is an enabled DNAT port forward from the WAN. port is the external
// port list; "" means every port.
type forward struct {
	port, proto string
}

func (f forward) String() string {
	port := f.port
	if port == "" {
		port = "any"
	}
	return port + "/" + f.proto
}

// forwards returns the enabled DNAT redirects from zone.
func forwards(zone string, fw []uci.Section) []forward {
	var out []forward
	for _, s := range fw {
		if s.Type != "redirect" || !on(s, "enabled", true) || s.Option("src", "") != zone || s.Option("target", "DNAT") != "DNAT" {
			continue
		}
		proto := strings.Join(strings.Fields(s.Option("proto", "tcpudp")), ",")
		out = append(out, forward{port: s.Option("src_dport", ""), proto: proto})
	}
	return out
}

// wanRules maps each watched port to the names of the enabled rules that
// accept tcp or udp input from zone on that port.
func wanRules(zone string, fw []uci.Section) map[int][]string {
	out := map[int][]string{}
	for _, s := range fw {
		if s.Type != "rule" || !on(s, "enabled", true) || s.Option("src", "") != zone ||
			s.Option("dest", "") != "" || !strings.EqualFold(s.Option("target", ""), "ACCEPT") ||
			!transport(s.Option("proto", "")) {
			continue
		}
		for _, w := range watched {
			if portOpens(s.Option("dest_port", ""), w.port) {
				out[w.port] = append(out[w.port], ruleName(s))
			}
		}
	}
	return out
}

// transport reports whether a firewall proto option names tcp or udp.
func transport(proto string) bool {
	for _, p := range strings.Fields(proto) {
		switch p {
		case "tcp", "udp", "tcpudp":
			return true
		}
	}
	return false
}

func ruleName(s uci.Section) string {
	if n := s.Option("name", ""); n != "" {
		return n
	}
	return "unnamed rule"
}

// on reports whether a boolean UCI option is set. def applies when the option
// is absent.
func on(s uci.Section, key string, def bool) bool {
	v, ok := s.Options[key]
	if !ok {
		return def
	}
	switch strings.ToLower(v) {
	case "1", "on", "yes", "true", "enabled":
		return true
	}
	return false
}

// portOpens reports whether a port list, such as "22", "80 443", or
// "1000-2000", includes port. An empty list means every port.
func portOpens(list string, port int) bool {
	fields := strings.Fields(list)
	if len(fields) == 0 {
		return true
	}
	for _, f := range fields {
		lo, hi, ok := strings.Cut(f, "-")
		if !ok {
			hi = lo
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 == nil && err2 == nil && a <= port && port <= b {
			return true
		}
	}
	return false
}
