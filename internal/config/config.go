// SPDX-License-Identifier: GPL-2.0

// Package config loads /etc/config/serpent.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/ecan0/serpent-wrt/internal/analyzer"
	"github.com/ecan0/serpent-wrt/internal/bpf"
	"github.com/ecan0/serpent-wrt/internal/feed"
	"github.com/ecan0/serpent-wrt/internal/policy"
	"github.com/ecan0/serpent-wrt/internal/uci"
)

// DefaultPath is the UCI file on OpenWrt.
const DefaultPath = "/etc/config/serpent"

// MinFeedRefresh is the shortest refresh interval for a feed.
const MinFeedRefresh = 15 * time.Minute

// Config is the daemon configuration.
type Config struct {
	Enabled      bool
	Mode         string // "detect" (the only mode before blocking exists)
	LogLevel     slog.Level
	WANZone      string   // firewall zone whose networks give the WAN devices
	Devices      []string // explicit WAN devices; when set, WANZone is not used
	LANZone      string   // firewall zone for outbound feed matches; "" turns the LAN hook off
	LANDevices   []string // explicit LAN devices; when set, LANZone is not used
	StatusListen string   // loopback address of the status API
	Hostname     string   // observer.hostname; "" means the system host name

	Sensor    bpf.Params
	Detectors analyzer.Config
	Policy    policy.Config
	Feeds     FeedsConfig
	Sinks     SinksConfig
}

// FeedsConfig holds the threat feeds.
type FeedsConfig struct {
	Sources    []feed.Source // all known feeds, enabled or not
	MaxEntries int           // per feed
	CacheDir   string
	Allowlist  []netip.Prefix // feed entries that overlap these are rejected
}

// SinksConfig holds the outputs.
type SinksConfig struct {
	JSONLog   JSONLogConfig
	Syslog    SyslogConfig
	Heartbeat time.Duration // 0 turns heartbeat events off
}

// JSONLogConfig is the local NDJSON event log (in RAM by default).
type JSONLogConfig struct {
	Enabled  bool
	Path     string
	MaxBytes int64
}

// SyslogConfig is the optional syslog output. It is off by default.
type SyslogConfig struct {
	Enabled        bool
	Protocol       string // "udp", "tcp", or "tls"
	Address        string // host:port
	CAFile         string
	ServerName     string
	Facility       string
	Format         string // "rfc5424" (default) or "bsd"
	Framing        string // "octet-counting" (default) or "lf"; tcp and tls only
	LANIdentifiers string // "none", "omit", or "hash"
}

// Default returns the built-in defaults.
func Default() Config {
	c := Config{
		Enabled:      true,
		Mode:         "detect",
		LogLevel:     slog.LevelInfo,
		WANZone:      "wan",
		LANZone:      "lan",
		StatusListen: "127.0.0.1:9737",
		Sensor:       bpf.DefaultParams(),
		Detectors:    analyzer.DefaultConfig(),
		Policy:       policy.DefaultConfig(),
		Feeds: FeedsConfig{
			Sources:    feed.Catalog(),
			MaxEntries: feed.DefaultMaxEntries,
			CacheDir:   "/tmp/serpent/feeds",
		},
		Sinks: SinksConfig{
			JSONLog:   JSONLogConfig{Enabled: true, Path: "/tmp/serpent/events.json", MaxBytes: 1 << 20},
			Syslog:    SyslogConfig{Protocol: "udp", Facility: "local0", Format: "rfc5424", Framing: "octet-counting", LANIdentifiers: "hash"},
			Heartbeat: 5 * time.Minute,
		},
	}
	c.Detectors.Refresh = c.Policy.SummaryWindow / 2
	return c
}

// NeedsRestart reports whether next changes a setting that a running daemon
// cannot apply in place. Only the settings listed here change in place, so a
// new field needs a restart until someone adds it.
func (c Config) NeedsRestart(next Config) bool {
	c.LogLevel = next.LogLevel
	c.WANZone, c.Devices = next.WANZone, next.Devices
	c.LANZone, c.LANDevices = next.LANZone, next.LANDevices
	return !reflect.DeepEqual(c, next)
}

// Load reads path. A missing section or option keeps its default.
func Load(path string) (Config, error) {
	secs, err := uci.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return FromSections(secs)
}

// FromSections builds a Config from parsed UCI sections.
func FromSections(secs []uci.Section) (Config, error) {
	c := Default()
	var errs []error
	for _, s := range secs {
		p := parser{sec: s}
		switch {
		case s.Type == "serpent" && s.Name == "main":
			c.main(&p)
		case s.Type == "sensor" && s.Name == "sensor":
			c.sensor(&p)
		case s.Type == "detector":
			c.detector(&p)
		case s.Type == "policy" && s.Name == "policy":
			c.policy(&p)
		case s.Type == "feeds" && s.Name == "feeds":
			c.feedsGlobal(&p)
		case s.Type == "feed":
			c.feed(&p)
		case s.Type == "sink":
			c.sink(&p)
		}
		errs = append(errs, p.errs...)
	}
	// Continuing detections come twice per summary window.
	c.Detectors.Refresh = c.Policy.SummaryWindow / 2
	errs = append(errs, c.validate())
	return c, errors.Join(errs...)
}

func (c *Config) main(p *parser) {
	c.Enabled = p.bool("enabled", c.Enabled)
	c.Mode = p.str("mode", c.Mode)
	if err := c.LogLevel.UnmarshalText([]byte(p.str("log_level", "info"))); err != nil {
		p.fail("log_level: %v", err)
	}
	c.WANZone = p.str("wan_zone", c.WANZone)
	c.Devices = p.sec.Lists["device"]
	c.LANZone = p.str("lan_zone", c.LANZone)
	c.LANDevices = p.sec.Lists["lan_device"]
	c.StatusListen = p.str("status_listen", c.StatusListen)
	c.Hostname = p.str("hostname", c.Hostname)
}

func (c *Config) sensor(p *parser) {
	s := &c.Sensor
	s.RatePerSource = p.uint("rate_per_source", s.RatePerSource)
	s.BurstPerSource = p.uint("burst_per_source", s.BurstPerSource)
	s.GlobalPerSecond = p.uint("global_events_per_second", s.GlobalPerSecond)
	s.RepeatWindow = p.seconds("repeat_window_seconds", s.RepeatWindow)
	s.FeedV4Max = uint32(p.uint("feed_v4_max", uint64(s.FeedV4Max)))
	s.FeedV6Max = uint32(p.uint("feed_v6_max", uint64(s.FeedV6Max)))
}

func (c *Config) detector(p *parser) {
	d := &c.Detectors
	switch p.sec.Name {
	case analyzer.RuleExtScan:
		d.ExtScan.Enabled = p.bool("enabled", d.ExtScan.Enabled)
		d.ExtScan.DistinctPorts = p.int("distinct_ports", d.ExtScan.DistinctPorts)
		d.ExtScan.Window = p.seconds("window_seconds", d.ExtScan.Window)
		d.ExtScan.SlowPorts = p.int("slow_ports", d.ExtScan.SlowPorts)
		d.ExtScan.SlowWindow = p.seconds("slow_window_seconds", d.ExtScan.SlowWindow)
		d.ExtScan.SubnetPorts = p.int("subnet_ports", d.ExtScan.SubnetPorts)
	case analyzer.RuleBruteForce:
		d.BruteForce.Enabled = p.bool("enabled", d.BruteForce.Enabled)
		d.BruteForce.Attempts = p.int("attempts", d.BruteForce.Attempts)
		d.BruteForce.DistinctHosts = p.int("distinct_hosts", d.BruteForce.DistinctHosts)
		d.BruteForce.Window = p.seconds("window_seconds", d.BruteForce.Window)
	case analyzer.RuleFeedMatch:
		d.FeedMatch.Enabled = p.bool("enabled", d.FeedMatch.Enabled)
	default:
		p.fail("detector %q: unknown detector", p.sec.Name)
	}
}

func (c *Config) policy(p *parser) {
	c.Policy.SummaryWindow = p.seconds("summary_window_seconds", c.Policy.SummaryWindow)
	c.Policy.Suppress = p.prefixes("suppress")
}

func (c *Config) feedsGlobal(p *parser) {
	c.Feeds.MaxEntries = p.int("max_entries", c.Feeds.MaxEntries)
	c.Feeds.CacheDir = p.str("cache_dir", c.Feeds.CacheDir)
	c.Feeds.Allowlist = p.prefixes("allow")
}

// feed applies a `config feed '<name>'` section. A section that names a
// built-in feed (with '_' for '-') changes it; another name adds a feed.
func (c *Config) feed(p *parser) {
	name := p.sec.Name
	if name == "" {
		p.fail("feed section without a name")
		return
	}
	idx := -1
	for i, s := range c.Feeds.Sources {
		if strings.ReplaceAll(s.Name, "-", "_") == strings.ReplaceAll(name, "-", "_") {
			idx = i
			break
		}
	}
	if idx < 0 {
		c.Feeds.Sources = append(c.Feeds.Sources, feed.Source{Name: name, Refresh: 6 * time.Hour})
		idx = len(c.Feeds.Sources) - 1
	}
	s := &c.Feeds.Sources[idx]
	s.Enabled = p.bool("enabled", s.Enabled)
	s.URL = p.str("url", s.URL)
	s.SHA256 = p.str("sha256", s.SHA256)
	s.Refresh = p.seconds("refresh_seconds", s.Refresh)
	s.MaxBytes = int64(p.uint("max_bytes", uint64(max(s.MaxBytes, 0))))
	s.License = p.str("license", s.License)
}

func (c *Config) sink(p *parser) {
	switch p.sec.Name {
	case "json":
		j := &c.Sinks.JSONLog
		j.Enabled = p.bool("enabled", j.Enabled)
		j.Path = p.str("path", j.Path)
		j.MaxBytes = int64(p.uint("max_bytes", uint64(j.MaxBytes)))
	case "syslog":
		s := &c.Sinks.Syslog
		s.Enabled = p.bool("enabled", s.Enabled)
		s.Protocol = p.str("protocol", s.Protocol)
		s.Address = p.str("address", s.Address)
		s.CAFile = p.str("ca_file", s.CAFile)
		s.ServerName = p.str("server_name", s.ServerName)
		s.Facility = p.str("facility", s.Facility)
		s.Format = p.str("format", "rfc5424")
		s.Framing = p.str("framing", "octet-counting")
		s.LANIdentifiers = p.str("lan_identifiers", s.LANIdentifiers)
	case "heartbeat":
		c.Sinks.Heartbeat = p.seconds("interval_seconds", c.Sinks.Heartbeat)
	default:
		p.fail("sink %q: unknown sink", p.sec.Name)
	}
}

func (c *Config) validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.Mode != "detect" {
		fail("mode %q: only \"detect\" is supported", c.Mode)
	}
	if len(c.Devices) == 0 && c.WANZone == "" {
		fail("set wan_zone or at least one device")
	}
	if ap, err := netip.ParseAddrPort(c.StatusListen); err != nil {
		fail("status_listen: %v", err)
	} else if !ap.Addr().IsLoopback() {
		fail("status_listen %s: must be a loopback address", c.StatusListen)
	}
	s := c.Sensor
	if s.RatePerSource == 0 || s.BurstPerSource == 0 || s.GlobalPerSecond == 0 || s.RepeatWindow <= 0 ||
		s.FeedV4Max == 0 || s.FeedV6Max == 0 {
		fail("sensor values must be greater than 0")
	}
	d := c.Detectors
	if n := d.ExtScan.DistinctPorts; n < 2 || n > analyzer.MaxValues || d.ExtScan.Window <= 0 {
		fail("ext_scan: distinct_ports must be 2 to %d and window_seconds more than 0", analyzer.MaxValues)
	}
	if n := d.ExtScan.SlowPorts; n != 0 && (n < 2 || n > analyzer.MaxVariantPorts || d.ExtScan.SlowWindow <= d.ExtScan.Window) {
		fail("ext_scan: slow_ports must be 0, or 2 to %d with slow_window_seconds more than window_seconds", analyzer.MaxVariantPorts)
	}
	if n := d.ExtScan.SubnetPorts; n != 0 && (n < 2 || n > analyzer.MaxVariantPorts) {
		fail("ext_scan: subnet_ports must be 0, or 2 to %d", analyzer.MaxVariantPorts)
	}
	if b := d.BruteForce; min(b.Attempts, b.DistinctHosts) < 2 || max(b.Attempts, b.DistinctHosts) > analyzer.MaxValues || b.Window <= 0 {
		fail("brute_force: attempts and distinct_hosts must be 2 to %d, window_seconds more than 0", analyzer.MaxValues)
	}
	if c.Policy.SummaryWindow <= 0 {
		fail("policy: summary_window_seconds must be more than 0")
	}
	if c.Feeds.MaxEntries <= 0 {
		fail("feeds: max_entries must be more than 0")
	}
	for _, f := range c.Feeds.Sources {
		if !f.Enabled {
			continue
		}
		if err := f.Validate(); err != nil {
			fail("feed %s: %v", f.Name, err)
		}
		if !strings.HasPrefix(f.URL, "https://") {
			fail("feed %s: url must use https", f.Name)
		}
		if f.Refresh < MinFeedRefresh {
			fail("feed %s: refresh_seconds must be %d or more", f.Name, int(MinFeedRefresh/time.Second))
		}
	}
	if len(c.Feeds.Sources) > bpf.MaxFeeds {
		fail("feeds: at most %d feeds", bpf.MaxFeeds)
	}
	if c.Sinks.JSONLog.Enabled && (c.Sinks.JSONLog.Path == "" || c.Sinks.JSONLog.MaxBytes < 4096) {
		fail("sink json: set path and max_bytes of 4096 or more")
	}
	if sl := c.Sinks.Syslog; sl.Enabled {
		switch sl.Protocol {
		case "udp", "tcp", "tls":
		default:
			fail("sink syslog: protocol %q must be udp, tcp, or tls", sl.Protocol)
		}
		if _, _, err := splitHostPort(sl.Address); err != nil {
			fail("sink syslog: address: %v", err)
		}
		switch sl.Format {
		case "rfc5424", "bsd":
		default:
			fail("sink syslog: format %q must be rfc5424 or bsd", sl.Format)
		}
		switch sl.Framing {
		case "octet-counting", "lf":
		default:
			fail("sink syslog: framing %q must be octet-counting or lf", sl.Framing)
		}
		switch sl.LANIdentifiers {
		case "none", "omit", "hash":
		default:
			fail("sink syslog: lan_identifiers %q must be none, omit, or hash", sl.LANIdentifiers)
		}
	}
	if c.Sinks.Heartbeat < 0 {
		fail("heartbeat: interval_seconds must not be negative")
	}
	return errors.Join(errs...)
}

func splitHostPort(addr string) (string, int, error) {
	i := strings.LastIndexByte(addr, ':')
	if i <= 0 {
		return "", 0, fmt.Errorf("%q: want host:port", addr)
	}
	port, err := strconv.Atoi(addr[i+1:])
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("%q: bad port", addr)
	}
	return strings.Trim(addr[:i], "[]"), port, nil
}

// parser reads typed options from one section and collects errors.
type parser struct {
	sec  uci.Section
	errs []error
}

func (p *parser) fail(format string, a ...any) {
	p.errs = append(p.errs, fmt.Errorf(format, a...))
}

func (p *parser) label(key string) string {
	if p.sec.Name != "" {
		return p.sec.Type + " " + p.sec.Name + ": " + key
	}
	return p.sec.Type + ": " + key
}

func (p *parser) str(key, def string) string { return p.sec.Option(key, def) }

func (p *parser) bool(key string, def bool) bool {
	v, ok := p.sec.Options[key]
	if !ok {
		return def
	}
	switch strings.ToLower(v) {
	case "1", "on", "yes", "true", "enabled":
		return true
	case "0", "off", "no", "false", "disabled":
		return false
	}
	p.fail("%s: %q is not a boolean", p.label(key), v)
	return def
}

func (p *parser) uint(key string, def uint64) uint64 {
	v, ok := p.sec.Options[key]
	if !ok || v == "" {
		return def
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		p.fail("%s: %q is not a whole number", p.label(key), v)
		return def
	}
	return n
}

func (p *parser) int(key string, def int) int {
	n := p.uint(key, uint64(max(def, 0)))
	if n > 1<<31 {
		p.fail("%s: too large", p.label(key))
		return def
	}
	return int(n)
}

func (p *parser) seconds(key string, def time.Duration) time.Duration {
	return time.Duration(p.uint(key, uint64(def/time.Second))) * time.Second
}

func (p *parser) prefixes(key string) []netip.Prefix {
	var out []netip.Prefix
	for _, v := range p.sec.Lists[key] {
		pfx, err := netip.ParsePrefix(v)
		if err != nil {
			a, aerr := netip.ParseAddr(v)
			if aerr != nil {
				p.fail("%s: %q is not an address or prefix", p.label(key), v)
				continue
			}
			pfx = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, pfx.Masked())
	}
	return out
}
