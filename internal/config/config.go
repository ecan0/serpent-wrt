// SPDX-License-Identifier: GPL-2.0

// Package config loads /etc/config/serpent.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ecan0/serpent-wrt/internal/bpf"
	"github.com/ecan0/serpent-wrt/internal/uci"
)

// DefaultPath is the UCI file on OpenWrt.
const DefaultPath = "/etc/config/serpent"

// Config is the daemon configuration.
type Config struct {
	Enabled      bool
	Mode         string // "detect" (the only mode before blocking exists)
	LogLevel     slog.Level
	WANZone      string   // firewall zone whose networks give the WAN devices
	Devices      []string // explicit devices; when set, WANZone is not used
	StatusListen string   // loopback address of the status API
	Sensor       bpf.Params
}

// Default returns the built-in defaults.
func Default() Config {
	return Config{
		Enabled:      true,
		Mode:         "detect",
		LogLevel:     slog.LevelInfo,
		WANZone:      "wan",
		StatusListen: "127.0.0.1:9737",
		Sensor:       bpf.DefaultParams(),
	}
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
		switch {
		case s.Type == "serpent" && s.Name == "main":
			errs = append(errs, c.main(s))
		case s.Type == "sensor" && s.Name == "sensor":
			errs = append(errs, c.sensor(s))
		}
	}
	errs = append(errs, c.validate())
	return c, errors.Join(errs...)
}

func (c *Config) main(s uci.Section) error {
	var errs []error
	c.Enabled = parseBool(s.Option("enabled", "1"), &errs, "enabled")
	c.Mode = s.Option("mode", c.Mode)
	if err := c.LogLevel.UnmarshalText([]byte(s.Option("log_level", "info"))); err != nil {
		errs = append(errs, fmt.Errorf("log_level: %w", err))
	}
	c.WANZone = s.Option("wan_zone", c.WANZone)
	c.Devices = s.Lists["device"]
	c.StatusListen = s.Option("status_listen", c.StatusListen)
	return errors.Join(errs...)
}

func (c *Config) sensor(s uci.Section) error {
	var errs []error
	p := &c.Sensor
	p.RatePerSource = parseUint(s.Option("rate_per_source", ""), p.RatePerSource, &errs, "rate_per_source")
	p.BurstPerSource = parseUint(s.Option("burst_per_source", ""), p.BurstPerSource, &errs, "burst_per_source")
	p.GlobalPerSecond = parseUint(s.Option("global_events_per_second", ""), p.GlobalPerSecond, &errs, "global_events_per_second")
	secs := parseUint(s.Option("repeat_window_seconds", ""), uint64(p.RepeatWindow/time.Second), &errs, "repeat_window_seconds")
	p.RepeatWindow = time.Duration(secs) * time.Second
	return errors.Join(errs...)
}

func (c *Config) validate() error {
	var errs []error
	if c.Mode != "detect" {
		errs = append(errs, fmt.Errorf("mode %q: only \"detect\" is supported", c.Mode))
	}
	if len(c.Devices) == 0 && c.WANZone == "" {
		errs = append(errs, errors.New("set wan_zone or at least one device"))
	}
	ap, err := netip.ParseAddrPort(c.StatusListen)
	if err != nil {
		errs = append(errs, fmt.Errorf("status_listen: %w", err))
	} else if !ap.Addr().IsLoopback() {
		errs = append(errs, fmt.Errorf("status_listen %s: must be a loopback address", c.StatusListen))
	}
	p := c.Sensor
	if p.RatePerSource == 0 || p.BurstPerSource == 0 || p.GlobalPerSecond == 0 || p.RepeatWindow <= 0 {
		errs = append(errs, errors.New("sensor values must be greater than 0"))
	}
	return errors.Join(errs...)
}

func parseBool(v string, errs *[]error, name string) bool {
	switch strings.ToLower(v) {
	case "1", "on", "yes", "true", "enabled":
		return true
	case "0", "off", "no", "false", "disabled":
		return false
	}
	*errs = append(*errs, fmt.Errorf("%s: %q is not a boolean", name, v))
	return false
}

func parseUint(v string, def uint64, errs *[]error, name string) uint64 {
	if v == "" {
		return def
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %q is not a whole number", name, v))
		return def
	}
	return n
}
