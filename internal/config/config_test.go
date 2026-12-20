// SPDX-License-Identifier: GPL-2.0

package config

import (
	"log/slog"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ecan0/serpent-wrt/internal/uci"
)

func parse(t *testing.T, in string) (Config, error) {
	t.Helper()
	secs, err := uci.Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	return FromSections(secs)
}

func TestShippedDefaultFileMatchesDefaults(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "../../openwrt/files/etc/config/serpent")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if d := Default(); !reflect.DeepEqual(c, d) {
		t.Fatalf("shipped config differs from defaults:\n got %+v\nwant %+v", c, d)
	}
	for _, f := range c.Feeds.Sources {
		if f.Enabled {
			t.Errorf("feed %s is on in the shipped config", f.Name)
		}
	}
	if c.Sinks.Syslog.Enabled {
		t.Error("syslog is on in the shipped config")
	}
}

func TestOverrides(t *testing.T) {
	c, err := parse(t, `
config serpent 'main'
	option enabled '0'
	option log_level 'debug'
	list device 'pppoe-wan'
	list device 'wwan0'
	option lan_zone ''
	option status_listen '[::1]:9000'
	option hostname 'gw'

config sensor 'sensor'
	option rate_per_source '10'
	option repeat_window_seconds '30'
	option feed_v4_max '1000'

config detector 'ext_scan'
	option distinct_ports '8'
	option window_seconds '30'

config detector 'brute_force'
	option enabled '0'

config policy 'policy'
	option summary_window_seconds '60'
	list suppress '198.51.100.10'
	list suppress '203.0.113.0/24'

config feeds 'feeds'
	list allow '192.0.2.0/24'

config feed 'feodo'
	option enabled '1'

config feed 'my_list'
	option enabled '1'
	option url 'https://lists.example.net/bad.txt'
	option refresh_seconds '3600'

config sink 'syslog'
	option enabled '1'
	option protocol 'tls'
	option address 'siem.example.net:6514'
	option lan_identifiers 'omit'
`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Enabled || c.LogLevel != slog.LevelDebug || len(c.Devices) != 2 || c.LANZone != "" || c.Hostname != "gw" {
		t.Fatalf("main %+v", c)
	}
	if c.Sensor.RatePerSource != 10 || c.Sensor.RepeatWindow != 30*time.Second || c.Sensor.FeedV4Max != 1000 {
		t.Fatalf("sensor %+v", c.Sensor)
	}
	if c.Detectors.ExtScan.DistinctPorts != 8 || c.Detectors.ExtScan.Window != 30*time.Second || c.Detectors.BruteForce.Enabled {
		t.Fatalf("detectors %+v", c.Detectors)
	}
	if c.Policy.SummaryWindow != time.Minute || len(c.Policy.Suppress) != 2 || c.Policy.Suppress[0].Bits() != 32 {
		t.Fatalf("policy %+v", c.Policy)
	}
	enabled := map[string]bool{}
	for _, f := range c.Feeds.Sources {
		if f.Enabled {
			enabled[f.Name] = true
		}
	}
	if !enabled["feodo"] || !enabled["my_list"] || len(enabled) != 2 || len(c.Feeds.Allowlist) != 1 {
		t.Fatalf("feeds %v allow %v", enabled, c.Feeds.Allowlist)
	}
	if s := c.Sinks.Syslog; !s.Enabled || s.Protocol != "tls" || s.LANIdentifiers != "omit" {
		t.Fatalf("syslog %+v", s)
	}
}

func TestInvalidValues(t *testing.T) {
	for name, in := range map[string]string{
		"mode":            "config serpent 'main'\n\toption mode 'block'",
		"boolean":         "config serpent 'main'\n\toption enabled 'maybe'",
		"level":           "config serpent 'main'\n\toption log_level 'loud'",
		"public api":      "config serpent 'main'\n\toption status_listen '0.0.0.0:9737'",
		"bad address":     "config serpent 'main'\n\toption status_listen 'localhost'",
		"no wan":          "config serpent 'main'\n\toption wan_zone ''",
		"zero rate":       "config sensor 'sensor'\n\toption rate_per_source '0'",
		"not a number":    "config sensor 'sensor'\n\toption burst_per_source 'many'",
		"detector":        "config detector 'beacon'\n\toption enabled '1'",
		"ext_scan ports":  "config detector 'ext_scan'\n\toption distinct_ports '1'",
		"slow ports":      "config detector 'ext_scan'\n\toption slow_ports '1'",
		"slow too many":   "config detector 'ext_scan'\n\toption slow_ports '65'",
		"slow window":     "config detector 'ext_scan'\n\toption window_seconds '60'\n\toption slow_window_seconds '60'",
		"subnet ports":    "config detector 'ext_scan'\n\toption subnet_ports '1'",
		"subnet too many": "config detector 'ext_scan'\n\toption subnet_ports '65'",
		"suppress":        "config policy 'policy'\n\tlist suppress 'nope'",
		"feed http":       "config feed 'x'\n\toption enabled '1'\n\toption url 'http://example.net/x'\n\toption refresh_seconds '3600'",
		"feed refresh":    "config feed 'x'\n\toption enabled '1'\n\toption url 'https://example.net/x'\n\toption refresh_seconds '60'",
		"feed no url":     "config feed 'x'\n\toption enabled '1'",
		"syslog proto":    "config sink 'syslog'\n\toption enabled '1'\n\toption protocol 'smtp'\n\toption address 'h:514'",
		"syslog address":  "config sink 'syslog'\n\toption enabled '1'\n\toption address 'h'",
		"syslog lan":      "config sink 'syslog'\n\toption enabled '1'\n\toption address 'h:514'\n\toption lan_identifiers 'show'",
		"sink":            "config sink 'webhook'\n\toption enabled '1'",
	} {
		if _, err := parse(t, in); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestScanVariantsCanBeOff(t *testing.T) {
	c, err := parse(t, "config detector 'ext_scan'\n\toption slow_ports '0'\n\toption slow_window_seconds '1'\n\toption subnet_ports '0'")
	if err != nil {
		t.Fatal(err)
	}
	if c.Detectors.ExtScan.SlowPorts != 0 || c.Detectors.ExtScan.SubnetPorts != 0 {
		t.Fatalf("ext_scan %+v", c.Detectors.ExtScan)
	}
}

func TestSyslogFormatOption(t *testing.T) {
	c, err := parse(t, "config sink 'syslog'\n\toption enabled '1'\n\toption address 'siem.example.net:514'\n\toption format 'bsd'\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Sinks.Syslog.Format != "bsd" {
		t.Fatalf("format %q", c.Sinks.Syslog.Format)
	}
	if _, err := parse(t, "config sink 'syslog'\n\toption enabled '1'\n\toption address 'h:514'\n\toption format 'cef'\n"); err == nil {
		t.Fatal("bad format accepted")
	}
}

func TestSyslogFramingOption(t *testing.T) {
	c, err := parse(t, "config sink 'syslog'\n\toption enabled '1'\n\toption address 'siem.example.net:514'\n\toption protocol 'tcp'\n\toption framing 'lf'\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Sinks.Syslog.Framing != "lf" {
		t.Fatalf("framing %q", c.Sinks.Syslog.Framing)
	}
	if _, err := parse(t, "config sink 'syslog'\n\toption enabled '1'\n\toption address 'h:514'\n\toption framing 'cr'\n"); err == nil {
		t.Fatal("bad framing accepted")
	}
}
