// SPDX-License-Identifier: GPL-2.0

package config

import (
	"log/slog"
	"path/filepath"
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
	d := Default()
	if c.Enabled != d.Enabled || c.Mode != d.Mode || c.LogLevel != d.LogLevel ||
		c.WANZone != d.WANZone || len(c.Devices) != 0 || c.StatusListen != d.StatusListen || c.Sensor != d.Sensor {
		t.Fatalf("shipped config %+v differs from defaults %+v", c, d)
	}
}

func TestOverrides(t *testing.T) {
	c, err := parse(t, `
config serpent 'main'
	option enabled '0'
	option log_level 'debug'
	list device 'pppoe-wan'
	list device 'wwan0'
	option status_listen '[::1]:9000'

config sensor 'sensor'
	option rate_per_source '10'
	option burst_per_source '20'
	option global_events_per_second '1000'
	option repeat_window_seconds '30'
`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Enabled || c.LogLevel != slog.LevelDebug || len(c.Devices) != 2 || c.Devices[0] != "pppoe-wan" {
		t.Fatalf("main %+v", c)
	}
	if c.Sensor.RatePerSource != 10 || c.Sensor.BurstPerSource != 20 ||
		c.Sensor.GlobalPerSecond != 1000 || c.Sensor.RepeatWindow != 30*time.Second {
		t.Fatalf("sensor %+v", c.Sensor)
	}
}

func TestInvalidValues(t *testing.T) {
	for name, in := range map[string]string{
		"mode":         "config serpent 'main'\n\toption mode 'block'",
		"boolean":      "config serpent 'main'\n\toption enabled 'maybe'",
		"level":        "config serpent 'main'\n\toption log_level 'loud'",
		"public api":   "config serpent 'main'\n\toption status_listen '0.0.0.0:9737'",
		"bad address":  "config serpent 'main'\n\toption status_listen 'localhost'",
		"no wan":       "config serpent 'main'\n\toption wan_zone ''",
		"zero rate":    "config sensor 'sensor'\n\toption rate_per_source '0'",
		"not a number": "config sensor 'sensor'\n\toption burst_per_source 'many'",
	} {
		if _, err := parse(t, in); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
