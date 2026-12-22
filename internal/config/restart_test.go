// SPDX-License-Identifier: GPL-2.0

package config

import (
	"net/netip"
	"reflect"
	"testing"
)

// restartRule is false for each setting that a running daemon applies in place,
// and true for each one that needs a new instance. A new Config field must be here.
var restartRule = map[string]bool{
	"LogLevel":   false,
	"WANZone":    false,
	"Devices":    false,
	"LANZone":    false,
	"LANDevices": false,

	"Enabled":                            true,
	"Mode":                               true,
	"StatusListen":                       true,
	"Hostname":                           true,
	"Sensor.RatePerSource":               true,
	"Sensor.BurstPerSource":              true,
	"Sensor.GlobalPerSecond":             true,
	"Sensor.RepeatWindow":                true,
	"Sensor.FeedV4Max":                   true,
	"Sensor.FeedV6Max":                   true,
	"Detectors.ExtScan.Enabled":          true,
	"Detectors.ExtScan.DistinctPorts":    true,
	"Detectors.ExtScan.Window":           true,
	"Detectors.ExtScan.SlowPorts":        true,
	"Detectors.ExtScan.SlowWindow":       true,
	"Detectors.ExtScan.SubnetPorts":      true,
	"Detectors.BruteForce.Enabled":       true,
	"Detectors.BruteForce.Attempts":      true,
	"Detectors.BruteForce.DistinctHosts": true,
	"Detectors.BruteForce.Window":        true,
	"Detectors.FeedMatch.Enabled":        true,
	"Detectors.Refresh":                  true,
	"Policy.SummaryWindow":               true,
	"Policy.Suppress":                    true,
	"Feeds.Sources[0].Name":              true,
	"Feeds.Sources[0].URL":               true,
	"Feeds.Sources[0].SHA256":            true,
	"Feeds.Sources[0].Refresh":           true,
	"Feeds.Sources[0].MaxBytes":          true,
	"Feeds.Sources[0].License":           true,
	"Feeds.Sources[0].Enabled":           true,
	"Feeds.MaxEntries":                   true,
	"Feeds.CacheDir":                     true,
	"Feeds.Allowlist":                    true,
	"Sinks.JSONLog.Enabled":              true,
	"Sinks.JSONLog.Path":                 true,
	"Sinks.JSONLog.MaxBytes":             true,
	"Sinks.Syslog.Enabled":               true,
	"Sinks.Syslog.Protocol":              true,
	"Sinks.Syslog.Address":               true,
	"Sinks.Syslog.CAFile":                true,
	"Sinks.Syslog.ServerName":            true,
	"Sinks.Syslog.Facility":              true,
	"Sinks.Syslog.Format":                true,
	"Sinks.Syslog.Framing":               true,
	"Sinks.Syslog.LANIdentifiers":        true,
	"Sinks.Heartbeat":                    true,
}

func TestNeedsRestartCoversEveryField(t *testing.T) {
	if Default().NeedsRestart(Default()) {
		t.Error("an unchanged configuration needs a restart")
	}
	seen := map[string]bool{}
	var next Config
	eachField("", reflect.ValueOf(&next).Elem(), func() { next = Default() }, func(path string, change func()) {
		seen[path] = true
		want, ok := restartRule[path]
		if !ok {
			t.Errorf("%s: not in restartRule", path)
			return
		}
		change()
		if got := Default().NeedsRestart(next); got != want {
			t.Errorf("%s: NeedsRestart = %v, want %v", path, got, want)
		}
	})
	for path := range restartRule {
		if !seen[path] {
			t.Errorf("%s: in restartRule, but not in Config", path)
		}
	}
}

// eachField calls visit for each setting below v. reset gives v its defaults
// again, and change gives the visited setting a different value.
func eachField(path string, v reflect.Value, reset func(), visit func(path string, change func())) {
	reset()
	switch {
	case v.Kind() == reflect.Struct:
		for i := range v.NumField() {
			name := v.Type().Field(i).Name
			if path != "" {
				name = path + "." + name
			}
			eachField(name, v.Field(i), reset, visit)
		}
	case v.Kind() == reflect.Slice && v.Len() > 0:
		for i := range v.Type().Elem().NumField() {
			name := path + "[0]." + v.Type().Elem().Field(i).Name
			reset()
			visit(name, func() { alter(v.Index(0).Field(i)) })
		}
	default:
		visit(path, func() { alter(v) })
	}
}

func alter(v reflect.Value) {
	switch p := v.Addr().Interface().(type) {
	case *[]netip.Prefix:
		*p = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
		return
	case *[]string:
		*p = []string{"eth9"}
		return
	}
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.String:
		v.SetString(v.String() + "x")
	case reflect.Int, reflect.Int64:
		v.SetInt(v.Int() + 1)
	case reflect.Uint32, reflect.Uint64:
		v.SetUint(v.Uint() + 1)
	default:
		panic("no change for " + v.Type().String())
	}
}
