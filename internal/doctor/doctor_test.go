// SPDX-License-Identifier: GPL-2.0

package doctor

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/ecan0/serpent-wrt/internal/config"
	"github.com/ecan0/serpent-wrt/internal/sensor"
	"github.com/ecan0/serpent-wrt/internal/status"
	"golang.org/x/sys/unix"
)

// healthy returns an Env where every check passes.
func healthy() Env {
	return Env{
		KernelRelease: func() (string, error) { return "6.12.112", nil },
		BPFFSMounted:  func() (bool, error) { return true, nil },
		ProbeBPF:      func() error { return nil },
		ProbeTCX:      func() error { return nil },
		LoadConfig:    func() (config.Config, error) { return config.Default(), nil },
		ZoneDevices: func(context.Context, string) ([]string, error) {
			return []string{"eth1", "pppoe-wan"}, nil
		},
		DeviceInfo: func(name string) (int, bool, error) {
			switch name {
			case "eth1":
				return 3, false, nil
			case "pppoe-wan":
				return 9, true, nil
			}
			return 0, false, errors.New("no such device")
		},
		LowerDevices: func(string) []string { return nil },
		DeviceAddrs:  func(string) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil },
		FetchStatus: func(context.Context, string) (status.Report, error) {
			return status.Report{Version: "v0.1.0", Health: sensor.Health{Devices: []sensor.DeviceState{
				{Name: "eth1", Attached: true}, {Name: "pppoe-wan", Attached: true},
			}}}, nil
		},
	}
}

func byName(rs []Result) map[string]Result {
	m := map[string]Result{}
	for _, r := range rs {
		m[r.Name] = r
	}
	return m
}

func TestHealthy(t *testing.T) {
	rs := Run(context.Background(), healthy())
	for _, r := range rs {
		if r.Status != OK {
			t.Errorf("%s: %s: %s", r.Name, r.Status, r.Detail)
		}
	}
	if got := byName(rs)["devices"].Detail; !strings.Contains(got, "pppoe-wan (ifindex 9, L3)") {
		t.Errorf("devices detail %q", got)
	}
}

func TestOldKernelFails(t *testing.T) {
	for rel, want := range map[string]string{"6.1.100": Fail, "5.15.0": Fail, "6.6.0": OK, "7.0.1-rc1": OK, "garbage": Fail} {
		env := healthy()
		env.KernelRelease = func() (string, error) { return rel, nil }
		rs := Run(context.Background(), env)
		if got := byName(rs)["kernel"].Status; got != want {
			t.Errorf("%s: %s, want %s", rel, got, want)
		}
	}
}

func TestProbeFailureNeedsRoot(t *testing.T) {
	env := healthy()
	env.ProbeTCX = func() error { return fmt.Errorf("attach: %w", unix.EPERM) }
	rs := Run(context.Background(), env)
	r := byName(rs)["tcx"]
	if r.Status != Fail || !strings.Contains(r.Detail, "run as root") || !Failed(rs) {
		t.Fatalf("tcx %+v", r)
	}
}

func TestBadConfigStops(t *testing.T) {
	env := healthy()
	env.LoadConfig = func() (config.Config, error) { return config.Config{}, errors.New("mode: bad") }
	rs := Run(context.Background(), env)
	if len(rs) != 5 || byName(rs)["config"].Status != Fail {
		t.Fatalf("results %+v", rs)
	}
}

func TestNoWANDevice(t *testing.T) {
	env := healthy()
	env.ZoneDevices = func(context.Context, string) ([]string, error) {
		return nil, errors.New(`firewall zone "wan" not found`)
	}
	env.FetchStatus = func(context.Context, string) (status.Report, error) {
		return status.Report{Version: "v0.1.0", Health: sensor.Health{IdleReason: "no WAN device found"}}, nil
	}
	m := byName(Run(context.Background(), env))
	if m["devices"].Status != Warn || !strings.Contains(m["devices"].Detail, "stays idle") {
		t.Errorf("devices %+v", m["devices"])
	}
	if m["daemon"].Status != Warn || !strings.Contains(m["daemon"].Detail, "idle") {
		t.Errorf("daemon %+v", m["daemon"])
	}
}

func TestDaemonStates(t *testing.T) {
	env := healthy()
	env.FetchStatus = func(context.Context, string) (status.Report, error) { return status.Report{}, errors.New("refused") }
	if r := byName(Run(context.Background(), env))["daemon"]; r.Status != Warn || !strings.Contains(r.Detail, "not running") {
		t.Errorf("not running: %+v", r)
	}

	env = healthy()
	env.FetchStatus = func(context.Context, string) (status.Report, error) {
		return status.Report{Version: "v0.1.0", Health: sensor.Health{Devices: []sensor.DeviceState{{Name: "eth1", Attached: true}}}}, nil
	}
	if r := byName(Run(context.Background(), env))["daemon"]; r.Status != Warn || !strings.Contains(r.Detail, "not attached: pppoe-wan") {
		t.Errorf("partial: %+v", r)
	}
}

func TestCGNATWarns(t *testing.T) {
	env := healthy()
	env.DeviceAddrs = func(name string) ([]netip.Addr, error) {
		if name == "pppoe-wan" {
			return []netip.Addr{netip.MustParseAddr("100.72.1.9")}, nil
		}
		return nil, nil
	}
	r := byName(Run(context.Background(), env))["cgnat"]
	if r.Status != Warn || !strings.Contains(r.Detail, "pppoe-wan 100.72.1.9") {
		t.Fatalf("cgnat %+v", r)
	}
}

func TestStackedDevicesWarn(t *testing.T) {
	env := healthy()
	env.ZoneDevices = func(context.Context, string) ([]string, error) { return []string{"eth1", "eth1.100"}, nil }
	env.DeviceInfo = func(string) (int, bool, error) { return 3, false, nil }
	env.LowerDevices = func(name string) []string {
		if name == "eth1.100" {
			return []string{"eth1"}
		}
		return nil
	}
	r := byName(Run(context.Background(), env))["devices"]
	if r.Status != Warn || !strings.Contains(r.Detail, "eth1 under eth1.100") {
		t.Fatalf("devices %+v", r)
	}
}
