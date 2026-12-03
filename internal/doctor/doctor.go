// SPDX-License-Identifier: GPL-2.0

// Package doctor checks that a router can run serpent.
package doctor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/ecan0/serpent-wrt/internal/config"
	"github.com/ecan0/serpent-wrt/internal/netdev"
	"github.com/ecan0/serpent-wrt/internal/status"
)

// Result states.
const (
	OK   = "ok"
	Warn = "warn"
	Fail = "fail"
)

// Result is the outcome of one check.
type Result struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Env holds the system calls of the checks, so that tests can replace them.
type Env struct {
	KernelRelease func() (string, error)
	BPFFSMounted  func() (bool, error)
	ProbeBPF      func() error
	ProbeTCX      func() error
	LoadConfig    func() (config.Config, error)
	ZoneDevices   func(ctx context.Context, zone string) ([]string, error)
	DeviceInfo    func(name string) (ifindex int, l3 bool, err error)
	DeviceAddrs   func(name string) ([]netip.Addr, error)
	LowerDevices  func(name string) []string
	FetchStatus   func(ctx context.Context, addr string) (status.Report, error)
}

// MinKernel is the first kernel with TCX.
var MinKernel = [2]int{6, 6}

// Run runs all checks in order.
func Run(ctx context.Context, env Env) []Result {
	out := []Result{
		kernel(env),
		bpffs(env),
		probe("bpf", env.ProbeBPF, "BPF syscall and sched_cls program load work"),
		probe("tcx", env.ProbeTCX, "TCX ingress attach and detach work on lo"),
	}
	cfg, err := env.LoadConfig()
	if err != nil {
		return append(out, Result{"config", Fail, err.Error()})
	}
	out = append(out, Result{"config", OK, "configuration is valid"})
	devs, res := devices(ctx, env, cfg)
	out = append(out, res, cgnat(env, devs))
	return append(out, daemon(ctx, env, cfg, devs))
}

// Failed reports whether a result has the Fail state.
func Failed(rs []Result) bool {
	for _, r := range rs {
		if r.Status == Fail {
			return true
		}
	}
	return false
}

func kernel(env Env) Result {
	rel, err := env.KernelRelease()
	if err != nil {
		return Result{"kernel", Fail, err.Error()}
	}
	major, minor, err := parseRelease(rel)
	if err != nil {
		return Result{"kernel", Fail, err.Error()}
	}
	if major < MinKernel[0] || (major == MinKernel[0] && minor < MinKernel[1]) {
		return Result{"kernel", Fail, fmt.Sprintf("%s: TCX needs kernel %d.%d or later", rel, MinKernel[0], MinKernel[1])}
	}
	return Result{"kernel", OK, rel}
}

func parseRelease(rel string) (int, int, error) {
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0, fmt.Errorf("kernel release %q: unknown format", rel)
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(strings.TrimRightFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	if err1 != nil || err2 != nil {
		return 0, 0, fmt.Errorf("kernel release %q: unknown format", rel)
	}
	return major, minor, nil
}

func bpffs(env Env) Result {
	ok, err := env.BPFFSMounted()
	switch {
	case err != nil:
		return Result{"bpffs", Warn, err.Error()}
	case !ok:
		return Result{"bpffs", Warn, "/sys/fs/bpf is not a bpf filesystem; the init script mounts it at start"}
	}
	return Result{"bpffs", OK, "/sys/fs/bpf is mounted"}
}

func probe(name string, f func() error, okDetail string) Result {
	if err := f(); err != nil {
		detail := err.Error()
		if errors.Is(err, unix.EPERM) {
			detail += " (run as root)"
		}
		return Result{name, Fail, detail}
	}
	return Result{name, OK, okDetail}
}

func devices(ctx context.Context, env Env, cfg config.Config) ([]string, Result) {
	names := cfg.Devices
	source := "configured devices"
	var resolveErr error
	if len(names) == 0 {
		source = fmt.Sprintf("firewall zone %q", cfg.WANZone)
		names, resolveErr = env.ZoneDevices(ctx, cfg.WANZone)
	}
	if len(names) == 0 {
		detail := "no WAN device in " + source + ": the daemon stays idle"
		if resolveErr != nil {
			detail += ": " + resolveErr.Error()
		}
		return nil, Result{"devices", Warn, detail}
	}
	var parts, missing []string
	for _, n := range names {
		idx, l3, err := env.DeviceInfo(n)
		if err != nil {
			missing = append(missing, n)
			continue
		}
		kind := "ethernet"
		if l3 {
			kind = "L3"
		}
		parts = append(parts, fmt.Sprintf("%s (ifindex %d, %s)", n, idx, kind))
	}
	detail := source + ": " + strings.Join(parts, ", ")
	// A device and its lower device (eth1 under eth1.100) both see each packet.
	listed := map[string]bool{}
	for _, n := range names {
		listed[n] = true
	}
	var stacked []string
	for _, n := range names {
		for _, l := range env.LowerDevices(n) {
			if listed[l] {
				stacked = append(stacked, l+" under "+n)
			}
		}
	}
	if len(missing) > 0 || resolveErr != nil || len(stacked) > 0 {
		if len(missing) > 0 {
			detail += "; not found: " + strings.Join(missing, ", ")
		}
		if len(stacked) > 0 {
			detail += "; each packet is counted twice: " + strings.Join(stacked, ", ") + " (list only the upper device)"
		}
		if resolveErr != nil {
			detail += "; " + resolveErr.Error()
		}
		return names, Result{"devices", Warn, detail}
	}
	return names, Result{"devices", OK, detail}
}

// cgnat warns when a WAN device has a carrier-grade NAT address: then scans
// from the internet cannot reach the router and inbound detections are rare.
func cgnat(env Env, devs []string) Result {
	var found []string
	for _, n := range devs {
		addrs, err := env.DeviceAddrs(n)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if netdev.IsCGNAT(a) {
				found = append(found, n+" "+a.String())
			}
		}
	}
	if len(found) > 0 {
		return Result{"cgnat", Warn, "carrier-grade NAT address on WAN (" + strings.Join(found, ", ") +
			"): inbound internet scans cannot reach this router; outbound feed matches still work"}
	}
	return Result{"cgnat", OK, "no carrier-grade NAT address on WAN"}
}

func daemon(ctx context.Context, env Env, cfg config.Config, want []string) Result {
	r, err := env.FetchStatus(ctx, cfg.StatusListen)
	if err != nil {
		return Result{"daemon", Warn, "not running or not reachable at " + cfg.StatusListen}
	}
	if r.IdleReason != "" {
		return Result{"daemon", Warn, "running " + r.Version + ", idle: " + r.IdleReason}
	}
	attached := map[string]bool{}
	for _, d := range r.Devices {
		if d.Attached {
			attached[d.Name] = true
		}
	}
	var not []string
	for _, n := range want {
		if !attached[n] {
			not = append(not, n)
		}
	}
	if len(not) > 0 {
		return Result{"daemon", Warn, fmt.Sprintf("running %s, not attached: %s", r.Version, strings.Join(not, ", "))}
	}
	return Result{"daemon", OK, fmt.Sprintf("running %s, attached to %d device(s), %d event(s) read", r.Version, len(attached), r.EventsRead)}
}

// System returns the checks for this host. cfgPath is the UCI file.
func System(cfgPath, firewallPath string) Env {
	resolver := netdev.Resolver{FirewallPath: firewallPath, Ubus: netdev.ExecUbus}
	return Env{
		KernelRelease: func() (string, error) {
			var u unix.Utsname
			if err := unix.Uname(&u); err != nil {
				return "", err
			}
			return unix.ByteSliceToString(u.Release[:]), nil
		},
		BPFFSMounted: func() (bool, error) {
			var st unix.Statfs_t
			if err := unix.Statfs("/sys/fs/bpf", &st); err != nil {
				return false, err
			}
			// Statfs_t.Type is int32 on 32-bit targets: compare the low 32 bits.
			return uint32(st.Type) == uint32(unix.BPF_FS_MAGIC), nil
		},
		ProbeBPF: func() error {
			p, err := passProgram()
			if err != nil {
				return err
			}
			return p.Close()
		},
		ProbeTCX: func() error {
			p, err := passProgram()
			if err != nil {
				return err
			}
			defer p.Close()
			lo, err := net.InterfaceByName("lo")
			if err != nil {
				return err
			}
			l, err := link.AttachTCX(link.TCXOptions{Interface: lo.Index, Program: p, Attach: ebpf.AttachTCXIngress})
			if err != nil {
				return err
			}
			return l.Close()
		},
		LoadConfig:   func() (config.Config, error) { return config.Load(cfgPath) },
		ZoneDevices:  resolver.ZoneDevices,
		DeviceAddrs:  netdev.DeviceAddrs,
		LowerDevices: func(name string) []string { return netdev.LowerDevices(netdev.SysClassNet, name) },
		DeviceInfo: func(name string) (int, bool, error) {
			ifc, err := net.InterfaceByName(name)
			if err != nil {
				return 0, false, err
			}
			l3, err := netdev.IsL3(netdev.SysClassNet, name)
			return ifc.Index, l3, err
		},
		FetchStatus: status.Fetch,
	}
}

// passProgram loads a sched_cls program that returns TCX_NEXT.
func passProgram() (*ebpf.Program, error) {
	return ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:    ebpf.SchedCLS,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, -1),
			asm.Return(),
		},
	})
}
