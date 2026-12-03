// SPDX-License-Identifier: GPL-2.0

// Package netdev finds the devices that the sensor attaches to.
package netdev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ecan0/serpent-wrt/internal/uci"
)

// Ubus calls `ubus call <object> <method>` and returns the JSON reply.
type Ubus func(ctx context.Context, object, method string) ([]byte, error)

// ErrNotFound is returned by ExecUbus when the ubus object does not exist,
// for example a network such as wan6 that the firewall lists but netifd
// does not have.
var ErrNotFound = errors.New("not found")

// ubusStatusNotFound is the exit status of `ubus call` for a missing object.
const ubusStatusNotFound = 4

// ExecUbus runs the ubus command line tool.
func ExecUbus(ctx context.Context, object, method string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ubus", "call", object, method).Output()
	if ee, ok := errors.AsType[*exec.ExitError](err); ok && ee.ExitCode() == ubusStatusNotFound {
		err = ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("ubus call %s %s: %w", object, method, err)
	}
	return out, nil
}

// Resolver maps a firewall zone to the L3 devices of its networks.
type Resolver struct {
	FirewallPath string // usually /etc/config/firewall
	Ubus         Ubus
}

// ZoneDevices returns the devices of the networks in zone. A network that is
// down has no device and is skipped. The result has no duplicates.
func (r Resolver) ZoneDevices(ctx context.Context, zone string) ([]string, error) {
	secs, err := uci.ReadFile(r.FirewallPath)
	if err != nil {
		return nil, err
	}
	var (
		found    bool
		networks []string
		devices  []string
	)
	for _, s := range secs {
		if s.Type != "zone" || s.Option("name", "") != zone {
			continue
		}
		found = true
		networks = append(networks, s.Lists["network"]...)
		networks = append(networks, strings.Fields(s.Option("network", ""))...)
		devices = append(devices, s.Lists["device"]...)
		devices = append(devices, strings.Fields(s.Option("device", ""))...)
	}
	if !found {
		return nil, fmt.Errorf("firewall zone %q not found", zone)
	}
	var errs []error
	for _, n := range networks {
		dev, err := r.networkDevice(ctx, n)
		if errors.Is(err, ErrNotFound) {
			continue // listed in the zone but not configured: same as down
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if dev != "" {
			devices = append(devices, dev)
		}
	}
	return dedupe(devices), errors.Join(errs...)
}

// networkDevice returns the L3 device of a netifd interface, or "" when the
// interface is down.
func (r Resolver) networkDevice(ctx context.Context, network string) (string, error) {
	out, err := r.Ubus(ctx, "network.interface."+network, "status")
	if err != nil {
		return "", err
	}
	var st struct {
		Up       bool   `json:"up"`
		L3Device string `json:"l3_device"`
		Device   string `json:"device"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return "", fmt.Errorf("network %s status: %w", network, err)
	}
	if !st.Up {
		return "", nil
	}
	if st.L3Device != "" {
		return st.L3Device, nil
	}
	return st.Device, nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// SysClassNet is the sysfs directory of network devices.
const SysClassNet = "/sys/class/net"

// Device types from <linux/if_arp.h> whose packets start with an Ethernet
// header. All other types (PPP, raw IP, none, tunnels) start with the IP header.
const (
	arphrdEther    = 1
	arphrdLoopback = 772
)

// IsL3 reports whether the device has no Ethernet header (PPP, raw IP, tun,
// WireGuard). base is usually SysClassNet.
func IsL3(base, name string) (bool, error) {
	b, err := os.ReadFile(filepath.Join(base, name, "type"))
	if err != nil {
		return false, err
	}
	t, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return false, fmt.Errorf("device %s type: %w", name, err)
	}
	return t != arphrdEther && t != arphrdLoopback, nil
}

// LowerDevices returns the devices below name, for example eth1 for the VLAN
// device eth1.100. base is usually SysClassNet.
func LowerDevices(base, name string) []string {
	entries, _ := os.ReadDir(filepath.Join(base, name))
	var out []string
	for _, e := range entries {
		if l, ok := strings.CutPrefix(e.Name(), "lower_"); ok {
			out = append(out, l)
		}
	}
	return out
}

// cgnat is the shared address space of RFC 6598 (carrier-grade NAT).
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// IsCGNAT reports whether a is in 100.64.0.0/10. A WAN address in this range
// means the ISP uses carrier-grade NAT: scans from the internet cannot reach
// the router, so few or no inbound detections are normal.
func IsCGNAT(a netip.Addr) bool { return cgnat.Contains(a.Unmap()) }

// DeviceAddrs returns the IP addresses of a device.
func DeviceAddrs(name string) ([]netip.Addr, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out, nil
}

// LocalAddrs returns the addresses of all devices on this host.
func LocalAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out, nil
}
