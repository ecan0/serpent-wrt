// SPDX-License-Identifier: GPL-2.0

package netdev

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const firewall = `
config zone
	option name 'lan'
	list network 'lan'

config zone
	option name 'wan'
	list network 'wan'
	list network 'wan6'
	list network 'wwan'
	option network 'vpn'
	list device 'tailscale0'
`

func fakeUbus(status map[string]string) Ubus {
	return func(_ context.Context, object, method string) ([]byte, error) {
		if method != "status" {
			return nil, errors.New("unexpected method")
		}
		s, ok := status[object]
		if !ok {
			return nil, errors.New("not found")
		}
		return []byte(s), nil
	}
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "firewall")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestZoneDevices(t *testing.T) {
	r := Resolver{FirewallPath: writeFile(t, firewall), Ubus: fakeUbus(map[string]string{
		"network.interface.wan":  `{"up":true,"l3_device":"pppoe-wan","device":"eth1"}`,
		"network.interface.wan6": `{"up":true,"l3_device":"pppoe-wan","device":"eth1"}`,
		"network.interface.wwan": `{"up":false,"device":"wwan0"}`,
		"network.interface.vpn":  `{"up":true,"device":"wg0"}`,
	})}
	got, err := r.ZoneDevices(context.Background(), "wan")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"tailscale0", "pppoe-wan", "wg0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestZoneDevicesPartialFailure(t *testing.T) {
	r := Resolver{FirewallPath: writeFile(t, firewall), Ubus: fakeUbus(map[string]string{
		"network.interface.wan": `{"up":true,"device":"eth1"}`,
	})}
	got, err := r.ZoneDevices(context.Background(), "wan")
	if err == nil {
		t.Fatal("want an error for the networks without status")
	}
	if !reflect.DeepEqual(got, []string{"tailscale0", "eth1"}) {
		t.Fatalf("got %q", got)
	}
}

// A network that the zone lists but netifd does not have (ubus exit status 4)
// is the same as a down network, not an error.
func TestZoneDevicesMissingNetwork(t *testing.T) {
	status := fakeUbus(map[string]string{
		"network.interface.wan":  `{"up":true,"device":"eth1"}`,
		"network.interface.wwan": `{"up":false}`,
		"network.interface.vpn":  `{"up":false}`,
	})
	r := Resolver{FirewallPath: writeFile(t, firewall), Ubus: func(ctx context.Context, object, method string) ([]byte, error) {
		if object == "network.interface.wan6" {
			return nil, fmt.Errorf("ubus call %s %s: %w", object, method, ErrNotFound)
		}
		return status(ctx, object, method)
	}}
	got, err := r.ZoneDevices(context.Background(), "wan")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"tailscale0", "eth1"}) {
		t.Fatalf("got %q", got)
	}
}

func TestZoneNotFound(t *testing.T) {
	r := Resolver{FirewallPath: writeFile(t, firewall), Ubus: fakeUbus(nil)}
	if _, err := r.ZoneDevices(context.Background(), "dmz"); err == nil {
		t.Fatal("want an error")
	}
}

func TestIsL3(t *testing.T) {
	base := t.TempDir()
	for name, typ := range map[string]string{"eth1": "1\n", "lo": "772\n", "pppoe-wan": "512\n", "wwan0": "65534\n"} {
		if err := os.MkdirAll(filepath.Join(base, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, name, "type"), []byte(typ), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]bool{"eth1": false, "lo": false, "pppoe-wan": true, "wwan0": true} {
		got, err := IsL3(base, name)
		if err != nil || got != want {
			t.Errorf("%s: got %v, %v; want %v", name, got, err, want)
		}
	}
	if _, err := IsL3(base, "missing"); err == nil {
		t.Error("missing device: want an error")
	}
}

func TestIsCGNAT(t *testing.T) {
	for addr, want := range map[string]bool{
		"100.64.0.1": true, "100.100.39.105": true, "100.127.255.254": true,
		"100.128.0.1": false, "100.63.255.255": false, "192.0.2.1": false,
		"::ffff:100.64.0.1": true, "2001:db8::1": false,
	} {
		if got := IsCGNAT(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
}

func TestLocalAddrsHasLoopback(t *testing.T) {
	addrs, err := LocalAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if a.IsLoopback() {
			return
		}
	}
	t.Fatalf("no loopback address in %v", addrs)
}

func TestLowerDevices(t *testing.T) {
	base := t.TempDir()
	for _, p := range []string{"eth1.100/lower_eth1", "eth1.100/type", "eth1/upper_eth1.100"} {
		if err := os.MkdirAll(filepath.Join(base, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := LowerDevices(base, "eth1.100"); len(got) != 1 || got[0] != "eth1" {
		t.Fatalf("eth1.100: %v", got)
	}
	if got := LowerDevices(base, "eth1"); len(got) != 0 {
		t.Fatalf("eth1: %v", got)
	}
}
