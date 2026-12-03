// SPDX-License-Identifier: GPL-2.0

package audit

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ecan0/serpent-wrt/internal/netdev"
)

const baseFirewall = `config zone
	option name 'wan'
	option input 'REJECT'
	list network 'wan'

config zone
	option name 'lan'
	option input 'ACCEPT'
	list network 'lan'
`

const baseDropbear = `config dropbear 'main'
	option PasswordAuth 'off'
	option RootPasswordAuth 'off'
	option Port '22'
`

const baseSerpent = `config serpent 'main'
	option wan_zone 'wan'

config feed 'feodo'
	option enabled '1'
	option url 'https://example.net/feodo.txt'
	option refresh_seconds '3600'
`

const sshRule = `
config rule
	option name 'Allow-SSH'
	option src 'wan'
	option proto 'tcp'
	option dest_port '22'
	option target 'ACCEPT'
`

// forwardTo returns an enabled DNAT forward from the WAN on external port ext.
func forwardTo(ext string) string {
	return fmt.Sprintf(`
config redirect
	option src 'wan'
	option target 'DNAT'
	option src_dport '%s'
	option dest 'lan'
	option dest_ip '192.0.2.10'
	option proto 'tcp'
`, ext)
}

// syslogConf returns the serpent configuration with the syslog sink on.
func syslogConf(protocol, lan string) string {
	return baseSerpent + fmt.Sprintf(`
config sink 'syslog'
	option enabled '1'
	option protocol '%s'
	option address 'siem.example.net:6514'
	option lan_identifiers '%s'
`, protocol, lan)
}

const dropbearPasswords = `config dropbear 'main'
	option PasswordAuth 'on'
	option RootPasswordAuth 'off'
`

// publicWAN is the WAN address of the base environment: a public address.
var publicWAN = map[string][]netip.Addr{"eth1": {netip.MustParseAddr("198.51.100.7")}}

// runCase is one row of TestRun. files replace the base files by name; an
// empty value means the file is absent. addrs gives the device addresses and
// defaults to publicWAN. want maps a check name to its expected state.
type runCase struct {
	name  string
	files map[string]string
	addrs map[string][]netip.Addr
	want  map[string]string
}

var runCases = []runCase{
	{
		name: "base configuration is clean",
		want: map[string]string{
			"cgnat": OK, "wan_input": OK, "port_forwards": OK, "wan_services": OK,
			"ssh_password": OK, "upnp": OK, "feeds": OK, "syslog_privacy": OK,
		},
	},
	{
		name:  "cgnat address on WAN warns",
		addrs: map[string][]netip.Addr{"eth1": {netip.MustParseAddr("100.64.0.5")}},
		want:  map[string]string{"cgnat": Warn},
	},
	{
		name: "wan zone with input ACCEPT warns",
		files: map[string]string{
			"firewall": strings.Replace(baseFirewall, "'REJECT'", "'ACCEPT'", 1),
		},
		want: map[string]string{"wan_input": Warn},
	},
	{
		name: "enabled port forward from WAN is listed",
		files: map[string]string{
			"firewall": baseFirewall + forwardTo("8080"),
		},
		want: map[string]string{"port_forwards": Info},
	},
	{
		name: "disabled port forward is not listed",
		files: map[string]string{
			"firewall": baseFirewall + forwardTo("8080") + "\toption enabled '0'\n",
		},
		want: map[string]string{"port_forwards": OK},
	},
	{
		name: "accept rule from WAN on SSH warns",
		files: map[string]string{
			"firewall": baseFirewall + sshRule,
		},
		want: map[string]string{"wan_services": Warn, "ssh_password": OK},
	},
	{
		name: "accept rule from WAN on WireGuard is not a service",
		files: map[string]string{
			"firewall": baseFirewall + "\nconfig rule\n\toption src 'wan'\n\toption proto 'udp'\n\toption dest_port '51820'\n\toption target 'ACCEPT'\n",
		},
		want: map[string]string{"wan_services": OK},
	},
	{
		name: "rule without a port opens every port from WAN",
		files: map[string]string{
			"firewall": baseFirewall + "\nconfig rule\n\toption src 'wan'\n\toption proto 'tcp'\n\toption target 'ACCEPT'\n",
		},
		want: map[string]string{"wan_services": Warn},
	},
	{
		name: "rule to the LAN zone is not input from WAN",
		files: map[string]string{
			"firewall": baseFirewall + "\nconfig rule\n\toption src 'wan'\n\toption dest 'lan'\n\toption proto 'tcp'\n\toption dest_port '22'\n\toption target 'ACCEPT'\n",
		},
		want: map[string]string{"wan_services": OK},
	},
	{
		name: "disabled SSH rule is not a service",
		files: map[string]string{
			"firewall": baseFirewall + sshRule + "\toption enabled '0'\n",
		},
		want: map[string]string{"wan_services": OK},
	},
	{
		name: "password SSH with port 22 open from WAN warns",
		files: map[string]string{
			"firewall": baseFirewall + sshRule,
			"dropbear": dropbearPasswords,
		},
		want: map[string]string{"ssh_password": Warn, "wan_services": Warn},
	},
	{
		name: "password SSH with port 22 forwarded from WAN warns",
		files: map[string]string{
			"firewall": baseFirewall + forwardTo("22"),
			"dropbear": dropbearPasswords,
		},
		want: map[string]string{"ssh_password": Warn},
	},
	{
		name: "password SSH with port 22 closed to WAN is informational",
		files: map[string]string{
			"dropbear": dropbearPasswords,
		},
		want: map[string]string{"ssh_password": Info},
	},
	{
		name: "SSH password logins off is ok",
		want: map[string]string{"ssh_password": OK},
	},
	{
		name: "UPnP enabled is informational",
		files: map[string]string{
			"upnpd": "config upnpd 'config'\n\toption enabled '1'\n",
		},
		want: map[string]string{"upnp": Info},
	},
	{
		name: "UPnP disabled is ok",
		files: map[string]string{
			"upnpd": "config upnpd 'config'\n\toption enabled '0'\n",
		},
		want: map[string]string{"upnp": OK},
	},
	{
		name: "no threat feed enabled is informational",
		files: map[string]string{
			"serpent": strings.Replace(baseSerpent, "option enabled '1'", "option enabled '0'", 1),
		},
		want: map[string]string{"feeds": Info},
	},
	{
		name: "syslog over udp with hashed LAN addresses is informational",
		files: map[string]string{
			"serpent": syslogConf("udp", "hash"),
		},
		want: map[string]string{"syslog_privacy": Info},
	},
	{
		name: "syslog over tls with hashed LAN addresses is ok",
		files: map[string]string{
			"serpent": syslogConf("tls", "hash"),
		},
		want: map[string]string{"syslog_privacy": OK},
	},
	{
		name: "syslog with LAN addresses in clear warns",
		files: map[string]string{
			"serpent": syslogConf("tls", "none"),
		},
		want: map[string]string{"syslog_privacy": Warn},
	},
	{
		name: "unparsable serpent config warns",
		files: map[string]string{
			"serpent": "bogus line\n",
		},
		want: map[string]string{"config": Warn},
	},
}

// fakeUbus answers for the wan network, which is up on eth1.
func fakeUbus(_ context.Context, object, _ string) ([]byte, error) {
	if object == "network.interface.wan" {
		return []byte(`{"up":true,"l3_device":"eth1"}`), nil
	}
	return nil, netdev.ErrNotFound
}

// testEnv reads the firewall below root and resolves the WAN zone through
// fakeUbus. addrs gives the addresses of each device.
func testEnv(root string, addrs map[string][]netip.Addr) Env {
	resolver := netdev.Resolver{FirewallPath: configPath(root, "firewall"), Ubus: fakeUbus}
	return Env{
		Root:        root,
		ZoneDevices: resolver.ZoneDevices,
		DeviceAddrs: func(name string) ([]netip.Addr, error) {
			a, ok := addrs[name]
			if !ok {
				return nil, errors.New("no such device: " + name)
			}
			return a, nil
		},
	}
}

// writeConfig writes the base files, with the overrides of tc, below root.
func writeConfig(t *testing.T, root string, overrides map[string]string) {
	t.Helper()
	files := map[string]string{"firewall": baseFirewall, "dropbear": baseDropbear, "serpent": baseSerpent}
	for k, v := range overrides {
		files[k] = v
	}
	dir := filepath.Join(root, "etc", "config")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		if text == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func byName(rs []Result) map[string]Result {
	m := make(map[string]Result, len(rs))
	for _, r := range rs {
		m[r.Name] = r
	}
	return m
}

// checkWarns fails for a Warn result that does not give an action.
func checkWarns(t *testing.T, rs []Result) {
	t.Helper()
	for _, r := range rs {
		if r.Status == Warn && !strings.Contains(r.Detail, "Action:") {
			t.Errorf("%s: warn without an action: %s", r.Name, r.Detail)
		}
	}
}

func TestRun(t *testing.T) {
	for _, tc := range runCases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeConfig(t, root, tc.files)
			addrs := tc.addrs
			if addrs == nil {
				addrs = publicWAN
			}
			rs := Run(context.Background(), testEnv(root, addrs))
			checkWarns(t, rs)
			got := byName(rs)
			for name, want := range tc.want {
				r, ok := got[name]
				if !ok {
					t.Fatalf("no %s result", name)
				}
				if r.Status != want {
					t.Errorf("%s: status %s, want %s: %s", name, r.Status, want, r.Detail)
				}
			}
		})
	}
}

// TestNoConfig runs on a root without UCI files, as on a host that is not an
// OpenWrt router. Every check degrades to Info or OK, and none fails.
func TestNoConfig(t *testing.T) {
	rs := Run(context.Background(), testEnv(t.TempDir(), publicWAN))
	checkWarns(t, rs)
	want := map[string]string{
		"config": Info, "cgnat": Info, "wan_input": Info, "port_forwards": Info,
		"wan_services": Info, "ssh_password": Info, "upnp": OK, "feeds": Info, "syslog_privacy": OK,
	}
	if len(rs) != len(want) {
		t.Fatalf("got %d results, want %d", len(rs), len(want))
	}
	got := byName(rs)
	for name, status := range want {
		if got[name].Status != status {
			t.Errorf("%s: status %s, want %s: %s", name, got[name].Status, status, got[name].Detail)
		}
	}
}

func TestPortOpens(t *testing.T) {
	cases := []struct {
		list string
		port int
		want bool
	}{
		{"", 22, true},
		{"22", 22, true},
		{"22", 80, false},
		{"80 443", 443, true},
		{"80 443", 22, false},
		{"1000-2000", 1500, true},
		{"1000-2000", 999, false},
		{"ssh", 22, false},
	}
	for _, tc := range cases {
		if got := portOpens(tc.list, tc.port); got != tc.want {
			t.Errorf("portOpens(%q, %d) = %v, want %v", tc.list, tc.port, got, tc.want)
		}
	}
}
