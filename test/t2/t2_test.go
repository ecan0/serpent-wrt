// SPDX-License-Identifier: GPL-2.0

//go:build t2 && linux

// Package t2 runs the daemon in network namespaces and sends real traffic to
// it (test level T2). It needs root, ip, nft, and a kernel with TCX. Run it
// with `make test-t2`.
//
// Topology. The addresses in 11.0.0.0/24 are global unicast on purpose: the
// feed parser rejects private and documentation ranges. They exist only in
// the namespaces.
//
//	wan ns (attacker)      rtr ns (serpent)             lan ns (client)
//	11.0.0.2, .10-.17, .66 -- 11.0.0.1 | 192.168.77.1 -- 192.168.77.2
//	                          10.99.0.2 -- root ns 10.99.0.1 (feed over HTTPS)
package t2

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	nsWAN = "t2wan"
	nsRtr = "t2rtr"
	nsLAN = "t2lan"

	routerWAN = "11.0.0.1"
	feedAddr  = "11.0.0.66"
	lanHost   = "192.168.77.2"
)

// Scenario sources. Each scenario uses its own source address, so the
// policy keys do not mix.
const (
	srcScan     = "11.0.0.10" // S1: TCP scan, firewall accepts
	srcBrute    = "11.0.0.11" // S2: brute force on one port
	srcScanDrop = "11.0.0.12" // S3a: TCP scan, firewall drops
	srcUDPDrop  = "11.0.0.13" // S3b: UDP scan, firewall drops
	srcNormal   = "11.0.0.14" // S6: normal traffic
	srcDNS      = "11.0.0.15" // S6: DNS replies to many local ports
	srcXmas     = "11.0.0.16" // S1b: FIN, NULL, and Xmas probes
	srcFrag     = "11.0.0.17" // S1c: SYN probes in 8-byte first fragments
)

// helper is the traffic job that the test binary runs in a namespace.
type helper struct {
	Proto string `json:"proto"` // tcp or udp
	From  string `json:"from"`
	To    string `json:"to"`
	Ports []int  `json:"ports"`
	Count int    `json:"count"` // connections per port
	// SrcPort sends UDP from this port, one packet per destination port.
	SrcPort int `json:"src_port,omitempty"`
	// Flags are the TCP flags of each raw probe (Proto raw). A probe with
	// Frag set is only the first fragment of the packet, with 8 bytes of TCP.
	Flags byte `json:"flags,omitempty"`
	Frag  bool `json:"frag,omitempty"`
}

func TestMain(m *testing.M) {
	if spec := os.Getenv("T2_HELPER"); spec != "" {
		var h helper
		if err := json.Unmarshal([]byte(spec), &h); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		runHelper(h)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runHelper sends the traffic. Connections are not expected to succeed: the
// sensor sees the first packet before the firewall.
func runHelper(h helper) {
	if h.Proto == "raw" {
		if err := sendRaw(h); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if h.Proto == "udp" && h.SrcPort != 0 {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(h.From), Port: h.SrcPort})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer func() { _ = c.Close() }()
		for _, p := range h.Ports {
			_, _ = c.WriteToUDP([]byte("t2"), &net.UDPAddr{IP: net.ParseIP(h.To), Port: p})
		}
		return
	}
	var wg sync.WaitGroup
	for _, p := range h.Ports {
		for range max(h.Count, 1) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				dst := net.JoinHostPort(h.To, fmt.Sprint(p))
				switch h.Proto {
				case "udp":
					d := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(h.From)}}
					if c, err := d.Dial("udp", dst); err == nil {
						_, _ = c.Write([]byte("t2"))
						_ = c.Close()
					}
				default:
					d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(h.From)}, Timeout: 300 * time.Millisecond}
					if c, err := d.Dial("tcp", dst); err == nil {
						_ = c.Close()
					}
				}
			}()
		}
		if h.Count > 1 {
			wg.Wait() // brute force: one port, sequential batches
		}
	}
	wg.Wait()
}

// TCP flag bits for raw probes.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpPSH = 0x08
	tcpURG = 0x20
)

// sendRaw sends one hand-made IPv4 TCP probe for each port, as nmap -sF, -sN,
// -sX, and -f do. The kernel fills the IP checksum. The TCP checksum stays 0:
// the sensor does not check it.
func sendRaw(h helper) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	src, dst := net.ParseIP(h.From).To4(), net.ParseIP(h.To).To4()
	var to unix.SockaddrInet4
	copy(to.Addr[:], dst)
	for i, p := range h.Ports {
		tcp := make([]byte, 20)
		tcp[0], tcp[1] = byte(40000>>8), byte(40000&0xff)
		tcp[2], tcp[3] = byte(p>>8), byte(p)
		tcp[12] = 5 << 4
		tcp[13] = h.Flags
		tcp[14], tcp[15] = 0x04, 0x00 // window 1024
		ip := make([]byte, 20)
		ip[0] = 0x45
		ip[8] = 64
		ip[9] = unix.IPPROTO_TCP
		ip[4], ip[5] = byte((i+1)>>8), byte(i+1) // ID
		copy(ip[12:16], src)
		copy(ip[16:20], dst)
		payload := tcp
		if h.Frag {
			payload = tcp[:8]
			ip[6] = 0x20 // MF, offset 0
		}
		pkt := append(ip, payload...)
		pkt[2], pkt[3] = byte(len(pkt)>>8), byte(len(pkt))
		if err := unix.Sendto(fd, pkt, 0, &to); err != nil {
			return fmt.Errorf("port %d: %w", p, err)
		}
	}
	return nil
}

func run(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func nsRun(t *testing.T, ns string, args ...string) {
	t.Helper()
	run(t, append([]string{"ip", "netns", "exec", ns}, args...)...)
}

func traffic(t *testing.T, ns string, h helper) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := json.Marshal(h)
	cmd := exec.Command("ip", "netns", "exec", ns, exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), "T2_HELPER="+string(spec))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("traffic %+v: %v\n%s", h, err, out)
	}
}

func setupNetwork(t *testing.T) {
	for _, ns := range []string{nsWAN, nsRtr, nsLAN} {
		_ = exec.Command("ip", "netns", "del", ns).Run()
		run(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	}
	_ = exec.Command("ip", "link", "del", "t2m0").Run()

	run(t, "ip", "link", "add", "t2w0", "netns", nsWAN, "type", "veth", "peer", "t2w1", "netns", nsRtr)
	run(t, "ip", "link", "add", "t2l0", "netns", nsLAN, "type", "veth", "peer", "t2l1", "netns", nsRtr)
	run(t, "ip", "link", "add", "t2m0", "type", "veth", "peer", "t2m1", "netns", nsRtr)
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "t2m0").Run() })

	for _, a := range []string{"11.0.0.2", srcScan, srcBrute, srcScanDrop, srcUDPDrop, srcNormal, srcDNS, srcXmas, srcFrag, feedAddr} {
		nsRun(t, nsWAN, "ip", "addr", "add", a+"/24", "dev", "t2w0")
	}
	nsRun(t, nsRtr, "ip", "addr", "add", routerWAN+"/24", "dev", "t2w1")
	nsRun(t, nsRtr, "ip", "addr", "add", "192.168.77.1/24", "dev", "t2l1")
	nsRun(t, nsRtr, "ip", "addr", "add", "10.99.0.2/30", "dev", "t2m1")
	nsRun(t, nsLAN, "ip", "addr", "add", lanHost+"/24", "dev", "t2l0")
	run(t, "ip", "addr", "add", "10.99.0.1/30", "dev", "t2m0")
	for ns, devs := range map[string][]string{nsWAN: {"lo", "t2w0"}, nsRtr: {"lo", "t2w1", "t2l1", "t2m1"}, nsLAN: {"lo", "t2l0"}} {
		for _, d := range devs {
			nsRun(t, ns, "ip", "link", "set", d, "up")
		}
	}
	run(t, "ip", "link", "set", "t2m0", "up")
	nsRun(t, nsLAN, "ip", "route", "add", "default", "via", "192.168.77.1")
	nsRun(t, nsRtr, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	// S3a and S3b: the firewall drops these sources on input.
	nsRun(t, nsRtr, "nft", fmt.Sprintf(
		"add table inet t2; add chain inet t2 input { type filter hook input priority 0; policy accept; }; "+
			"add rule inet t2 input ip saddr { %s, %s } drop", srcScanDrop, srcUDPDrop))
}

// feedServer serves the test feed over HTTPS on the management link.
func feedServer(t *testing.T, dir string) (url, caFile string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "t2 feed"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("10.99.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "10.99.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, "# t2 feed\n%s/32\n", feedAddr)
		}),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + ln.Addr().String() + "/feed.txt", caFile
}

// daemon runs serpent in the router namespace and records its log lines.
type daemon struct {
	mu    sync.Mutex
	lines []string
}

func (d *daemon) count(substr string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, l := range d.lines {
		if strings.Contains(l, substr) {
			n++
		}
	}
	return n
}

func (d *daemon) wait(t *testing.T, substr string, n int) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if d.count(substr) >= n {
			return
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	t.Fatalf("no %d log line(s) with %q:\n%s", n, substr, strings.Join(d.lines, "\n"))
}

func startDaemon(t *testing.T, bin, dir, feedURL, caFile string) *daemon {
	cfg := fmt.Sprintf(`
config serpent 'main'
	option log_level 'debug'
	list device 't2w1'
	list lan_device 't2l1'

config feeds 'feeds'
	option cache_dir '%s/feeds'

config feed 't2'
	option enabled '1'
	option url '%s'
	option refresh_seconds '3600'

config sink 'json'
	option path '%s/events.json'

config sink 'heartbeat'
	option interval_seconds '0'
`, dir, feedURL, dir)
	path := filepath.Join(dir, "serpent")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", nsRtr, bin, "run", "--config", path)
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+caFile)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 5 * time.Second
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	d := &daemon{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			d.mu.Lock()
			d.lines = append(d.lines, sc.Text())
			d.mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		<-done
		if t.Failed() {
			t.Logf("daemon log:\n%s", strings.Join(d.lines, "\n"))
		}
	})
	d.wait(t, "msg=attached", 2)
	d.wait(t, "msg=\"feed loaded\"", 1)
	return d
}

// ecs is the part of an event that the test checks.
type ecs struct {
	Event struct {
		Kind     string `json:"kind"`
		Action   string `json:"action"`
		Severity int    `json:"severity"`
	} `json:"event"`
	Rule    struct{ Name string } `json:"rule"`
	Network struct {
		Direction string `json:"direction"`
		Transport string `json:"transport"`
	} `json:"network"`
	Source      struct{ IP string } `json:"source"`
	Destination struct{ IP string } `json:"destination"`
	Threat      struct {
		Indicator struct{ Provider string } `json:"indicator"`
	} `json:"threat"`
}

func readEvents(t *testing.T, path string) []ecs {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out []ecs
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var e ecs
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("event %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

// waitEvent waits for an alert that matches.
func waitEvent(t *testing.T, path string, match func(ecs) bool) ecs {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		for _, e := range readEvents(t, path) {
			if e.Event.Kind == "alert" && match(e) {
				return e
			}
		}
	}
	t.Fatalf("no matching alert in %s: %+v", path, readEvents(t, path))
	return ecs{}
}

func ports(from, n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = from + i
	}
	return out
}

func TestScenarios(t *testing.T) {
	bin := os.Getenv("SERPENT_BIN")
	if bin == "" {
		t.Skip("set SERPENT_BIN to the serpent binary")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	setupNetwork(t)
	feedURL, caFile := feedServer(t, dir)
	startDaemon(t, bin, dir, feedURL, caFile)
	events := filepath.Join(dir, "events.json")

	t.Run("S1_tcp_scan", func(t *testing.T) {
		traffic(t, nsWAN, helper{Proto: "tcp", From: srcScan, To: routerWAN, Ports: ports(1000, 30)})
		e := waitEvent(t, events, func(e ecs) bool { return e.Source.IP == srcScan })
		if e.Rule.Name != "ext_scan" || e.Network.Direction != "inbound" || e.Destination.IP != routerWAN {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("S1b_fin_null_xmas_probes", func(t *testing.T) {
		traffic(t, nsWAN, helper{Proto: "raw", From: srcXmas, To: routerWAN, Ports: ports(1200, 10), Flags: tcpFIN})
		traffic(t, nsWAN, helper{Proto: "raw", From: srcXmas, To: routerWAN, Ports: ports(1210, 10)})
		traffic(t, nsWAN, helper{Proto: "raw", From: srcXmas, To: routerWAN, Ports: ports(1220, 10), Flags: tcpFIN | tcpPSH | tcpURG})
		e := waitEvent(t, events, func(e ecs) bool { return e.Source.IP == srcXmas })
		if e.Rule.Name != "ext_scan" || e.Network.Transport != "tcp" {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("S1c_syn_probes_in_tiny_fragments", func(t *testing.T) {
		traffic(t, nsWAN, helper{Proto: "raw", From: srcFrag, To: routerWAN, Ports: ports(1300, 30), Flags: tcpSYN, Frag: true})
		e := waitEvent(t, events, func(e ecs) bool { return e.Source.IP == srcFrag })
		if e.Rule.Name != "ext_scan" {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("S2_brute_force", func(t *testing.T) {
		traffic(t, nsWAN, helper{Proto: "tcp", From: srcBrute, To: routerWAN, Ports: []int{22}, Count: 30})
		e := waitEvent(t, events, func(e ecs) bool { return e.Source.IP == srcBrute })
		if e.Rule.Name != "brute_force" {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("S3a_tcp_scan_dropped_by_firewall", func(t *testing.T) {
		traffic(t, nsWAN, helper{Proto: "tcp", From: srcScanDrop, To: routerWAN, Ports: ports(2000, 30)})
		e := waitEvent(t, events, func(e ecs) bool { return e.Source.IP == srcScanDrop })
		if e.Rule.Name != "ext_scan" {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("S3b_udp_scan_dropped_by_firewall", func(t *testing.T) {
		traffic(t, nsWAN, helper{Proto: "udp", From: srcUDPDrop, To: routerWAN, Ports: ports(3000, 30)})
		e := waitEvent(t, events, func(e ecs) bool { return e.Source.IP == srcUDPDrop })
		if e.Rule.Name != "ext_scan" || e.Network.Transport != "udp" {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("S5_feed_inbound", func(t *testing.T) {
		traffic(t, nsWAN, helper{Proto: "tcp", From: feedAddr, To: routerWAN, Ports: []int{443}})
		e := waitEvent(t, events, func(e ecs) bool { return e.Source.IP == feedAddr })
		if e.Rule.Name != "feed_match" || e.Network.Direction != "inbound" || e.Threat.Indicator.Provider != "t2" {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("S5b_feed_outbound_from_lan", func(t *testing.T) {
		traffic(t, nsLAN, helper{Proto: "udp", From: lanHost, To: feedAddr, Ports: []int{53}})
		e := waitEvent(t, events, func(e ecs) bool { return e.Destination.IP == feedAddr })
		if e.Rule.Name != "feed_match" || e.Network.Direction != "outbound" || e.Source.IP != lanHost || e.Event.Severity != 7 {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("S6_normal_traffic_no_alert", func(t *testing.T) {
		traffic(t, nsWAN, helper{Proto: "tcp", From: srcNormal, To: routerWAN, Ports: []int{80, 443}, Count: 3})
		traffic(t, nsWAN, helper{Proto: "udp", From: srcDNS, To: routerWAN, Ports: ports(40000, 40), SrcPort: 53})
		time.Sleep(2 * time.Second)
		for _, e := range readEvents(t, events) {
			if e.Source.IP == srcNormal || e.Source.IP == srcDNS {
				t.Fatalf("alert for normal traffic: %+v", e)
			}
		}
	})
}
