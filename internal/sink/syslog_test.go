// SPDX-License-Identifier: GPL-2.0

package sink

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ecan0/serpent-wrt/internal/event"
)

// syslogMsg is a parsed RFC 5424 message.
type syslogMsg struct {
	pri, host, app, procid, msgid, sd string
	ts                                time.Time
	ev                                event.Event
}

func parseSyslog(t *testing.T, raw string) syslogMsg {
	t.Helper()
	f := strings.SplitN(raw, " ", 8)
	if len(f) != 8 {
		t.Fatalf("message has %d fields: %q", len(f), raw)
	}
	if !strings.HasPrefix(f[0], "<") || !strings.HasSuffix(f[0], ">1") {
		t.Fatalf("bad PRI and VERSION %q", f[0])
	}
	ts, err := time.Parse(time.RFC3339Nano, f[1])
	if err != nil {
		t.Fatalf("timestamp %q: %v", f[1], err)
	}
	m := syslogMsg{pri: strings.TrimSuffix(f[0][1:], ">1"), ts: ts, host: f[2], app: f[3], procid: f[4], msgid: f[5], sd: f[6]}
	if err := json.Unmarshal([]byte(f[7]), &m.ev); err != nil {
		t.Fatalf("MSG %q: %v", f[7], err)
	}
	return m
}

// readOctetFrame reads one RFC 6587 octet-counted frame.
func readOctetFrame(r *bufio.Reader) (string, error) {
	n, err := r.ReadString(' ')
	if err != nil {
		return "", err
	}
	size, err := strconv.Atoi(strings.TrimSuffix(n, " "))
	if err != nil {
		return "", err
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func newTestSyslog(t *testing.T, cfg SyslogConfig) *Syslog {
	t.Helper()
	cfg.Hostname = "router"
	cfg.MinBackoff = 10 * time.Millisecond
	cfg.MaxBackoff = 50 * time.Millisecond
	s, err := NewSyslog(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSyslogFormat(t *testing.T) {
	s, err := NewSyslog(SyslogConfig{Address: "127.0.0.1:9", Hostname: "my router\n", Facility: "daemon"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	e := testEvent(event.KindAlert, event.ActionFeedMatch, 5)
	msg, err := s.format(nil, e)
	if err != nil {
		t.Fatal(err)
	}
	want := "<28>1 2026-12-02T10:00:05.000000Z myrouter serpent " + strconv.Itoa(os.Getpid()) + " feed_match - {"
	if !strings.HasPrefix(string(msg), want) {
		t.Fatalf("got  %q\nwant %q...", msg, want)
	}
	if strings.ContainsRune(string(msg), '\n') {
		t.Errorf("message has a line feed: %q", msg)
	}
	m := parseSyslog(t, string(msg))
	if m.ev.Serpent.Count != 5 {
		t.Errorf("MSG count %d", m.ev.Serpent.Count)
	}

	for _, tc := range []struct {
		kind, action string
		want         int
	}{
		{event.KindAlert, event.ActionFeedMatch, SeverityWarning},
		{event.KindAlert, event.ActionBruteForce, SeverityWarning},
		{event.KindAlert, event.ActionExtScan, SeverityNotice},
		{event.KindAlert, "other", SeverityNotice},
		{event.KindEvent, event.ActionHeartbeat, SeverityInfo},
	} {
		if got := SyslogSeverity(event.Event{Event: event.Meta{Kind: tc.kind, Action: tc.action}}); got != tc.want {
			t.Errorf("%s/%s: severity %d, want %d", tc.kind, tc.action, got, tc.want)
		}
	}
}

func TestSyslogConfigErrors(t *testing.T) {
	for _, cfg := range []SyslogConfig{
		{},
		{Address: "127.0.0.1:514", Network: "sctp"},
		{Address: "127.0.0.1:514", Facility: "local9"},
		{Address: "127.0.0.1:514", Network: SyslogTCP, Framing: "nul"},
		{Address: "127.0.0.1:6514", Network: SyslogTLS, CAFile: filepath.Join(t.TempDir(), "none.pem")},
	} {
		if s, err := NewSyslog(cfg); err == nil {
			s.Close()
			t.Errorf("%+v: no error", cfg)
		}
	}
}

func TestSyslogUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s := newTestSyslog(t, SyslogConfig{Network: SyslogUDP, Address: pc.LocalAddr().String()})
	s.Handle(testEvent(event.KindEvent, event.ActionHeartbeat, 1))

	buf := make([]byte, 64<<10)
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := parseSyslog(t, string(buf[:n]))
	if m.pri != "134" || m.host != "router" || m.app != "serpent" || m.msgid != "heartbeat" || m.sd != "-" {
		t.Errorf("header %+v", m)
	}
	if m.ev.Event.Action != event.ActionHeartbeat {
		t.Errorf("action %q", m.ev.Event.Action)
	}
}

func TestSyslogTCPOctetCounting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := newTestSyslog(t, SyslogConfig{Network: SyslogTCP, Address: ln.Addr().String()})
	for i := range 3 {
		s.Handle(testEvent(event.KindAlert, event.ActionExtScan, i))
	}
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	for i := range 3 {
		raw, err := readOctetFrame(r)
		if err != nil {
			t.Fatal(err)
		}
		m := parseSyslog(t, raw)
		if m.pri != "133" || m.ev.Serpent.Count != uint64(i) {
			t.Errorf("frame %d: pri %s count %d", i, m.pri, m.ev.Serpent.Count)
		}
	}
	waitFor(t, func() bool { return s.Health().Written == 3 })
	if h := s.Health(); !h.OK || h.LastError != "" || h.Name != "syslog" {
		t.Errorf("health %+v", h)
	}
}

func TestSyslogTCPLineFraming(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := newTestSyslog(t, SyslogConfig{Network: SyslogTCP, Address: ln.Addr().String(), Framing: FramingLF})
	s.Handle(testEvent(event.KindAlert, event.ActionBruteForce, 2))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if m := parseSyslog(t, strings.TrimSuffix(line, "\n")); m.msgid != "brute_force" {
		t.Errorf("msgid %q", m.msgid)
	}
}

// selfSigned makes a certificate for localhost and 127.0.0.1 and writes it
// as PEM to a file.
func selfSigned(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, caFile
}

func TestSyslogTLS(t *testing.T) {
	cert, caFile := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := newTestSyslog(t, SyslogConfig{Network: SyslogTLS, Address: ln.Addr().String(), CAFile: caFile, ServerName: "localhost"})
	s.Handle(testEvent(event.KindAlert, event.ActionFeedMatch, 4))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := readOctetFrame(bufio.NewReader(c))
	if err != nil {
		t.Fatal(err)
	}
	if m := parseSyslog(t, raw); m.pri != "132" || m.ev.Serpent.Count != 4 {
		t.Errorf("pri %s count %d", m.pri, m.ev.Serpent.Count)
	}
	if v := c.(*tls.Conn).ConnectionState().Version; v < tls.VersionTLS12 {
		t.Errorf("TLS version %x", v)
	}
}

func TestSyslogTLSRejectsUnknownCA(t *testing.T) {
	cert, _ := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	_, otherCA := selfSigned(t)
	s := newTestSyslog(t, SyslogConfig{Network: SyslogTLS, Address: ln.Addr().String(), CAFile: otherCA, ServerName: "localhost"})
	waitFor(t, func() bool { return strings.Contains(s.Health().LastError, "certificate") })
	if h := s.Health(); h.OK {
		t.Errorf("health %+v", h)
	}
}

func TestSyslogReconnectsAfterTCPRestart(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	s := newTestSyslog(t, SyslogConfig{Network: SyslogTCP, Address: addr})
	s.Handle(testEvent(event.KindAlert, event.ActionExtScan, 0))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := readOctetFrame(bufio.NewReader(c)); err != nil {
		t.Fatal(err)
	}

	// Stop the server. The sink must report the loss.
	ln.Close()
	c.Close()
	waitFor(t, func() bool { h := s.Health(); return !h.OK && h.LastError != "" })

	// Start the server again on the same address.
	ln, err = net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conns := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				close(conns)
				return
			}
			conns <- c
		}
	}()
	waitFor(t, func() bool { return s.Health().OK })
	c = <-conns
	defer c.Close()
	s.Handle(testEvent(event.KindAlert, event.ActionExtScan, 1))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := readOctetFrame(bufio.NewReader(c))
	if err != nil {
		t.Fatal(err)
	}
	if m := parseSyslog(t, raw); m.ev.Serpent.Count != 1 {
		t.Errorf("count %d", m.ev.Serpent.Count)
	}
	if h := s.Health(); !h.OK || h.LastError != "" {
		t.Errorf("health %+v", h)
	}
}

func TestSyslogDropsWhileDisconnected(t *testing.T) {
	// Nothing listens on this address.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	s, err := NewSyslog(SyslogConfig{Network: SyslogTCP, Address: addr, QueueSize: 2, MinBackoff: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	const n = 10
	for i := range n {
		s.Handle(testEvent(event.KindAlert, event.ActionExtScan, i))
	}
	waitFor(t, func() bool { return s.Health().LastError != "not connected" })
	if h := s.Health(); h.OK || h.Dropped != n-2 {
		t.Errorf("health %+v", h)
	}
	start := time.Now()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Close took %v", d)
	}
	if h := s.Health(); h.Dropped != n || h.Written != 0 {
		t.Errorf("after close: %+v", h)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The BSD format puts the program name and PID in the header, which Wazuh
// reads before it decodes the JSON body.
func TestSyslogFormatBSD(t *testing.T) {
	s, err := NewSyslog(SyslogConfig{Address: "127.0.0.1:9", Hostname: "router", Facility: "daemon", Format: FormatBSD})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	e := testEvent(event.KindAlert, event.ActionFeedMatch, 5)
	msg, err := s.format(nil, e)
	if err != nil {
		t.Fatal(err)
	}
	// 2026-12-02 is a Wednesday; "Dec  2" has a space-padded day.
	want := "<28>Dec  2 10:00:05 router serpent[" + strconv.Itoa(os.Getpid()) + "]: {"
	if !strings.HasPrefix(string(msg), want) {
		t.Fatalf("got  %q\nwant %q...", msg, want)
	}
	if strings.ContainsRune(string(msg), '\n') {
		t.Errorf("message has a line feed: %q", msg)
	}
	if !strings.HasSuffix(string(msg), "}") {
		t.Errorf("JSON body not at the end: %q", msg)
	}
}

func TestSyslogConfigFormat(t *testing.T) {
	if _, err := NewSyslog(SyslogConfig{Address: "127.0.0.1:9", Format: "cef"}); err == nil {
		t.Fatal("unknown format accepted")
	}
}
