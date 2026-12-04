// SPDX-License-Identifier: GPL-2.0

package sink

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/ecan0/serpent-wrt/internal/event"
)

// Syslog transports.
const (
	SyslogUDP = "udp"
	SyslogTCP = "tcp"
	SyslogTLS = "tls"
)

// Message formats. RFC 5424 is the default. BSD (RFC 3164 style, with a
// program name and PID in the header) is for receivers that parse the
// header to find the program name, such as Wazuh.
const (
	FormatRFC5424 = "rfc5424"
	FormatBSD     = "bsd"
)

// Stream framing for tcp and tls (RFC 6587).
const (
	// FramingOctetCounting puts the message length and a space before
	// each message. It is the default.
	FramingOctetCounting = "octet-counting"
	// FramingLF puts a line feed after each message. Use it for receivers
	// that do not support octet counting. The JSON in MSG never contains
	// a line feed.
	FramingLF = "lf"
)

// Syslog defaults.
const (
	DefaultSyslogFacility     = "local0"
	DefaultSyslogDialTimeout  = 10 * time.Second
	DefaultSyslogWriteTimeout = 5 * time.Second
	DefaultSyslogMinBackoff   = time.Second
	DefaultSyslogMaxBackoff   = time.Minute
)

// Syslog severities (RFC 5424, section 6.2.1).
const (
	SeverityWarning = 4
	SeverityNotice  = 5
	SeverityInfo    = 6
)

var syslogFacilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5,
	"lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19,
	"local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

// SyslogConfig configures a Syslog sink.
type SyslogConfig struct {
	// Network is SyslogUDP (the default), SyslogTCP, or SyslogTLS.
	Network string
	// Address is host:port. If the port is missing, the sink uses 514
	// for udp and tcp, and 6514 for tls.
	Address string
	// Hostname is the HOSTNAME field. Empty gives "-".
	Hostname string
	// Facility is a facility name such as "daemon" or "local0". The
	// default is DefaultSyslogFacility.
	Facility string
	// Format is FormatRFC5424 (the default) or FormatBSD.
	Format string
	// Framing is FramingOctetCounting (the default) or FramingLF. It
	// applies to tcp and tls.
	Framing string
	// CAFile is a PEM file with the CA certificates for tls. Empty uses
	// the system roots.
	CAFile string
	// ServerName is the name that the server certificate must match. The
	// default is the host part of Address.
	ServerName string
	// QueueSize is the number of events that can wait for the writer.
	// The default is DefaultQueueSize.
	QueueSize int
	// DialTimeout and WriteTimeout limit one connect and one write.
	DialTimeout  time.Duration
	WriteTimeout time.Duration
	// MinBackoff and MaxBackoff limit the wait between connect attempts.
	// The wait doubles after each failure, up to MaxBackoff.
	MinBackoff time.Duration
	MaxBackoff time.Duration
}

// Syslog sends events as RFC 5424 messages. MSG is the ECS event JSON.
// APP-NAME is "serpent", PROCID is the process ID, and MSGID is the event
// action. Handle does not block: a writer goroutine empties a bounded
// queue, and Handle drops and counts events when the queue is full. If the
// connection fails, the sink connects again with capped exponential
// backoff. Health is not OK while the sink is disconnected.
type Syslog struct {
	cfg      SyslogConfig
	facility int
	pid      int
	tls      *tls.Config

	st     stats
	q      *queue
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	// The writer goroutine owns backoff.
	backoff time.Duration
}

// NewSyslog checks cfg and starts the writer goroutine. The goroutine
// connects in the background.
func NewSyslog(cfg SyslogConfig) (*Syslog, error) {
	if cfg.Network == "" {
		cfg.Network = SyslogUDP
	}
	defPort := "514"
	switch cfg.Network {
	case SyslogUDP, SyslogTCP:
	case SyslogTLS:
		defPort = "6514"
	default:
		return nil, fmt.Errorf("syslog: unknown network %q", cfg.Network)
	}
	if cfg.Address == "" {
		return nil, errors.New("syslog: address is empty")
	}
	host, _, err := net.SplitHostPort(cfg.Address)
	if err != nil {
		host = cfg.Address
		cfg.Address = net.JoinHostPort(cfg.Address, defPort)
	}
	if cfg.Facility == "" {
		cfg.Facility = DefaultSyslogFacility
	}
	facility, ok := syslogFacilities[cfg.Facility]
	if !ok {
		return nil, fmt.Errorf("syslog: unknown facility %q", cfg.Facility)
	}
	switch cfg.Format {
	case "":
		cfg.Format = FormatRFC5424
	case FormatRFC5424, FormatBSD:
	default:
		return nil, fmt.Errorf("syslog: unknown format %q", cfg.Format)
	}
	switch cfg.Framing {
	case "":
		cfg.Framing = FramingOctetCounting
	case FramingOctetCounting, FramingLF:
	default:
		return nil, fmt.Errorf("syslog: unknown framing %q", cfg.Framing)
	}
	cfg.Hostname = syslogField(cfg.Hostname, 255)
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultSyslogDialTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultSyslogWriteTimeout
	}
	if cfg.MinBackoff <= 0 {
		cfg.MinBackoff = DefaultSyslogMinBackoff
	}
	if cfg.MaxBackoff < cfg.MinBackoff {
		cfg.MaxBackoff = max(DefaultSyslogMaxBackoff, cfg.MinBackoff)
	}

	s := &Syslog{cfg: cfg, facility: facility, pid: os.Getpid(), done: make(chan struct{})}
	if cfg.Network == SyslogTLS {
		s.tls = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.ServerName}
		if s.tls.ServerName == "" {
			s.tls.ServerName = host
		}
		if cfg.CAFile != "" {
			pem, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, fmt.Errorf("syslog: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("syslog: no certificates in %s", cfg.CAFile)
			}
			s.tls.RootCAs = pool
		}
	}
	s.q = newQueue(cfg.QueueSize, &s.st)
	s.st.set(false, errors.New("not connected"))
	s.ctx, s.cancel = context.WithCancel(context.Background())
	go s.run()
	return s, nil
}

// Handle queues e. The caller must not change e after the call.
func (s *Syslog) Handle(e event.Event) { s.q.put(e) }

// Health reports the counters. OK is true while the sink is connected.
func (s *Syslog) Health() Health { return s.st.health("syslog") }

// Close sends the queued events if the sink is connected, drops the rest,
// and closes the connection.
func (s *Syslog) Close() error {
	s.q.close()
	s.cancel()
	<-s.done
	return nil
}

// SyslogSeverity maps an event to a syslog severity:
//
//	event.kind  event.action  severity
//	alert       feed_match    warning (4)
//	alert       brute_force   warning (4)
//	alert       ext_scan      notice (5)
//	alert       other         notice (5)
//	event       any           info (6)
func SyslogSeverity(e event.Event) int {
	if e.Event.Kind != event.KindAlert {
		return SeverityInfo
	}
	switch e.Event.Action {
	case event.ActionFeedMatch, event.ActionBruteForce:
		return SeverityWarning
	default:
		return SeverityNotice
	}
}

func (s *Syslog) run() {
	defer close(s.done)
	var c *syslogConn
	defer func() {
		if c != nil {
			c.close()
		}
	}()
	var msg, frame []byte
	for {
		if c == nil {
			if c = s.connect(); c == nil {
				s.dropQueued()
				return
			}
		}
		select {
		case e, ok := <-s.q.ch:
			if !ok {
				return
			}
			var err error
			if msg, err = s.format(msg[:0], e); err != nil {
				s.st.drop(err)
				continue
			}
			frame = s.frame(frame[:0], msg)
			for {
				err := c.write(frame, s.cfg.WriteTimeout)
				if err == nil {
					s.st.written.Add(1)
					s.backoff = 0
					break
				}
				s.st.set(false, err)
				c.close()
				if c = s.connect(); c == nil {
					s.st.drop(nil)
					s.dropQueued()
					return
				}
			}
		case <-c.dead:
			s.st.set(false, c.readErr)
			c.close()
			c = nil
		}
	}
}

// connect dials until it succeeds or Close is called. It returns nil after
// Close.
func (s *Syslog) connect() *syslogConn {
	for {
		if s.ctx.Err() != nil {
			return nil
		}
		c, err := s.dial()
		if err == nil {
			s.st.set(true, nil)
			return c
		}
		s.st.set(false, err)
		if s.backoff == 0 {
			s.backoff = s.cfg.MinBackoff
		} else {
			s.backoff = min(2*s.backoff, s.cfg.MaxBackoff)
		}
		t := time.NewTimer(s.backoff)
		select {
		case <-s.ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

func (s *Syslog) dial() (*syslogConn, error) {
	ctx, cancel := context.WithTimeout(s.ctx, s.cfg.DialTimeout)
	defer cancel()
	d := &net.Dialer{}
	var (
		conn net.Conn
		err  error
	)
	switch s.cfg.Network {
	case SyslogTLS:
		conn, err = (&tls.Dialer{NetDialer: d, Config: s.tls}).DialContext(ctx, "tcp", s.cfg.Address)
	default:
		conn, err = d.DialContext(ctx, s.cfg.Network, s.cfg.Address)
	}
	if err != nil {
		return nil, fmt.Errorf("syslog: %w", err)
	}
	c := &syslogConn{conn: conn}
	if s.cfg.Network != SyslogUDP {
		// A syslog server sends nothing. A read returns when the server
		// closes the connection, so the sink sees the loss before the
		// next write.
		c.dead = make(chan struct{})
		go c.watch()
	}
	return c, nil
}

func (s *Syslog) dropQueued() {
	for range s.q.ch {
		s.st.drop(nil)
	}
}

// format appends the RFC 5424 message for e to dst:
//
//	<PRI>1 TIMESTAMP HOSTNAME serpent PROCID MSGID - MSG
func (s *Syslog) format(dst []byte, e event.Event) ([]byte, error) {
	var body bytes.Buffer
	if err := encodeEvent(&body, e); err != nil {
		return dst, fmt.Errorf("syslog: %w", err)
	}
	ts := e.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	if s.cfg.Format == FormatBSD {
		return s.formatBSD(dst, e, ts, body.Bytes()), nil
	}
	dst = append(dst, '<')
	dst = strconv.AppendInt(dst, int64(s.facility*8+SyslogSeverity(e)), 10)
	dst = append(dst, ">1 "...)
	dst = ts.UTC().AppendFormat(dst, "2006-01-02T15:04:05.000000Z07:00")
	dst = append(dst, ' ')
	dst = append(dst, s.cfg.Hostname...)
	dst = append(dst, " serpent "...)
	dst = strconv.AppendInt(dst, int64(s.pid), 10)
	dst = append(dst, ' ')
	dst = append(dst, syslogField(e.Event.Action, 32)...)
	dst = append(dst, " - "...)
	return append(dst, bytes.TrimSuffix(body.Bytes(), []byte{'\n'})...), nil
}

// formatBSD appends one BSD-style message:
//
//	<PRI>Mmm dd hh:mm:ss HOSTNAME serpent[PID]: MSG
//
// The time is UTC. The day is space-padded, as RFC 3164 requires.
func (s *Syslog) formatBSD(dst []byte, e event.Event, ts time.Time, msg []byte) []byte {
	dst = append(dst, '<')
	dst = strconv.AppendInt(dst, int64(s.facility*8+SyslogSeverity(e)), 10)
	dst = append(dst, '>')
	dst = ts.UTC().AppendFormat(dst, "Jan _2 15:04:05")
	dst = append(dst, ' ')
	dst = append(dst, s.cfg.Hostname...)
	dst = append(dst, " serpent["...)
	dst = strconv.AppendInt(dst, int64(s.pid), 10)
	dst = append(dst, "]: "...)
	return append(dst, bytes.TrimSuffix(msg, []byte{'\n'})...)
}

func (s *Syslog) frame(dst, msg []byte) []byte {
	switch {
	case s.cfg.Network == SyslogUDP:
		return append(dst, msg...)
	case s.cfg.Framing == FramingLF:
		return append(append(dst, msg...), '\n')
	default:
		dst = strconv.AppendInt(dst, int64(len(msg)), 10)
		dst = append(dst, ' ')
		return append(dst, msg...)
	}
}

// syslogField makes v a valid RFC 5424 header field: printable US-ASCII
// without spaces, at most n bytes. Empty gives the nil value "-".
func syslogField(v string, n int) string {
	b := make([]byte, 0, min(len(v), n))
	for i := 0; i < len(v) && len(b) < n; i++ {
		if c := v[i]; c >= 33 && c <= 126 {
			b = append(b, c)
		}
	}
	if len(b) == 0 {
		return "-"
	}
	return string(b)
}

// syslogConn is one connection. dead closes when the server closes a
// stream connection.
type syslogConn struct {
	conn    net.Conn
	dead    chan struct{}
	readErr error
}

func (c *syslogConn) write(p []byte, timeout time.Duration) error {
	if err := c.conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("syslog: %w", err)
	}
	if _, err := c.conn.Write(p); err != nil {
		return fmt.Errorf("syslog: %w", err)
	}
	return nil
}

func (c *syslogConn) watch() {
	_, err := io.Copy(io.Discard, c.conn)
	if err == nil {
		err = io.EOF
	}
	c.readErr = fmt.Errorf("syslog: connection lost: %w", err)
	close(c.dead)
}

func (c *syslogConn) close() {
	c.conn.Close()
}
