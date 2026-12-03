// SPDX-License-Identifier: GPL-2.0

// Package daemon connects the sensor, the feeds, the analyzer, the policy,
// the sinks, and the status API.
package daemon

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ecan0/serpent-wrt/internal/analyzer"
	"github.com/ecan0/serpent-wrt/internal/bpf"
	"github.com/ecan0/serpent-wrt/internal/config"
	"github.com/ecan0/serpent-wrt/internal/event"
	"github.com/ecan0/serpent-wrt/internal/feed"
	"github.com/ecan0/serpent-wrt/internal/netdev"
	"github.com/ecan0/serpent-wrt/internal/policy"
	"github.com/ecan0/serpent-wrt/internal/sensor"
	"github.com/ecan0/serpent-wrt/internal/sink"
	"github.com/ecan0/serpent-wrt/internal/status"
)

// Options are the inputs that do not come from the UCI file.
type Options struct {
	Version      string
	FirewallPath string // usually /etc/config/firewall
	KeyPath      string // HMAC key for hashed LAN identifiers, usually /etc/serpent/lan.key
	Log          *slog.Logger
	Level        *slog.LevelVar
}

// queueSize is the observation queue between the ring buffer reader and the
// analyzer. A full queue drops observations and counts them.
const queueSize = 4096

// tick is the interval of state pruning and summary flushing.
const tick = 10 * time.Second

// heartbeatDelay is the time from start to the first heartbeat.
const heartbeatDelay = 10 * time.Second

// Daemon is one running instance.
type Daemon struct {
	opt     Options
	cur     atomic.Pointer[config.Config]
	objs    *bpf.Objects
	sensor  *sensor.Sensor
	feeds   *feed.Manager
	sinks   sink.Multi
	started time.Time

	feedMu    sync.Mutex
	feedBits  map[string]uint32 // feed name -> bit
	feedNames []string          // bit -> feed name
	feedLists map[string][]netip.Prefix
	feedCount atomic.Int64

	queue  chan sensor.Observation
	stats  pipelineStats
	snapMu sync.Mutex
	snap   status.Pipeline
}

type pipelineStats struct {
	observations, dropped, detections, events atomic.Uint64
}

// New loads the program and builds the sinks. It does not attach yet.
func New(cfg config.Config, opt Options) (*Daemon, error) {
	d := &Daemon{
		opt:       opt,
		feedBits:  map[string]uint32{},
		feedLists: map[string][]netip.Prefix{},
		queue:     make(chan sensor.Observation, queueSize),
	}
	d.cur.Store(&cfg)
	for i, s := range cfg.Feeds.Sources {
		d.feedBits[s.Name] = 1 << i
		d.feedNames = append(d.feedNames, s.Name)
	}

	sinks, err := buildSinks(cfg, opt)
	if err != nil {
		return nil, err
	}
	d.sinks = sinks

	objs, err := bpf.Load(cfg.Sensor)
	if err != nil {
		d.sinks.Close()
		return nil, err
	}
	d.objs = objs
	d.sensor = sensor.New(objs, d.resolve, opt.Log)

	var enabled []feed.Source
	for _, s := range cfg.Feeds.Sources {
		if s.Enabled {
			enabled = append(enabled, s)
		}
	}
	if len(enabled) > 0 {
		m, err := feed.NewManager(feed.ManagerConfig{
			Sources:  enabled,
			Parse:    feed.ParseOptions{MaxEntries: cfg.Feeds.MaxEntries, Allowlist: cfg.Feeds.Allowlist},
			Cache:    feed.Cache{Dir: cfg.Feeds.CacheDir},
			Fetcher:  &feed.Fetcher{UserAgent: "serpent/" + opt.Version},
			OnUpdate: d.onFeedUpdate,
		})
		if err != nil {
			d.Close()
			return nil, fmt.Errorf("feeds: %w", err)
		}
		d.feeds = m
	}
	return d, nil
}

// Close releases the program, maps, and sinks.
func (d *Daemon) Close() {
	if d.objs != nil {
		d.objs.Close()
	}
	if err := d.sinks.Close(); err != nil {
		d.opt.Log.Warn("close sinks", "err", err)
	}
}

// Sensor returns the sensor, for reload.
func (d *Daemon) Sensor() *sensor.Sensor { return d.sensor }

// Apply replaces the configuration for device resolution and log level. The
// other settings need a restart; Apply returns false when they changed.
func (d *Daemon) Apply(next config.Config) bool {
	prev := d.cur.Load()
	d.opt.Level.Set(next.LogLevel)
	d.cur.Store(&next)
	d.sensor.Reload()
	same := prev.Enabled == next.Enabled && prev.StatusListen == next.StatusListen &&
		prev.Sensor == next.Sensor && slices.EqualFunc(prev.Feeds.Sources, next.Feeds.Sources, feedEqual) &&
		prev.Sinks == next.Sinks && prev.Detectors == next.Detectors &&
		prev.Policy.SummaryWindow == next.Policy.SummaryWindow && slices.Equal(prev.Policy.Suppress, next.Policy.Suppress)
	return same
}

func feedEqual(a, b feed.Source) bool { return a == b }

// Run attaches and processes events until ctx ends.
func (d *Daemon) Run(ctx context.Context) error {
	d.started = time.Now()
	cfg := d.cur.Load()
	var wg sync.WaitGroup
	start := func(f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if d.feeds != nil {
		start(func() { _ = d.feeds.Run(ctx) })
	}
	start(func() { d.pipeline(ctx, *cfg) })
	if cfg.Sinks.Heartbeat > 0 {
		start(func() {
			// Wait for the first attach, so the first heartbeat shows the devices.
			select {
			case <-ctx.Done():
				return
			case <-time.After(heartbeatDelay):
			}
			sink.Heartbeat(ctx, cfg.Sinks.Heartbeat, d.heartbeat, d.sinks)
		})
	}
	statusErr := make(chan error, 1)
	start(func() {
		if err := status.Serve(ctx, cfg.StatusListen, d.Report); err != nil {
			statusErr <- err
			cancel()
		}
	})

	err := d.sensor.Run(ctx, d.enqueue)
	cancel()
	wg.Wait()
	select {
	case serr := <-statusErr:
		return errors.Join(err, serr)
	default:
	}
	return err
}

// resolve returns the WAN and LAN devices for the current configuration.
func (d *Daemon) resolve(ctx context.Context) ([]sensor.Target, error) {
	c := d.cur.Load()
	r := netdev.Resolver{FirewallPath: d.opt.FirewallPath, Ubus: netdev.ExecUbus}
	var errs []error
	wan := c.Devices
	if len(wan) == 0 {
		var err error
		wan, err = r.ZoneDevices(ctx, c.WANZone)
		errs = append(errs, err)
	}
	lan := c.LANDevices
	if len(lan) == 0 && c.LANZone != "" {
		var err error
		lan, err = r.ZoneDevices(ctx, c.LANZone)
		if err != nil {
			errs = append(errs, fmt.Errorf("lan: %w", err))
		}
	}
	var out []sensor.Target
	seen := map[string]bool{}
	for _, n := range wan {
		seen[n] = true
		out = append(out, sensor.Target{Name: n})
	}
	for _, n := range lan {
		if !seen[n] { // a device in both zones stays a WAN device
			out = append(out, sensor.Target{Name: n, LAN: true})
		}
	}
	return out, errors.Join(errs...)
}

func (d *Daemon) enqueue(o sensor.Observation) {
	d.stats.observations.Add(1)
	select {
	case d.queue <- o:
	default:
		d.stats.dropped.Add(1)
	}
}

// pipeline runs the analyzer and the policy. It owns both, so they need no lock.
func (d *Daemon) pipeline(ctx context.Context, cfg config.Config) {
	an := analyzer.New(cfg.Detectors)
	pol := policy.New(cfg.Policy, d.observer(cfg), d.names)
	refreshLocal := func() {
		if addrs, err := netdev.LocalAddrs(); err == nil {
			pol.SetLocalAddrs(addrs)
		}
	}
	refreshLocal()
	t := time.NewTicker(tick)
	defer t.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			d.send(pol.Flush(time.Now().Add(cfg.Policy.SummaryWindow)))
			return
		case o := <-d.queue:
			d.opt.Log.Debug("observation", "kind", o.Kind, "direction", o.Direction, "interface", o.Interface,
				"source", o.Source, "source_port", o.SourcePort, "destination", o.Destination,
				"destination_port", o.DestinationPort, "feed_mask", o.FeedMask)
			for _, det := range an.Observe(o) {
				d.stats.detections.Add(1)
				d.send(pol.Handle(det))
			}
		case now := <-t.C:
			an.Prune(now)
			d.send(pol.Flush(now))
			if n++; n%6 == 0 {
				refreshLocal()
			}
		}
		d.snapMu.Lock()
		d.snap.OpenWindows = pol.Open()
		d.snap.TrackedKeys = an.Keys()
		d.snap.Suppressed = pol.Suppressed
		d.snapMu.Unlock()
	}
}

func (d *Daemon) send(evs []event.Event) {
	for _, e := range evs {
		d.stats.events.Add(1)
		d.sinks.Handle(e)
	}
}

// names maps a feed bit mask to feed names.
func (d *Daemon) names(mask uint32) []string {
	var out []string
	for i, n := range d.feedNames {
		if mask&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

// onFeedUpdate merges one feed's new list into the kernel tries.
func (d *Daemon) onFeedUpdate(name string, prefixes []netip.Prefix) {
	d.feedMu.Lock()
	defer d.feedMu.Unlock()
	d.feedLists[name] = prefixes
	want := map[netip.Prefix]uint32{}
	for n, list := range d.feedLists {
		bit := d.feedBits[n]
		for _, p := range list {
			want[p] |= bit
		}
	}
	added, removed, err := d.objs.SyncFeeds(want)
	if err != nil {
		d.opt.Log.Error("feed update", "feed", name, "err", err)
		return
	}
	d.feedCount.Store(int64(len(want)))
	d.opt.Log.Info("feed loaded", "feed", name, "entries", len(prefixes), "added", added, "removed", removed, "total", len(want))
}

func (d *Daemon) observer(cfg config.Config) event.Observer {
	host := cfg.Hostname
	if host == "" {
		host, _ = os.Hostname()
	}
	return event.NewObserver(d.opt.Version, host)
}

func (d *Daemon) heartbeat() event.Event {
	r := d.Report()
	attached := 0
	for _, dev := range r.Devices {
		if dev.Attached {
			attached++
		}
	}
	return event.Event{
		Event:    event.Meta{Kind: event.KindEvent, Action: event.ActionHeartbeat},
		Observer: d.observer(*d.cur.Load()),
		Message: fmt.Sprintf("devices_attached=%d packets=%d events=%d ringbuf_drops=%d observations_dropped=%d idle=%q",
			attached, r.Counters.Packets, r.Pipeline.Events, r.Counters.RingbufDrops, r.Pipeline.ObservationsDropped, r.IdleReason),
	}
}

// Report returns the status API body.
func (d *Daemon) Report() status.Report {
	cfg := d.cur.Load()
	r := status.Report{Version: d.opt.Version, Mode: cfg.Mode, Started: d.started, Health: d.sensor.Health()}
	d.snapMu.Lock()
	r.Pipeline = d.snap
	d.snapMu.Unlock()
	r.Pipeline.Observations = d.stats.observations.Load()
	r.Pipeline.ObservationsDropped = d.stats.dropped.Load()
	r.Pipeline.Detections = d.stats.detections.Load()
	r.Pipeline.Events = d.stats.events.Load()
	r.Pipeline.FeedEntries = int(d.feedCount.Load())
	for _, dev := range r.Devices {
		if dev.Role != "wan" || !dev.Attached {
			continue
		}
		addrs, _ := netdev.DeviceAddrs(dev.Name)
		for _, a := range addrs {
			if netdev.IsCGNAT(a) {
				r.CGNAT = true
				r.Notices = append(r.Notices, fmt.Sprintf(
					"CGNAT: %s has %s. Inbound internet scans cannot reach this router.", dev.Name, a))
			}
		}
	}
	if d.feeds != nil {
		r.Feeds = d.feeds.Health()
	}
	for _, s := range d.sinks {
		r.Sinks = append(r.Sinks, s.Health())
	}
	return r
}

func buildSinks(cfg config.Config, opt Options) (sink.Multi, error) {
	var out sink.Multi
	if j := cfg.Sinks.JSONLog; j.Enabled {
		s, err := sink.NewJSONLog(sink.JSONLogConfig{Path: j.Path, MaxBytes: j.MaxBytes})
		if err != nil {
			return nil, fmt.Errorf("sink json: %w", err)
		}
		out = append(out, s)
	}
	if sl := cfg.Sinks.Syslog; sl.Enabled {
		host := cfg.Hostname
		if host == "" {
			host, _ = os.Hostname()
		}
		s, err := sink.NewSyslog(sink.SyslogConfig{
			Network: sl.Protocol, Address: sl.Address, Hostname: host, Facility: sl.Facility,
			CAFile: sl.CAFile, ServerName: sl.ServerName,
		})
		if err != nil {
			out.Close()
			return nil, fmt.Errorf("sink syslog: %w", err)
		}
		var key []byte
		if sl.LANIdentifiers == string(sink.RedactHash) {
			if key, err = loadOrCreateKey(opt.KeyPath); err != nil {
				s.Close()
				out.Close()
				return nil, fmt.Errorf("sink syslog: hash key: %w", err)
			}
		}
		r, err := sink.NewRedactor(sink.RedactMode(sl.LANIdentifiers), key)
		if err != nil {
			s.Close()
			out.Close()
			return nil, fmt.Errorf("sink syslog: %w", err)
		}
		out = append(out, sink.Wrap(s, r))
	}
	return out, nil
}

// loadOrCreateKey reads the HMAC key for hashed LAN identifiers, or makes a
// random one. The key keeps hashes stable across restarts.
func loadOrCreateKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil && len(b) >= sink.MinRedactKeyLen {
		return b, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, key, 0o600); err != nil {
		return nil, err
	}
	return key, os.Rename(tmp, path)
}
