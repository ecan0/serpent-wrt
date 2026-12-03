// SPDX-License-Identifier: GPL-2.0

// Command serpent is the serpent daemon and its operator tools.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ecan0/serpent-wrt/internal/bpf"
	"github.com/ecan0/serpent-wrt/internal/config"
	"github.com/ecan0/serpent-wrt/internal/doctor"
	"github.com/ecan0/serpent-wrt/internal/netdev"
	"github.com/ecan0/serpent-wrt/internal/sensor"
	"github.com/ecan0/serpent-wrt/internal/status"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const firewallPath = "/etc/config/firewall"

type command struct {
	run   func(args []string, stdout, stderr io.Writer) int
	usage string
}

var commands = map[string]command{
	"doctor":  {runDoctor, "check that this router can run serpent"},
	"run":     {runDaemon, "run the sensor daemon (procd starts this)"},
	"status":  {runStatus, "print the status of the running daemon"},
	"version": {runVersion, "print the version"},
}

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdout, os.Stderr))
}

func dispatch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	cmd, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "serpent: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
	return cmd.run(args[1:], stdout, stderr)
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: serpent <command> [flags]")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "  %-8s %s\n", n, commands[n].usage)
	}
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultPath, "UCI configuration file")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rs := doctor.Run(context.Background(), doctor.System(*path, firewallPath))
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rs)
	} else {
		for _, r := range rs {
			fmt.Fprintf(stdout, "%-4s  %-8s %s\n", strings.ToUpper(r.Status), r.Name, r.Detail)
		}
	}
	if doctor.Failed(rs) {
		return 1
	}
	return 0
}

func runVersion(_ []string, stdout, _ io.Writer) int {
	fmt.Fprintln(stdout, version)
	return 0
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultPath, "UCI configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(stderr, "serpent:", err)
		return 1
	}
	r, err := status.Fetch(context.Background(), cfg.StatusListen)
	if err != nil {
		fmt.Fprintln(stderr, "serpent: daemon not reachable:", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(r)
	return 0
}

func runDaemon(args []string, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultPath, "UCI configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(stderr, "serpent: config:", err)
		return 1
	}
	level := new(slog.LevelVar)
	level.Set(cfg.LogLevel)
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	if !cfg.Enabled {
		log.Info("disabled in the configuration")
		return 0
	}

	objs, err := bpf.Load(cfg.Sensor)
	if err != nil {
		log.Error("load eBPF program", "err", err)
		return 1
	}
	defer objs.Close()

	var cur atomic.Pointer[config.Config]
	cur.Store(&cfg)
	resolver := netdev.Resolver{FirewallPath: firewallPath, Ubus: netdev.ExecUbus}
	resolve := func(ctx context.Context) ([]sensor.Target, error) {
		c := cur.Load()
		names := c.Devices
		var err error
		if len(names) == 0 {
			names, err = resolver.ZoneDevices(ctx, c.WANZone)
		}
		targets := make([]sensor.Target, 0, len(names))
		for _, n := range names {
			targets = append(targets, sensor.Target{Name: n})
		}
		return targets, err
	}
	s := sensor.New(objs, resolve, log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go watchReload(ctx, *path, &cur, level, s, log)

	started := time.Now()
	go func() {
		report := func() status.Report {
			return status.Report{Version: version, Mode: cur.Load().Mode, Started: started, Health: s.Health()}
		}
		if err := status.Serve(ctx, cfg.StatusListen, report); err != nil {
			log.Error("status API stopped", "err", err)
			stop()
		}
	}()
	go logSummary(ctx, s, log)

	log.Info("started", "version", version, "mode", cfg.Mode)
	err = s.Run(ctx, func(o sensor.Observation) {
		log.Debug("observation", "kind", o.Kind, "interface", o.Interface,
			"source", o.Source, "source_port", o.SourcePort,
			"destination", o.Destination, "destination_port", o.DestinationPort)
	})
	if err != nil {
		log.Error("sensor", "err", err)
		return 1
	}
	log.Info("stopped")
	return 0
}

// watchReload applies a new configuration on SIGHUP (procd reload).
func watchReload(ctx context.Context, path string, cur *atomic.Pointer[config.Config], level *slog.LevelVar, s *sensor.Sensor, log *slog.Logger) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
		}
		next, err := config.Load(path)
		if err != nil {
			log.Error("reload: keeping the current configuration", "err", err)
			continue
		}
		prev := cur.Load()
		if next.Sensor != prev.Sensor || next.StatusListen != prev.StatusListen || next.Enabled != prev.Enabled {
			log.Warn("reload: restart the service to apply enabled, status_listen, or sensor changes")
		}
		level.Set(next.LogLevel)
		cur.Store(&next)
		s.Reload()
		log.Info("reloaded")
	}
}

// logSummary logs the counters once a minute.
func logSummary(ctx context.Context, s *sensor.Sensor, log *slog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		h := s.Health()
		attached := 0
		for _, d := range h.Devices {
			if d.Attached {
				attached++
			}
		}
		c := h.Counters
		log.Info("summary", "devices_attached", attached, "packets", c.Packets, "events", c.Events,
			"rate_limited", c.RateLimited, "global_capped", c.GlobalCapped, "ringbuf_drops", c.RingbufDrops,
			"idle_reason", h.IdleReason)
	}
}
