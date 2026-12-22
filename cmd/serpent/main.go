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
	"syscall"
	"time"

	"github.com/ecan0/serpent-wrt/internal/audit"
	"github.com/ecan0/serpent-wrt/internal/config"
	"github.com/ecan0/serpent-wrt/internal/daemon"
	"github.com/ecan0/serpent-wrt/internal/doctor"
	"github.com/ecan0/serpent-wrt/internal/selftest"
	"github.com/ecan0/serpent-wrt/internal/status"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const (
	firewallPath = "/etc/config/firewall"
	// keyPath is the HMAC key for hashed LAN identifiers in off-router sinks.
	keyPath = "/etc/serpent/lan.key"
)

type command struct {
	run   func(args []string, stdout, stderr io.Writer) int
	usage string
}

var commands = map[string]command{
	"doctor":   {runDoctor, "check that this router can run serpent"},
	"audit":    {runAudit, "check the exposure and configuration of this router (read-only)"},
	"run":      {runDaemon, "run the sensor daemon (procd starts this)"},
	"selftest": {runSelftest, "prove the kernel program and the detection pipeline work (root)"},
	"status":   {runStatus, "print the status of the running daemon"},
	"version":  {runVersion, "print the version"},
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

func runSelftest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rs := selftest.Run(context.Background())
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rs)
	} else {
		for _, r := range rs {
			fmt.Fprintf(stdout, "%-4s  %-20s %s\n", strings.ToUpper(r.Status), r.Name, r.Detail)
		}
	}
	if selftest.Failed(rs) {
		return 1
	}
	return 0
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rs := audit.Run(context.Background(), audit.System("/"))
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rs)
	} else {
		for _, r := range rs {
			fmt.Fprintf(stdout, "%-4s  %-14s %s\n", strings.ToUpper(r.Status), r.Name, r.Detail)
		}
	}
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
	tuneGC(log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Keep SIGHUP caught for the whole run, also between two daemon instances.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	return supervise(cfg, log, func(c config.Config) (outcome, error) {
		return runOnce(ctx, c, *path, hup, level, log)
	})
}

// outcome is how one daemon instance ended.
type outcome struct {
	code    int
	restart bool          // a reload changed settings that need a new instance
	last    config.Config // with restart: the configuration that the instance used
	next    config.Config // with restart: the new configuration
}

// supervise runs daemon instances until one ends without a restart. When an
// instance cannot start with a new configuration, supervise goes back to the
// last one that did, so a bad setting does not stop detection. run returns an
// error only when the instance did not start.
func supervise(cfg config.Config, log *slog.Logger, run func(config.Config) (outcome, error)) int {
	var good *config.Config
	for {
		out, err := run(cfg)
		if err != nil {
			if good == nil {
				log.Error("start", "err", err)
				return 1
			}
			log.Error("reload: the new configuration does not start; using the last good one", "err", err)
			cfg, good = *good, nil
			continue
		}
		if !out.restart {
			return out.code
		}
		if !out.next.Enabled {
			log.Info("disabled in the configuration")
			return 0
		}
		cfg, good = out.next, &out.last
		log.Info("restarting to apply the new configuration")
	}
}

// runOnce runs one daemon instance.
func runOnce(ctx context.Context, cfg config.Config, path string, hup <-chan os.Signal,
	level *slog.LevelVar, log *slog.Logger) (outcome, error) {
	level.Set(cfg.LogLevel)
	d, err := daemon.New(cfg, daemon.Options{
		Version: version, FirewallPath: firewallPath, KeyPath: keyPath, Log: log, Level: level,
	})
	if err != nil {
		return outcome{}, err
	}
	defer d.Close()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	restartCh := make(chan outcome, 1)
	go watchReload(runCtx, path, hup, d, cfg, log, func(last, next config.Config) {
		restartCh <- outcome{restart: true, last: last, next: next}
		cancel()
	})
	go logSummary(runCtx, d, log)

	log.Info("started", "version", version, "mode", cfg.Mode)
	runErr := d.Run(runCtx)
	select {
	case out := <-restartCh:
		return out, nil
	default:
	}
	if runErr != nil {
		log.Error("stopped with an error", "err", runErr)
		return outcome{code: 1}, nil
	}
	log.Info("stopped")
	return outcome{}, nil
}

// watchReload applies a new configuration on SIGHUP (procd reload). Devices
// and the log level change in place. Other changes call restart once, with
// the configuration in use and the new one.
func watchReload(ctx context.Context, path string, hup <-chan os.Signal, d *daemon.Daemon,
	cur config.Config, log *slog.Logger, restart func(last, next config.Config)) {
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
		if !d.Apply(next) {
			restart(cur, next)
			return
		}
		cur = next
		log.Info("reloaded")
	}
}

// logSummary logs the counters once a minute.
func logSummary(ctx context.Context, d *daemon.Daemon, log *slog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		r := d.Report()
		attached := 0
		for _, dev := range r.Devices {
			if dev.Attached {
				attached++
			}
		}
		c, p := r.Counters, r.Pipeline
		log.Info("summary", "devices_attached", attached, "packets", c.Packets, "kernel_events", c.Events,
			"feed_hits", c.FeedHits, "rate_limited", c.RateLimited, "ringbuf_drops", c.RingbufDrops,
			"detections", p.Detections, "events", p.Events, "observations_dropped", p.ObservationsDropped,
			"feed_entries", p.FeedEntries, "cgnat", r.CGNAT, "idle_reason", r.IdleReason)
	}
}
