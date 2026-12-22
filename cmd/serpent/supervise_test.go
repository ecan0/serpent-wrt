// SPDX-License-Identifier: GPL-2.0

package main

import (
	"errors"
	"io"
	"log/slog"
	"slices"
	"testing"

	"github.com/ecan0/serpent-wrt/internal/config"
)

var quietLog = slog.New(slog.NewTextHandler(io.Discard, nil))

// A new configuration that does not start gives back the last good one, and
// the process keeps running.
func TestSuperviseReturnsToLastGoodConfiguration(t *testing.T) {
	good := config.Default()
	bad := config.Default()
	bad.Hostname = "bad"
	var started []string
	run := func(c config.Config) (outcome, error) {
		started = append(started, c.Hostname)
		switch {
		case len(started) == 1:
			return outcome{restart: true, last: good, next: bad}, nil
		case c.Hostname == "bad":
			return outcome{}, errors.New("sink syslog: open ca.pem")
		}
		return outcome{}, nil
	}
	if code := supervise(good, quietLog, run); code != 0 {
		t.Fatalf("exit code %d, want 0", code)
	}
	if want := []string{"", "bad", ""}; !slices.Equal(started, want) {
		t.Fatalf("instances started with hostnames %q, want %q", started, want)
	}
}

func TestSuperviseFailsWhenFirstConfigurationDoesNotStart(t *testing.T) {
	run := func(config.Config) (outcome, error) { return outcome{}, errors.New("bad") }
	if code := supervise(config.Default(), quietLog, run); code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
}

func TestSuperviseStopsWhenReloadDisablesTheService(t *testing.T) {
	off := config.Default()
	off.Enabled = false
	calls := 0
	run := func(config.Config) (outcome, error) {
		calls++
		return outcome{restart: true, last: config.Default(), next: off}, nil
	}
	if code := supervise(config.Default(), quietLog, run); code != 0 || calls != 1 {
		t.Fatalf("exit code %d after %d instances, want 0 after 1", code, calls)
	}
}
