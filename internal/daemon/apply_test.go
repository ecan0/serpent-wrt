// SPDX-License-Identifier: GPL-2.0

package daemon

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/ecan0/serpent-wrt/internal/config"
	"github.com/ecan0/serpent-wrt/internal/sensor"
)

// config tests the restart rule for each setting. This test checks that Apply
// uses it, and that Apply changes the log level.
func TestApply(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	level := new(slog.LevelVar)
	d := &Daemon{opt: Options{Log: log, Level: level}, sensor: sensor.New(nil, nil, log)}
	cfg := config.Default()
	d.cur.Store(&cfg)

	next := config.Default()
	next.LogLevel = slog.LevelDebug
	if !d.Apply(next) {
		t.Error("Apply asked for a restart to change the log level")
	}
	if level.Level() != slog.LevelDebug {
		t.Errorf("log level %v, want debug", level.Level())
	}
	next.Feeds.Allowlist = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	if d.Apply(next) {
		t.Error("Apply reported a new feed allowlist as applied")
	}
}
