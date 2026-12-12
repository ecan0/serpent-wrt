// SPDX-License-Identifier: GPL-2.0

package main

import (
	"log/slog"
	"os"
	"runtime/debug"
)

// The daemon runs on a router with 256 MB of RAM or more. A soft memory
// limit and a lower GC percentage keep the Go heap and runtime memory near
// the 16 MiB budget at a small CPU cost. An operator who sets GOMEMLIMIT or
// GOGC in the environment keeps that choice.
const (
	defaultMemLimit  = 10 << 20 // bytes of Go-managed memory
	defaultGCPercent = 50
	envMemLimit      = "GOMEMLIMIT"
	envGCPercent     = "GOGC"
)

func tuneGC(log *slog.Logger) {
	if os.Getenv(envMemLimit) == "" {
		debug.SetMemoryLimit(defaultMemLimit)
	}
	if os.Getenv(envGCPercent) == "" {
		debug.SetGCPercent(defaultGCPercent)
	}
	log.Info("gc tuning",
		"memory_limit_bytes", debug.SetMemoryLimit(-1),
		"gc_percent", defaultGCPercent,
		"env_override", os.Getenv(envMemLimit) != "" || os.Getenv(envGCPercent) != "")
}
