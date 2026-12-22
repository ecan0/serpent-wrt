// SPDX-License-Identifier: GPL-2.0

package analyzer

import (
	"testing"
	"time"
)

// A threshold at the largest value that config accepts still fires. The value
// bound of the tracker must not sit below any accepted threshold.
func TestExtScanFiresAtLargestThreshold(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ExtScan.DistinctPorts, cfg.ExtScan.SlowPorts, cfg.ExtScan.SubnetPorts = MaxValues, 0, 0
	a := New(cfg)
	var got []Detection
	for p := 1; p <= MaxValues; p++ {
		got = append(got, a.Observe(syn("198.51.100.9", "203.0.113.7", 40000, uint16(p), time.Duration(p)*time.Millisecond))...)
	}
	if len(got) != 1 || got[0].Rule != RuleExtScan || got[0].Count != MaxValues {
		t.Fatalf("got %d detections, want one ext_scan of %d ports: %+v", len(got), MaxValues, got)
	}
}

func TestBruteForceFiresAtLargestThreshold(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BruteForce.Attempts = MaxValues
	a := New(cfg)
	var got []Detection
	for i := 1; i <= MaxValues; i++ {
		got = append(got, a.Observe(syn("198.51.100.9", "203.0.113.7", uint16(1024+i), 22, time.Duration(i)*time.Millisecond))...)
	}
	if len(got) != 1 || got[0].Rule != RuleBruteForce || got[0].Count != MaxValues {
		t.Fatalf("got %d detections, want one brute_force of %d attempts: %+v", len(got), MaxValues, got)
	}
}
