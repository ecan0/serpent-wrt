// SPDX-License-Identifier: GPL-2.0

package config

import "testing"

// A threshold above the tracker bound never fires, so config rejects it.
func TestThresholdsAboveValueBoundAreRejected(t *testing.T) {
	for name, in := range map[string]string{
		"ext_scan ports": "config detector 'ext_scan'\n\toption distinct_ports '300'",
		"brute attempts": "config detector 'brute_force'\n\toption attempts '300'",
		"brute hosts":    "config detector 'brute_force'\n\toption distinct_hosts '300'",
	} {
		if _, err := parse(t, in); err == nil {
			t.Errorf("%s: accepted a threshold that can never be reached", name)
		}
	}
}
