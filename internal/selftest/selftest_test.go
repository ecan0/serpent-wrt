// SPDX-License-Identifier: GPL-2.0

package selftest

import (
	"context"
	"os"
	"testing"
)

// TestRun runs the real selftest. It needs root (CAP_BPF and CAP_NET_ADMIN):
// run it with `sudo -n go test -exec "sudo -n" ./internal/selftest`.
func TestRun(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run with -exec \"sudo -n\"")
	}
	rs := Run(context.Background())
	if len(rs) == 0 {
		t.Fatal("no results")
	}
	for _, r := range rs {
		if r.Status != OK {
			t.Errorf("%s: %s", r.Name, r.Detail)
		}
	}
}
