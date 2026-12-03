// SPDX-License-Identifier: GPL-2.0

// Package rpcd tests the rpcd exec plugin for the serpent ubus object
// (openwrt/files/usr/libexec/rpcd/serpent). The tests run the script with sh
// against stub serpent and jsonfilter binaries. They need no router.
package rpcd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const scriptRel = "../../openwrt/files/usr/libexec/rpcd/serpent"

// jsonfilterStub prints the raw "limit" value of the JSON object on stdin. It
// stands in for `jsonfilter -e '@.limit'`.
const jsonfilterStub = `#!/bin/sh
sed -n 's/.*"limit"[[:space:]]*:[[:space:]]*"\{0,1\}\([^",}]*\).*/\1/p' | head -n 1
`

type fixture struct {
	script string
	dir    string
	events string
}

// newFixture writes a stub serpent binary with the given shell body, and a
// stub jsonfilter, into a temp dir. It returns the fixture for that dir.
func newFixture(t *testing.T, serpentBody string) *fixture {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not found")
	}
	script, err := filepath.Abs(scriptRel)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeExec(t, filepath.Join(dir, "serpent"), "#!/bin/sh\n"+serpentBody)
	writeExec(t, filepath.Join(dir, "jsonfilter"), jsonfilterStub)
	return &fixture{
		script: script,
		dir:    dir,
		events: filepath.Join(dir, "events.json"),
	}
}

func writeExec(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// run runs the plugin with args and stdin. It returns stdout. A non-zero exit
// is an error that carries stderr.
func (f *fixture) run(stdin string, args ...string) (string, error) {
	cmd := exec.Command("sh", append([]string{f.script}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	// Go keeps the last value of a duplicated key, so these override os.Environ.
	cmd.Env = append(os.Environ(),
		"PATH="+f.dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"SERPENT_BIN="+filepath.Join(f.dir, "serpent"),
		"SERPENT_EVENTS="+f.events,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func decodeObject(t *testing.T, out string) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("output is not a JSON object: %v\n%s", err, out)
	}
	return v
}

// writeEvents writes n event lines, numbered 1 to n, to the events file.
func writeEvents(t *testing.T, path string, n int) {
	t.Helper()
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "{\"seq\":%d}\n", i)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// eventSeqs returns the seq values of the events array in out.
func eventSeqs(t *testing.T, out string) []float64 {
	t.Helper()
	events, ok := decodeObject(t, out)["events"].([]any)
	if !ok {
		t.Fatalf("events is not an array: %s", out)
	}
	seqs := make([]float64, 0, len(events))
	for _, e := range events {
		obj, ok := e.(map[string]any)
		if !ok {
			t.Fatalf("event is not an object: %v", e)
		}
		seqs = append(seqs, obj["seq"].(float64))
	}
	return seqs
}

func TestList(t *testing.T) {
	f := newFixture(t, "")
	out, err := f.run("", "list")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("list: %s", strings.TrimSpace(out))
	want := map[string]any{
		"status":   map[string]any{},
		"doctor":   map[string]any{},
		"audit":    map[string]any{},
		"selftest": map[string]any{},
		"events":   map[string]any{"limit": float64(32)},
	}
	if got := decodeObject(t, out); !reflect.DeepEqual(got, want) {
		t.Errorf("list = %v, want %v", got, want)
	}
}

func TestStatusPassesDaemonObject(t *testing.T) {
	f := newFixture(t, `echo '{"running":true,"version":"0.3.0","feeds":{"enabled":false}}'`+"\n")
	out, err := f.run("", "call", "status")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("status: %s", strings.TrimSpace(out))
	want := map[string]any{
		"running": true,
		"version": "0.3.0",
		"feeds":   map[string]any{"enabled": false},
	}
	if got := decodeObject(t, out); !reflect.DeepEqual(got, want) {
		t.Errorf("status = %v, want %v", got, want)
	}
}

func TestStatusDaemonDown(t *testing.T) {
	f := newFixture(t, "echo 'serpent: daemon not reachable: \"connection refused\"' >&2\nexit 1\n")
	out, err := f.run("", "call", "status")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("status (daemon down): %s", strings.TrimSpace(out))
	want := map[string]any{
		"running": false,
		"error":   `serpent: daemon not reachable: "connection refused"`,
	}
	if got := decodeObject(t, out); !reflect.DeepEqual(got, want) {
		t.Errorf("status = %v, want %v", got, want)
	}
}

func TestDoctor(t *testing.T) {
	const checks = `[{"name":"kernel","status":"ok","detail":"6.12"},{"name":"tcx","status":"fail","detail":"no TCX"}]`
	cases := []struct {
		name       string
		exit       int
		wantFailed bool
	}{
		{"no failed checks", 0, false},
		{"failed check", 1, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, fmt.Sprintf("echo '%s'\nexit %d\n", checks, tc.exit))
			out, err := f.run("", "call", "doctor")
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("doctor: %s", strings.TrimSpace(out))
			got := decodeObject(t, out)
			if got["failed"] != tc.wantFailed {
				t.Errorf("failed = %v, want %v", got["failed"], tc.wantFailed)
			}
			list, ok := got["checks"].([]any)
			if !ok || len(list) != 2 {
				t.Fatalf("checks = %v, want an array of 2", got["checks"])
			}
			if first := list[0].(map[string]any)["name"]; first != "kernel" {
				t.Errorf("first check = %v, want kernel", first)
			}
		})
	}
}

func TestDoctorUnexpectedExit(t *testing.T) {
	f := newFixture(t, "exit 2\n")
	if _, err := f.run("", "call", "doctor"); err == nil {
		t.Error("doctor with exit status 2 succeeded, want an error")
	}
}

func TestAudit(t *testing.T) {
	const checks = `[{"name":"cgnat","status":"ok","detail":"no carrier-grade NAT address on WAN"},{"name":"upnp","status":"info","detail":"UPnP is off"}]`
	f := newFixture(t, fmt.Sprintf("[ \"$*\" = \"audit --json\" ] || exit 9\necho '%s'\n", checks))
	out, err := f.run("", "call", "audit")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("audit: %s", strings.TrimSpace(out))
	list, ok := decodeObject(t, out)["checks"].([]any)
	if !ok || len(list) != 2 {
		t.Fatalf("checks = %s, want an array of 2", out)
	}
	if first := list[0].(map[string]any)["name"]; first != "cgnat" {
		t.Errorf("first check = %v, want cgnat", first)
	}
}

func TestAuditCannotRun(t *testing.T) {
	f := newFixture(t, "exit 1\n")
	if _, err := f.run("", "call", "audit"); err == nil {
		t.Error("audit that cannot run succeeded, want an error")
	}
}

func TestSelftest(t *testing.T) {
	const checks = `[{"name":"bpf","status":"ok","detail":"loaded"},{"name":"tcx","status":"fail","detail":"no TCX"}]`
	cases := []struct {
		name       string
		exit       int
		wantFailed bool
	}{
		{"no failed checks", 0, false},
		{"failed check", 1, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, fmt.Sprintf("[ \"$*\" = \"selftest --json\" ] || exit 9\necho '%s'\nexit %d\n", checks, tc.exit))
			out, err := f.run("", "call", "selftest")
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("selftest: %s", strings.TrimSpace(out))
			got := decodeObject(t, out)
			if got["failed"] != tc.wantFailed {
				t.Errorf("failed = %v, want %v", got["failed"], tc.wantFailed)
			}
			list, ok := got["checks"].([]any)
			if !ok || len(list) != 2 {
				t.Fatalf("checks = %v, want an array of 2", got["checks"])
			}
		})
	}
}

func TestSelftestUnexpectedExit(t *testing.T) {
	f := newFixture(t, "exit 2\n")
	if _, err := f.run("", "call", "selftest"); err == nil {
		t.Error("selftest with exit status 2 succeeded, want an error")
	}
}

func TestEventsLimit(t *testing.T) {
	cases := []struct {
		name  string
		total int
		stdin string
		want  int
	}{
		{"explicit limit", 5, `{"limit":2}`, 2},
		{"default with few lines", 5, `{}`, 5},
		{"default is 50", 80, `{}`, 50},
		{"empty stdin is default", 80, ``, 50},
		{"not a number is default", 80, `{"limit":"abc"}`, 50},
		{"negative is default", 80, `{"limit":-3}`, 50},
		{"zero clamps to 1", 5, `{"limit":0}`, 1},
		{"large clamps to 500", 600, `{"limit":9999}`, 500},
		{"500 is allowed", 600, `{"limit":500}`, 500},
	}
	f := newFixture(t, "")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeEvents(t, f.events, tc.total)
			out, err := f.run(tc.stdin, "call", "events")
			if err != nil {
				t.Fatal(err)
			}
			seqs := eventSeqs(t, out)
			if len(seqs) != tc.want {
				t.Fatalf("got %d events, want %d", len(seqs), tc.want)
			}
			// The last N lines come back, in order.
			for i, seq := range seqs {
				if wantSeq := float64(tc.total - tc.want + i + 1); seq != wantSeq {
					t.Fatalf("event %d seq = %v, want %v", i, seq, wantSeq)
				}
			}
		})
	}
}

func TestEventsMissingFile(t *testing.T) {
	f := newFixture(t, "")
	out, err := f.run(`{"limit":5}`, "call", "events")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("events (no file): %s", strings.TrimSpace(out))
	events, ok := decodeObject(t, out)["events"].([]any)
	if !ok || len(events) != 0 {
		t.Errorf("events = %s, want an empty array", out)
	}
}

func TestUnknownMethod(t *testing.T) {
	f := newFixture(t, "")
	if _, err := f.run("", "call", "reboot"); err == nil {
		t.Error("unknown method succeeded, want an error")
	}
}

// TestSampleOutputs logs one output of each method, for `go test -v`.
func TestSampleOutputs(t *testing.T) {
	f := newFixture(t, `case "$1" in
status) echo '{"running":true,"version":"0.3.0"}' ;;
doctor) echo '[{"name":"kernel","status":"ok","detail":"6.12"}]' ;;
audit) echo '[{"name":"cgnat","status":"ok","detail":"none"}]' ;;
selftest) echo '[{"name":"tcx","status":"ok","detail":"attached"}]' ;;
esac
`)
	writeEvents(t, f.events, 3)
	for _, args := range [][]string{{"call", "status"}, {"call", "doctor"}, {"call", "audit"}, {"call", "selftest"}} {
		out, err := f.run("", args...)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %s", args[1], strings.TrimSpace(out))
		decodeObject(t, out)
	}
	out, err := f.run(`{"limit":2}`, "call", "events")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("events: %s", strings.TrimSpace(out))
	eventSeqs(t, out)
}
