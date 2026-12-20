// SPDX-License-Identifier: GPL-2.0

// Package rpcd tests the rpcd ucode plugin for the serpent ubus object
// (openwrt/files/usr/share/rpcd/ucode/serpent). The tests load the plugin with
// ucode through driver.uc, against stub serpent binaries. They need ucode but
// no router: the tests skip when ucode is not installed. CI runs them in an
// OpenWrt rootfs container. See `make test-rpcd`.
package rpcd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const pluginRel = "../../openwrt/files/usr/share/rpcd/ucode/serpent"

type fixture struct {
	plugin string
	driver string
	dir    string
	events string
	// statusAddr is the host:port the status method reads. Empty means a
	// closed port.
	statusAddr string
}

// newFixture writes a stub serpent binary with the given shell body into a
// temp dir. It returns the fixture for that dir.
func newFixture(t *testing.T, serpentBody string) *fixture {
	t.Helper()
	if _, err := exec.LookPath("ucode"); err != nil {
		t.Skip("ucode not found")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not found")
	}
	plugin, err := filepath.Abs(pluginRel)
	if err != nil {
		t.Fatal(err)
	}
	driver, err := filepath.Abs("driver.uc")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeExec(t, filepath.Join(dir, "serpent"), "#!/bin/sh\n"+serpentBody)
	return &fixture{
		plugin: plugin,
		driver: driver,
		dir:    dir,
		events: filepath.Join(dir, "events.json"),
		// Port 1 on loopback refuses connections.
		statusAddr: "127.0.0.1:1",
	}
}

func writeExec(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// call runs the plugin method with the JSON arguments args. It returns stdout.
// A failed run is an error that carries stderr and stdout.
func (f *fixture) call(method, args string) (string, error) {
	cmd := exec.Command("ucode", f.driver)
	// Go keeps the last value of a duplicated key, so these override os.Environ.
	cmd.Env = append(os.Environ(),
		"PLUGIN="+f.plugin,
		"METHOD="+method,
		"ARGS="+args,
		"SERPENT_BIN="+filepath.Join(f.dir, "serpent"),
		"SERPENT_EVENTS="+f.events,
		"SERPENT_STATUS_ADDR="+f.statusAddr,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%w: %s%s", err, strings.TrimSpace(stderr.String()), stdout.String())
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
	out, err := f.call("list", "{}")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("list: %s", strings.TrimSpace(out))
	want := map[string]any{
		"status":   map[string]any{},
		"doctor":   map[string]any{},
		"audit":    map[string]any{},
		"selftest": map[string]any{},
		"events":   map[string]any{"limit": float64(0), "cursor": ""},
	}
	if got := decodeObject(t, out); !reflect.DeepEqual(got, want) {
		t.Errorf("list = %v, want %v", got, want)
	}
}

// serveStatus starts a loopback HTTP server that answers every request with
// code and body. It points the fixture's status method at it.
func (f *fixture) serveStatus(t *testing.T, code int, body string) {
	t.Helper()
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.Method + " " + r.URL.Path
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(func() {
		srv.Close()
		if gotPath != "" && gotPath != "GET /status" {
			t.Errorf("plugin sent %q, want GET /status", gotPath)
		}
	})
	f.statusAddr = strings.TrimPrefix(srv.URL, "http://")
}

func TestStatusPassesDaemonObject(t *testing.T) {
	f := newFixture(t, "exit 9\n") // the plugin must not run the binary
	f.serveStatus(t, 200, `{"running":true,"version":"0.3.0","feeds":{"enabled":false}}`+"\n")
	out, err := f.call("status", "{}")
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
	f := newFixture(t, "")
	out, err := f.call("status", "{}")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("status (daemon down): %s", strings.TrimSpace(out))
	got := decodeObject(t, out)
	if got["running"] != false {
		t.Errorf("running = %v, want false", got["running"])
	}
	if msg, _ := got["error"].(string); !strings.HasPrefix(msg, "serpent: daemon not reachable") {
		t.Errorf("error = %q, want a daemon not reachable message", msg)
	}
}

func TestStatusBadReply(t *testing.T) {
	cases := []struct {
		name string
		code int
		body string
	}{
		{"HTTP error", 500, "oops"},
		{"not JSON", 200, "not json"},
		{"JSON array", 200, "[1,2]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "")
			f.serveStatus(t, tc.code, tc.body)
			out, err := f.call("status", "{}")
			if err != nil {
				t.Fatal(err)
			}
			got := decodeObject(t, out)
			if got["running"] != false {
				t.Errorf("status = %v, want running false", got)
			}
			if msg, _ := got["error"].(string); !strings.HasPrefix(msg, "serpent: daemon not reachable") {
				t.Errorf("error = %q, want a daemon not reachable message", msg)
			}
		})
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
			out, err := f.call("doctor", "{}")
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
	assertStatusCode(t, f, "doctor")
}

func TestAudit(t *testing.T) {
	const checks = `[{"name":"cgnat","status":"ok","detail":"no carrier-grade NAT address on WAN"},{"name":"upnp","status":"info","detail":"UPnP is off"}]`
	f := newFixture(t, fmt.Sprintf("[ \"$*\" = \"audit --json\" ] || exit 9\necho '%s'\n", checks))
	out, err := f.call("audit", "{}")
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
	assertStatusCode(t, f, "audit")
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
			out, err := f.call("selftest", "{}")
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
	assertStatusCode(t, f, "selftest")
}

// assertStatusCode checks that the method returns the ubus status code for
// an unknown error, 7, which rpcd reports as a failed call.
func assertStatusCode(t *testing.T, f *fixture, method string) {
	t.Helper()
	out, err := f.call(method, "{}")
	if err != nil {
		t.Fatal(err)
	}
	if got := decodeObject(t, out); !reflect.DeepEqual(got, map[string]any{"status_code": float64(7)}) {
		t.Errorf("%s = %v, want status code 7", method, got)
	}
}

func TestDoctorNotJSON(t *testing.T) {
	f := newFixture(t, "echo 'not json'\n")
	assertStatusCode(t, f, "doctor")
}

func TestEventsSkipsBadLines(t *testing.T) {
	f := newFixture(t, "")
	if err := os.WriteFile(f.events, []byte("{\"seq\":1}\n\nnot json\n[1,2]\n{\"seq\":2}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := f.call("events", `{"limit":10}`)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := eventSeqs(t, out), []float64{1, 2}; !reflect.DeepEqual(got, want) {
		t.Errorf("seqs = %v, want %v", got, want)
	}
}

func TestEventsLimit(t *testing.T) {
	cases := []struct {
		name  string
		total int
		args  string
		want  int
	}{
		{"explicit limit", 5, `{"limit":2}`, 2},
		{"default with few lines", 5, `{}`, 5},
		{"default is 50", 80, `{}`, 50},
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
			out, err := f.call("events", tc.args)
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
	out, err := f.call("events", `{"limit":5}`)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("events (no file): %s", strings.TrimSpace(out))
	seqs, cursor, reset := eventsReply(t, out)
	if len(seqs) != 0 || cursor != "" || reset {
		t.Errorf("no cursor: got %s, want no events, empty cursor, reset false", out)
	}

	out, err = f.call("events", `{"limit":5,"cursor":"1:0"}`)
	if err != nil {
		t.Fatal(err)
	}
	seqs, cursor, reset = eventsReply(t, out)
	if len(seqs) != 0 || cursor != "" || !reset {
		t.Errorf("with cursor: got %s, want no events, empty cursor, reset true", out)
	}
}

// appendEvents appends event lines numbered from to to to the events file.
func appendEvents(t *testing.T, path string, from, to int) {
	t.Helper()
	var b strings.Builder
	for i := from; i <= to; i++ {
		fmt.Fprintf(&b, "{\"seq\":%d}\n", i)
	}
	appendText(t, path, b.String())
}

func appendText(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// eventsReply returns the seq values, the cursor, and the reset flag of an
// events reply.
func eventsReply(t *testing.T, out string) ([]float64, string, bool) {
	t.Helper()
	obj := decodeObject(t, out)
	cursor, ok := obj["cursor"].(string)
	if !ok {
		t.Fatalf("cursor is not a string: %s", out)
	}
	reset, ok := obj["reset"].(bool)
	if !ok {
		t.Fatalf("reset is not a boolean: %s", out)
	}
	return eventSeqs(t, out), cursor, reset
}

// callEvents calls events with limit and cursor and decodes the reply.
func (f *fixture) callEvents(t *testing.T, limit int, cursor string) ([]float64, string, bool) {
	t.Helper()
	args, err := json.Marshal(map[string]any{"limit": limit, "cursor": cursor})
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.call("events", string(args))
	if err != nil {
		t.Fatal(err)
	}
	return eventsReply(t, out)
}

func seqRange(from, to int) []float64 {
	out := []float64{}
	for i := from; i <= to; i++ {
		out = append(out, float64(i))
	}
	return out
}

func TestEventsCursorNewLines(t *testing.T) {
	f := newFixture(t, "")
	writeEvents(t, f.events, 3)

	seqs, c1, reset := f.callEvents(t, 50, "")
	if !reflect.DeepEqual(seqs, seqRange(1, 3)) || c1 == "" || reset {
		t.Fatalf("first call: seqs %v, cursor %q, reset %v", seqs, c1, reset)
	}

	appendEvents(t, f.events, 4, 5)
	seqs, c2, reset := f.callEvents(t, 50, c1)
	if !reflect.DeepEqual(seqs, seqRange(4, 5)) || c2 == c1 || reset {
		t.Fatalf("second call: seqs %v, cursor %q (first %q), reset %v", seqs, c2, c1, reset)
	}

	seqs, c3, reset := f.callEvents(t, 50, c2)
	if len(seqs) != 0 || c3 != c2 || reset {
		t.Fatalf("third call: seqs %v, cursor %q (want %q), reset %v", seqs, c3, c2, reset)
	}
}

func TestEventsCursorPartialLine(t *testing.T) {
	f := newFixture(t, "")
	writeEvents(t, f.events, 3)
	_, c1, _ := f.callEvents(t, 50, "")

	appendText(t, f.events, `{"seq":4}`)
	seqs, c2, reset := f.callEvents(t, 50, c1)
	if len(seqs) != 0 || c2 != c1 || reset {
		t.Fatalf("partial line: seqs %v, cursor %q (want %q), reset %v", seqs, c2, c1, reset)
	}

	appendText(t, f.events, "\n")
	seqs, _, reset = f.callEvents(t, 50, c2)
	if !reflect.DeepEqual(seqs, []float64{4}) || reset {
		t.Fatalf("complete line: seqs %v, reset %v", seqs, reset)
	}
}

func TestEventsCursorLimit(t *testing.T) {
	f := newFixture(t, "")
	writeEvents(t, f.events, 2)
	_, c1, _ := f.callEvents(t, 50, "")

	appendEvents(t, f.events, 3, 12)
	seqs, c2, reset := f.callEvents(t, 3, c1)
	if !reflect.DeepEqual(seqs, seqRange(10, 12)) || reset {
		t.Fatalf("seqs %v, reset %v, want 10 to 12", seqs, reset)
	}
	// The cursor moves past every line read, not only the returned ones.
	if seqs, _, _ := f.callEvents(t, 50, c2); len(seqs) != 0 {
		t.Fatalf("after the limited call: seqs %v, want none", seqs)
	}
}

func TestEventsCursorRotation(t *testing.T) {
	f := newFixture(t, "")
	writeEvents(t, f.events, 5)
	_, c1, _ := f.callEvents(t, 50, "")

	if err := os.Rename(f.events, f.events+".1"); err != nil {
		t.Fatal(err)
	}
	appendEvents(t, f.events, 1, 2)
	seqs, c2, reset := f.callEvents(t, 50, c1)
	if !reflect.DeepEqual(seqs, seqRange(1, 2)) || !reset || c2 == "" || c2 == c1 {
		t.Fatalf("seqs %v, cursor %q (old %q), reset %v", seqs, c2, c1, reset)
	}
}

func TestEventsCursorTruncated(t *testing.T) {
	f := newFixture(t, "")
	writeEvents(t, f.events, 5)
	_, c1, _ := f.callEvents(t, 50, "")

	if err := os.Truncate(f.events, 0); err != nil {
		t.Fatal(err)
	}
	appendEvents(t, f.events, 7, 7)
	seqs, _, reset := f.callEvents(t, 50, c1)
	if !reflect.DeepEqual(seqs, []float64{7}) || !reset {
		t.Fatalf("seqs %v, reset %v", seqs, reset)
	}
}

func TestEventsCursorBad(t *testing.T) {
	f := newFixture(t, "")
	writeEvents(t, f.events, 4)
	for _, c := range []string{"x", "12", "1:2:3", "-1:0"} {
		seqs, cursor, reset := f.callEvents(t, 2, c)
		if !reflect.DeepEqual(seqs, seqRange(3, 4)) || !reset || cursor == "" {
			t.Errorf("cursor %q: seqs %v, cursor %q, reset %v", c, seqs, cursor, reset)
		}
	}
}

// TestSampleOutputs logs one output of each method, for `go test -v`.
func TestSampleOutputs(t *testing.T) {
	f := newFixture(t, `case "$1" in
doctor) echo '[{"name":"kernel","status":"ok","detail":"6.12"}]' ;;
audit) echo '[{"name":"cgnat","status":"ok","detail":"none"}]' ;;
selftest) echo '[{"name":"tcx","status":"ok","detail":"attached"}]' ;;
esac
`)
	f.serveStatus(t, 200, `{"running":true,"version":"0.3.0"}`)
	writeEvents(t, f.events, 3)
	for _, method := range []string{"status", "doctor", "audit", "selftest"} {
		out, err := f.call(method, "{}")
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %s", method, strings.TrimSpace(out))
		decodeObject(t, out)
	}
	out, err := f.call("events", `{"limit":2}`)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("events: %s", strings.TrimSpace(out))
	eventSeqs(t, out)
}
