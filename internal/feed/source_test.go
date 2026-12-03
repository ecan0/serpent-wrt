// SPDX-License-Identifier: GPL-2.0

package feed

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCatalog(t *testing.T) {
	names := map[string]bool{}
	for _, s := range Catalog() {
		if s.Enabled {
			t.Errorf("%s is enabled by default", s.Name)
		}
		if err := s.Validate(); err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
		if !strings.HasPrefix(s.URL, "https://") {
			t.Errorf("%s: URL %q is not HTTPS", s.Name, s.URL)
		}
		if s.License == "" {
			t.Errorf("%s: no license note", s.Name)
		}
		if names[s.Name] {
			t.Errorf("duplicate name %s", s.Name)
		}
		names[s.Name] = true
	}
	if s := Catalog()[0]; s.Refresh < time.Hour {
		t.Errorf("%s refresh %v breaks the Spamhaus limit of one fetch per hour", s.Name, s.Refresh)
	}
}

func TestSourceValidate(t *testing.T) {
	good := Source{Name: "local-1", URL: "https://example.com/list.txt", Refresh: time.Hour}
	if err := good.Validate(); err != nil {
		t.Fatalf("good source: %v", err)
	}
	tests := map[string]func(*Source){
		"empty name":      func(s *Source) { s.Name = "" },
		"path in name":    func(s *Source) { s.Name = "../etc" },
		"upper case name": func(s *Source) { s.Name = "Feed" },
		"leading dash":    func(s *Source) { s.Name = "-x" },
		"long name":       func(s *Source) { s.Name = strings.Repeat("a", 65) },
		"ftp URL":         func(s *Source) { s.URL = "ftp://example.com/x" },
		"relative URL":    func(s *Source) { s.URL = "/list.txt" },
		"short pin":       func(s *Source) { s.SHA256 = "abcd" },
		"non-hex pin":     func(s *Source) { s.SHA256 = strings.Repeat("z", 64) },
		"zero refresh":    func(s *Source) { s.Refresh = 0 },
	}
	for name, mutate := range tests {
		s := good
		mutate(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: Validate accepted %+v", name, s)
		}
	}
}

func TestClockValid(t *testing.T) {
	if ClockValid(time.Unix(0, 0)) {
		t.Error("1970 is valid")
	}
	if ClockValid(clockFloor.Add(-time.Nanosecond)) {
		t.Error("time before the floor is valid")
	}
	if !ClockValid(clockFloor) || !ClockValid(clockFloor.Add(24*time.Hour)) {
		t.Error("time on or after the floor is not valid")
	}
}

func TestCacheRoundTrip(t *testing.T) {
	c := Cache{Dir: filepath.Join(t.TempDir(), "feeds")}
	want := prefixes(t, "1.2.3.0/24", "8.8.8.8/32", "2a00:1450::/32")
	if err := c.Save("drop", want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := c.Save("drop", want); err != nil {
		t.Fatalf("Save over an old file: %v", err)
	}
	res, mtime, err := c.Load("drop", ParseOptions{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !slices.Equal(res.Prefixes, want) || res.RejectedTotal != 0 {
		t.Fatalf("Load = %v, rejected %v; want %v", res.Prefixes, res.Rejected, want)
	}
	if time.Since(mtime) > time.Minute {
		t.Fatalf("mtime = %v", mtime)
	}

	entries, err := os.ReadDir(c.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "drop.txt" {
		t.Fatalf("cache dir holds %v, want only drop.txt", entries)
	}
	if st, _ := os.Stat(c.Path("drop")); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v", st.Mode())
	}

	// A new allowlist also applies to the cached list.
	res, _, err = c.Load("drop", ParseOptions{Allowlist: prefixes(t, "8.8.8.0/24")})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := prefixes(t, "1.2.3.0/24", "2a00:1450::/32"); !slices.Equal(res.Prefixes, want) {
		t.Fatalf("Load with allowlist = %v, want %v", res.Prefixes, want)
	}
}

func TestCacheErrors(t *testing.T) {
	c := Cache{Dir: t.TempDir()}
	if _, _, err := c.Load("missing", ParseOptions{}); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Load missing: err = %v, want fs.ErrNotExist", err)
	}
	if err := c.Save("../escape", nil); err == nil {
		t.Fatal("Save accepted a path in the name")
	}
	if got := (Cache{}).Path("x"); got != filepath.Join(DefaultCacheDir, "x.txt") {
		t.Fatalf("default path = %s", got)
	}
}
