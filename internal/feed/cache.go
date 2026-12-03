// SPDX-License-Identifier: GPL-2.0

package feed

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// DefaultCacheDir is the cache directory when Cache.Dir is empty.
const DefaultCacheDir = "/tmp/serpent/feeds"

// Cache stores validated feed lists as <Dir>/<name>.txt, one prefix per
// line. The zero value uses DefaultCacheDir.
type Cache struct {
	Dir string
}

func (c Cache) dir() string {
	if c.Dir == "" {
		return DefaultCacheDir
	}
	return c.Dir
}

// Path returns the cache file of the named feed.
func (c Cache) Path(name string) string {
	return filepath.Join(c.dir(), name+".txt")
}

// Save writes the list atomically: it writes a temporary file in the cache
// directory and renames it over the cache file. A reader sees the old list
// or the new list, never a part.
func (c Cache) Save(name string, prefixes []netip.Prefix) error {
	if err := validName(name); err != nil {
		return err
	}
	dir := c.dir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("feed cache: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+name+"-*.tmp")
	if err != nil {
		return fmt.Errorf("feed cache: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	w := bufio.NewWriter(tmp)
	_, _ = fmt.Fprintf(w, "# serpent feed cache: %s\n", name)
	var line []byte
	for _, p := range prefixes {
		line = p.AppendTo(line[:0])
		line = append(line, '\n')
		_, _ = w.Write(line)
	}
	if err := w.Flush(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("feed cache: write %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("feed cache: sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("feed cache: close %s: %w", tmpName, err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return fmt.Errorf("feed cache: %w", err)
	}
	if err := os.Rename(tmpName, c.Path(name)); err != nil {
		return fmt.Errorf("feed cache: %w", err)
	}
	return nil
}

// Load reads the cached list of the named feed. It parses the file with
// opt, so a changed allowlist also applies to the cache. It also returns
// the modification time of the file, which is the time of the last good
// fetch. A missing file gives an error that matches fs.ErrNotExist.
func (c Cache) Load(name string, opt ParseOptions) (Result, time.Time, error) {
	if err := validName(name); err != nil {
		return Result{}, time.Time{}, err
	}
	f, err := os.Open(c.Path(name))
	if err != nil {
		return Result{}, time.Time{}, fmt.Errorf("feed cache: %w", err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return Result{}, time.Time{}, fmt.Errorf("feed cache: %w", err)
	}
	res, err := Parse(f, opt)
	if err != nil {
		return Result{}, time.Time{}, fmt.Errorf("feed cache %s: %w", f.Name(), err)
	}
	return res, st.ModTime(), nil
}

// touch sets the modification time of the cache file to now. The manager
// calls it after a 304 Not Modified response.
func (c Cache) touch(name string, now time.Time) error {
	return os.Chtimes(c.Path(name), now, now)
}
