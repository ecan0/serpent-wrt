// SPDX-License-Identifier: GPL-2.0

package feed

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// DefaultMaxBytes is the body size limit when Source.MaxBytes is zero or
// less.
const DefaultMaxBytes int64 = 4 << 20

// Source is one threat feed.
type Source struct {
	// Name identifies the feed. It is also the cache file name, so it
	// must match [a-z0-9][a-z0-9_-]*, at most 64 bytes.
	Name string `json:"name"`
	// URL is the feed location. It must use https.
	URL string `json:"url"`
	// SHA256 is an optional hex SHA-256 pin of the whole body. Use it
	// only for a static list: a pin fails each time the list changes.
	SHA256 string `json:"sha256,omitempty"`
	// Refresh is the time between fetches. It must be more than zero.
	Refresh time.Duration `json:"refresh"`
	// MaxBytes is the body size limit. Zero or less means DefaultMaxBytes.
	MaxBytes int64 `json:"max_bytes,omitempty"`
	// License is a short note about the terms of use of the feed.
	License string `json:"license,omitempty"`
	// Enabled turns the feed on. The built-in feeds are off by default.
	Enabled bool `json:"enabled"`
}

const maxNameLen = 64

// Validate reports the first problem in the source configuration.
func (s Source) Validate() error {
	if err := validName(s.Name); err != nil {
		return err
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return fmt.Errorf("feed %s: url: %w", s.Name, err)
	}
	if u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("feed %s: url %q is not an absolute HTTPS URL", s.Name, s.URL)
	}
	if s.SHA256 != "" {
		if _, err := decodePin(s.SHA256); err != nil {
			return fmt.Errorf("feed %s: %w", s.Name, err)
		}
	}
	if s.Refresh <= 0 {
		return fmt.Errorf("feed %s: refresh must be more than zero", s.Name)
	}
	return nil
}

func (s Source) maxBytes() int64 {
	if s.MaxBytes <= 0 {
		return DefaultMaxBytes
	}
	return s.MaxBytes
}

func validName(name string) error {
	if name == "" || len(name) > maxNameLen {
		return fmt.Errorf("feed name %q: length must be 1 to %d", name, maxNameLen)
	}
	for i := range len(name) {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '-' || c == '_') && i > 0:
		default:
			return fmt.Errorf("feed name %q: use only a-z, 0-9, '-' and '_', and start with a letter or digit", name)
		}
	}
	return nil
}

func decodePin(pin string) ([]byte, error) {
	b, err := hex.DecodeString(pin)
	if err != nil || len(b) != 32 {
		return nil, errors.New("sha256 pin must be 64 hex characters")
	}
	return b, nil
}

// Catalog returns the built-in feeds. All of them are disabled: the
// operator must read the terms and enable a feed.
//
// Terms notes, as of 2026-12:
//
//   - Spamhaus DROP and DROPv6 (https://www.spamhaus.org/drop/terms/): free
//     for all users. A product that uses the data must credit The Spamhaus
//     Project and keep the date and copyright text with the data. Do not
//     use the Spamhaus name in marketing. Fetch at most once per hour; once
//     per day is enough. Spamhaus firewalls clients that fetch too often.
//     The JSON files replace the deprecated drop.txt and dropv6.txt.
//   - abuse.ch Feodo Tracker (https://abuse.ch/terms-of-use/): CC0, free
//     for commercial and non-commercial use, under the abuse.ch fair use
//     principles. The list is generated every 5 minutes; abuse.ch
//     recommends a fetch every 5 to 15 minutes.
//   - FireHOL level1 (https://iplists.firehol.org/): an aggregate of other
//     lists (Spamhaus DROP, DShield, Feodo Tracker, full bogons). It has no
//     single license; the terms of each upstream list apply. It also holds
//     bogon and private ranges, and Parse rejects those as non-global.
func Catalog() []Source {
	return []Source{
		{
			Name:     "spamhaus-drop-v4",
			URL:      "https://www.spamhaus.org/drop/drop_v4.json",
			Refresh:  24 * time.Hour,
			MaxBytes: 1 << 20,
			License:  "Spamhaus DROP terms: free use with credit to The Spamhaus Project; fetch at most once per hour",
		},
		{
			Name:     "spamhaus-drop-v6",
			URL:      "https://www.spamhaus.org/drop/drop_v6.json",
			Refresh:  24 * time.Hour,
			MaxBytes: 1 << 20,
			License:  "Spamhaus DROP terms: free use with credit to The Spamhaus Project; fetch at most once per hour",
		},
		{
			Name:     "feodo",
			URL:      "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
			Refresh:  15 * time.Minute,
			MaxBytes: 1 << 20,
			License:  "abuse.ch Feodo Tracker: CC0 under the abuse.ch fair use principles",
		},
		{
			Name:     "firehol-level1",
			URL:      "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
			Refresh:  6 * time.Hour,
			MaxBytes: 2 << 20,
			License:  "FireHOL level1: aggregate list; the terms of each upstream list apply",
		},
	}
}
