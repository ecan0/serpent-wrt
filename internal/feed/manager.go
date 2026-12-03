// SPDX-License-Identifier: GPL-2.0

package feed

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"
)

// DefaultClockRetry is the clock poll interval when
// ManagerConfig.ClockRetry is zero or less.
const DefaultClockRetry = 30 * time.Second

// maxRetry is the longest wait after a failed fetch. One hour respects the
// Spamhaus limit of one fetch per hour.
const maxRetry = time.Hour

// maxStartDelay is the longest random delay before the first fetch of a
// feed without a fresh cache.
const maxStartDelay = 10 * time.Second

// ManagerConfig configures a Manager.
type ManagerConfig struct {
	// Sources are the feeds. The manager runs only the enabled sources.
	Sources []Source
	// Parse is the validation for fetched bodies and cache files.
	Parse ParseOptions
	// Cache stores the validated lists.
	Cache Cache
	// Fetcher gets the bodies. Nil means a zero Fetcher.
	Fetcher *Fetcher
	// OnUpdate receives each new list of a feed: first the cached list at
	// start, then the list of each fetch that gives a new body. The manager
	// never runs two OnUpdate calls at the same time. The slice belongs to
	// OnUpdate: the manager does not use it again.
	OnUpdate func(name string, prefixes []netip.Prefix)
	// Now gives the time for the clock check and cache age. Nil means
	// time.Now. Timers always use the real clock.
	Now func() time.Time
	// ClockRetry is the poll interval while the clock is not valid.
	ClockRetry time.Duration
}

// SourceHealth is the state of one feed.
type SourceHealth struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Entries is the number of prefixes in the current list.
	Entries int `json:"entries"`
	// Rejected is the number of rejected lines in the current list.
	Rejected int `json:"rejected"`
	// FromCache is true while the current list comes from the cache and
	// no fetch has succeeded yet.
	FromCache bool `json:"from_cache"`
	// WaitingForClock is true while the clock is not valid.
	WaitingForClock bool      `json:"waiting_for_clock"`
	LastAttempt     time.Time `json:"last_attempt,omitzero"`
	LastSuccess     time.Time `json:"last_success,omitzero"`
	// LastError is the error of the last attempt. It is empty after a
	// good attempt.
	LastError string `json:"last_error,omitempty"`
}

// Manager keeps the enabled feeds up to date. It loads the cache at start,
// waits for a valid clock, and then fetches each feed on its Refresh
// interval with a random jitter of up to 10%. A failed fetch keeps the
// previous list and retries after Refresh or one hour, whichever is less.
type Manager struct {
	cfg     ManagerConfig
	fetcher *Fetcher
	feeds   []*feedState

	updateMu sync.Mutex
	mu       sync.Mutex // guards feedState.health
}

type feedState struct {
	src        Source
	validators Validators // used only by the goroutine of the feed
	health     SourceHealth
}

// NewManager checks the configuration and returns a Manager.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.OnUpdate == nil {
		return nil, errors.New("feed manager: OnUpdate is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ClockRetry <= 0 {
		cfg.ClockRetry = DefaultClockRetry
	}
	m := &Manager{cfg: cfg, fetcher: cfg.Fetcher}
	if m.fetcher == nil {
		m.fetcher = &Fetcher{}
	}
	names := make(map[string]struct{})
	for _, src := range cfg.Sources {
		if !src.Enabled {
			continue
		}
		if err := src.Validate(); err != nil {
			return nil, err
		}
		if _, dup := names[src.Name]; dup {
			return nil, fmt.Errorf("feed %s: duplicate name", src.Name)
		}
		names[src.Name] = struct{}{}
		m.feeds = append(m.feeds, &feedState{
			src:    src,
			health: SourceHealth{Name: src.Name, URL: src.URL},
		})
	}
	return m, nil
}

// Health returns the state of each enabled feed, in configuration order.
func (m *Manager) Health() []SourceHealth {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SourceHealth, len(m.feeds))
	for i, fs := range m.feeds {
		out[i] = fs.health
	}
	return out
}

// Run loads the cached lists, then refreshes the feeds until ctx ends. It
// returns nil after ctx ends.
func (m *Manager) Run(ctx context.Context) error {
	delays := make([]time.Duration, len(m.feeds))
	for i, fs := range m.feeds {
		delays[i] = m.loadCache(fs)
	}
	var wg sync.WaitGroup
	for i, fs := range m.feeds {
		wg.Go(func() { m.loop(ctx, fs, delays[i]) })
	}
	wg.Wait()
	return nil
}

// loadCache delivers the cached list and returns the delay before the
// first fetch. A fresh cache delays the fetch to the end of its Refresh
// interval, so a restart does not fetch again too soon.
func (m *Manager) loadCache(fs *feedState) time.Duration {
	start := startDelay(fs.src.Refresh)
	res, mtime, err := m.cfg.Cache.Load(fs.src.Name, m.cfg.Parse)
	if err != nil {
		return start
	}
	m.deliver(fs.src.Name, res.Prefixes)
	m.mu.Lock()
	fs.health.Entries = len(res.Prefixes)
	fs.health.Rejected = res.RejectedTotal
	fs.health.FromCache = true
	m.mu.Unlock()

	now := m.cfg.Now()
	age := now.Sub(mtime)
	if !ClockValid(now) || age < 0 || age >= fs.src.Refresh {
		return start
	}
	return fs.src.Refresh - age
}

func (m *Manager) loop(ctx context.Context, fs *feedState, delay time.Duration) {
	for sleep(ctx, delay) {
		if !ClockValid(m.cfg.Now()) {
			m.setWaiting(fs, true)
			delay = m.cfg.ClockRetry
			continue
		}
		m.setWaiting(fs, false)
		if err := m.refresh(ctx, fs); err != nil {
			if ctx.Err() != nil {
				return
			}
			delay = min(fs.src.Refresh, maxRetry)
		} else {
			delay = fs.src.Refresh
		}
		delay += jitter(delay)
	}
}

// refresh fetches, validates, caches, and delivers one feed. On error the
// previous list stays in place.
func (m *Manager) refresh(ctx context.Context, fs *feedState) error {
	attempt := m.cfg.Now()
	res, err := m.fetchList(ctx, fs, attempt)
	m.mu.Lock()
	defer m.mu.Unlock()
	fs.health.LastAttempt = attempt
	if err != nil {
		fs.health.LastError = err.Error()
		return err
	}
	fs.health.LastSuccess = attempt
	fs.health.LastError = ""
	fs.health.FromCache = false
	if res != nil {
		fs.health.Entries = len(res.Prefixes)
		fs.health.Rejected = res.RejectedTotal
		if res.cacheErr != nil {
			fs.health.LastError = res.cacheErr.Error()
		}
	}
	return nil
}

type fetched struct {
	Result
	cacheErr error
}

// fetchList returns nil and no error when the server reports no change.
func (m *Manager) fetchList(ctx context.Context, fs *feedState, now time.Time) (*fetched, error) {
	fr, err := m.fetcher.Fetch(ctx, fs.src, fs.validators)
	if err != nil {
		return nil, err
	}
	if fr.NotModified {
		fs.validators = fr.Validators
		// Keep the cache age right for the next start. A missing cache
		// file is not a fetch error.
		_ = m.cfg.Cache.touch(fs.src.Name, now)
		return nil, nil
	}
	res, err := Parse(bytes.NewReader(fr.Body), m.cfg.Parse)
	if err != nil {
		return nil, fmt.Errorf("feed %s: %w", fs.src.Name, err)
	}
	if len(res.Prefixes) == 0 && res.RejectedTotal > 0 {
		return nil, fmt.Errorf("feed %s: no valid entries, %d rejected lines (first: line %d: %s)",
			fs.src.Name, res.RejectedTotal, res.Rejected[0].Line, res.Rejected[0].Reason)
	}
	fs.validators = fr.Validators
	out := &fetched{Result: res, cacheErr: m.cfg.Cache.Save(fs.src.Name, res.Prefixes)}
	m.deliver(fs.src.Name, res.Prefixes)
	return out, nil
}

func (m *Manager) deliver(name string, prefixes []netip.Prefix) {
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	m.cfg.OnUpdate(name, prefixes)
}

func (m *Manager) setWaiting(fs *feedState, v bool) {
	m.mu.Lock()
	fs.health.WaitingForClock = v
	m.mu.Unlock()
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// jitter returns a random duration in [0, d/10].
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return rand.N(d/10 + 1)
}

// startDelay returns a random delay before the first fetch, in
// [0, min(refresh/10, maxStartDelay)]. It spreads the start of the feeds.
func startDelay(refresh time.Duration) time.Duration {
	return jitter(min(refresh, 10*maxStartDelay))
}
