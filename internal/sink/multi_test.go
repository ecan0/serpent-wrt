// SPDX-License-Identifier: GPL-2.0

package sink

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ecan0/serpent-wrt/internal/event"
)

// memSink keeps events in memory.
type memSink struct {
	mu       sync.Mutex
	got      []event.Event
	closed   bool
	health   Health
	closeErr error
}

func (m *memSink) Handle(e event.Event) {
	m.mu.Lock()
	m.got = append(m.got, e)
	m.mu.Unlock()
}

func (m *memSink) Health() Health {
	if m.health.Name == "" {
		return Health{Name: "mem", OK: true, Written: uint64(len(m.events()))}
	}
	return m.health
}

func (m *memSink) Close() error {
	m.closed = true
	return m.closeErr
}

func (m *memSink) events() []event.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]event.Event(nil), m.got...)
}

func TestMulti(t *testing.T) {
	errA := errors.New("a failed")
	a := &memSink{health: Health{Name: "a", OK: true, Written: 3, Dropped: 1}, closeErr: errA}
	b := &memSink{health: Health{Name: "b", OK: false, Written: 2, Dropped: 4, LastError: "down"}}
	m := Multi{a, b}
	m.Handle(testEvent(event.KindAlert, event.ActionExtScan, 1))
	if len(a.events()) != 1 || len(b.events()) != 1 {
		t.Fatalf("fan-out: a=%d b=%d", len(a.events()), len(b.events()))
	}
	h := m.Health()
	if h.OK || h.Written != 5 || h.Dropped != 5 || h.LastError != "b: down" {
		t.Errorf("health %+v", h)
	}
	if h := (Multi{a}).Health(); !h.OK || h.LastError != "" {
		t.Errorf("health of OK sinks %+v", h)
	}
	if err := m.Close(); !errors.Is(err, errA) || !a.closed || !b.closed {
		t.Errorf("close: %v a=%v b=%v", err, a.closed, b.closed)
	}
}

func TestHeartbeat(t *testing.T) {
	a, b := &memSink{}, &memSink{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		Heartbeat(ctx, 10*time.Millisecond, func() event.Event {
			return event.Event{Observer: event.NewObserver("0.2.0", "router"), Message: "alive"}
		}, a, b)
		close(done)
	}()
	waitFor(t, func() bool { return len(a.events()) >= 2 && len(b.events()) >= 2 })
	cancel()
	<-done
	for _, e := range a.events() {
		if e.Event.Kind != event.KindEvent || e.Event.Action != event.ActionHeartbeat || e.Timestamp.IsZero() || !strings.HasPrefix(e.Message, "alive") {
			t.Errorf("event %+v", e)
		}
	}
}
