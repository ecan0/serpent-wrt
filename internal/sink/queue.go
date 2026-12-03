// SPDX-License-Identifier: GPL-2.0

package sink

import (
	"sync"
	"sync/atomic"

	"github.com/ecan0/serpent-wrt/internal/event"
)

// DefaultQueueSize is the number of events that can wait for a sink writer.
const DefaultQueueSize = 256

// queue is a bounded event queue. put never blocks: when the queue is full
// or closed, put drops the event and counts it.
type queue struct {
	mu     sync.RWMutex
	closed bool
	ch     chan event.Event
	st     *stats
}

func newQueue(size int, st *stats) *queue {
	if size <= 0 {
		size = DefaultQueueSize
	}
	return &queue{ch: make(chan event.Event, size), st: st}
}

func (q *queue) put(e event.Event) {
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.closed {
		q.st.drop(nil)
		return
	}
	select {
	case q.ch <- e:
	default:
		q.st.drop(nil)
	}
}

// close stops new events. The reader still receives the queued events.
func (q *queue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.closed = true
		close(q.ch)
	}
}

// stats holds the counters and state that Health reports.
type stats struct {
	written atomic.Uint64
	dropped atomic.Uint64

	mu      sync.Mutex
	ok      bool
	lastErr string
}

// drop counts one lost event. A non-nil err becomes the last error.
func (s *stats) drop(err error) {
	s.dropped.Add(1)
	if err != nil {
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
	}
}

// set records the output state. A nil err clears the last error.
func (s *stats) set(ok bool, err error) {
	s.mu.Lock()
	s.ok = ok
	if err != nil {
		s.lastErr = err.Error()
	} else {
		s.lastErr = ""
	}
	s.mu.Unlock()
}

func (s *stats) health(name string) Health {
	s.mu.Lock()
	h := Health{Name: name, OK: s.ok, LastError: s.lastErr}
	s.mu.Unlock()
	h.Written = s.written.Load()
	h.Dropped = s.dropped.Load()
	return h
}
