// SPDX-License-Identifier: GPL-2.0

package sink

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ecan0/serpent-wrt/internal/event"
)

// Multi sends each event to all its sinks.
type Multi []Sink

// Handle sends e to each sink. Each sink gets the same value, so a sink
// must not change the endpoints that e points to.
func (m Multi) Handle(e event.Event) {
	for _, s := range m {
		s.Handle(e)
	}
}

// Health adds the counters of all sinks. OK is true when all sinks are
// OK. LastError joins the errors of the sinks as "name: error".
func (m Multi) Health() Health {
	h := Health{Name: "multi", OK: true}
	var errs []string
	for _, s := range m {
		sh := s.Health()
		h.OK = h.OK && sh.OK
		h.Written += sh.Written
		h.Dropped += sh.Dropped
		if sh.LastError != "" {
			errs = append(errs, sh.Name+": "+sh.LastError)
		}
	}
	h.LastError = strings.Join(errs, "; ")
	return h
}

// Close closes all sinks and returns their errors joined.
func (m Multi) Close() error {
	var errs []error
	for _, s := range m {
		errs = append(errs, s.Close())
	}
	return errors.Join(errs...)
}

// Heartbeat sends a heartbeat event to the sinks now and then once per
// interval, until ctx is done. build makes each event. Heartbeat sets
// event.kind to "event" and event.action to "heartbeat", and sets
// @timestamp to the current time if build leaves it zero. A SIEM can
// alert when the heartbeats stop.
func Heartbeat(ctx context.Context, interval time.Duration, build func() event.Event, sinks ...Sink) {
	send := func() {
		e := build()
		e.Event.Kind = event.KindEvent
		e.Event.Action = event.ActionHeartbeat
		if e.Timestamp.IsZero() {
			e.Timestamp = time.Now().UTC()
		}
		for _, s := range sinks {
			s.Handle(e)
		}
	}
	send()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			send()
		}
	}
}
