// SPDX-License-Identifier: GPL-2.0

// Package sink writes events to outputs.
package sink

import "github.com/ecan0/serpent-wrt/internal/event"

// Health is the state of one sink.
type Health struct {
	Name      string `json:"name"`
	OK        bool   `json:"ok"`
	Written   uint64 `json:"written"`
	Dropped   uint64 `json:"dropped"`
	LastError string `json:"last_error,omitempty"`
}

// Sink writes events. Handle must not block the caller for long: a sink
// with a slow output queues or drops, and counts the drops.
type Sink interface {
	Handle(event.Event)
	Health() Health
	Close() error
}
