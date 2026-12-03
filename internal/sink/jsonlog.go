// SPDX-License-Identifier: GPL-2.0

package sink

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ecan0/serpent-wrt/internal/event"
)

// JSONLog defaults. /tmp is RAM on OpenWrt, so the log causes no flash wear.
const (
	DefaultJSONLogPath     = "/tmp/serpent/events.json"
	DefaultJSONLogMaxBytes = 1 << 20
)

// JSONLogConfig configures a JSONLog sink.
type JSONLogConfig struct {
	// Path is the log file. The default is DefaultJSONLogPath. The sink
	// makes the directory if it does not exist.
	Path string
	// Writer, if set, receives the events instead of a file. The sink does
	// not rotate or close it. Use it for standard output.
	Writer io.Writer
	// MaxBytes is the file size limit. When the next line makes the file
	// larger than MaxBytes, the sink renames the file to Path + ".1" and
	// starts a new file. It keeps one old file. The default is
	// DefaultJSONLogMaxBytes.
	MaxBytes int64
	// QueueSize is the number of events that can wait for the writer.
	// The default is DefaultQueueSize.
	QueueSize int
}

// JSONLog writes events as NDJSON: one ECS JSON document per line.
// Handle does not block. A writer goroutine empties a bounded queue. When
// the queue is full, Handle drops the event and counts it.
type JSONLog struct {
	st   stats
	q    *queue
	done chan struct{}

	// The writer goroutine owns the fields below.
	w        io.Writer
	path     string
	maxBytes int64
	f        *os.File
	size     int64
	closeErr error
}

// NewJSONLog opens the output and starts the writer goroutine.
func NewJSONLog(cfg JSONLogConfig) (*JSONLog, error) {
	l := &JSONLog{w: cfg.Writer, path: cfg.Path, maxBytes: cfg.MaxBytes, done: make(chan struct{})}
	if l.w == nil {
		if l.path == "" {
			l.path = DefaultJSONLogPath
		}
		if l.maxBytes <= 0 {
			l.maxBytes = DefaultJSONLogMaxBytes
		}
		if err := l.open(); err != nil {
			return nil, err
		}
	}
	l.q = newQueue(cfg.QueueSize, &l.st)
	l.st.set(true, nil)
	go l.run()
	return l, nil
}

// Handle queues e. The caller must not change e after the call.
func (l *JSONLog) Handle(e event.Event) { l.q.put(e) }

// Health reports the counters. OK is false when the last write failed.
func (l *JSONLog) Health() Health { return l.st.health("jsonlog") }

// Close writes the queued events and closes the file.
func (l *JSONLog) Close() error {
	l.q.close()
	<-l.done
	return l.closeErr
}

func (l *JSONLog) run() {
	defer close(l.done)
	var buf bytes.Buffer
	for e := range l.q.ch {
		buf.Reset()
		err := encodeEvent(&buf, e)
		if err == nil {
			err = l.write(buf.Bytes())
		}
		if err != nil {
			l.st.drop(err)
			l.st.set(false, err)
			continue
		}
		l.st.written.Add(1)
		l.st.set(true, nil)
	}
	if l.f != nil {
		l.closeErr = l.f.Close()
		l.f = nil
	}
}

func (l *JSONLog) write(p []byte) error {
	if l.w != nil {
		_, err := l.w.Write(p)
		return err
	}
	if l.f != nil && l.size > 0 && l.size+int64(len(p)) > l.maxBytes {
		if err := l.rotate(); err != nil {
			return err
		}
	}
	if l.f == nil {
		if err := l.open(); err != nil {
			return err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return err
}

func (l *JSONLog) open() error {
	if err := os.MkdirAll(filepath.Dir(l.path), 0o750); err != nil {
		return fmt.Errorf("jsonlog: %w", err)
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return fmt.Errorf("jsonlog: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		return errors.Join(fmt.Errorf("jsonlog: %w", err), f.Close())
	}
	l.f, l.size = f, fi.Size()
	return nil
}

func (l *JSONLog) rotate() error {
	err := l.f.Close()
	l.f, l.size = nil, 0
	if err != nil {
		return fmt.Errorf("jsonlog: %w", err)
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil {
		return fmt.Errorf("jsonlog: rotate: %w", err)
	}
	return nil
}

// encodeEvent appends e to buf as one JSON line. It does not escape HTML
// characters, so the text stays readable in a SIEM.
func encodeEvent(buf *bytes.Buffer, e event.Event) error {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	return enc.Encode(e)
}
