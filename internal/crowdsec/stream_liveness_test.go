// Arenet - Homelab-friendly reverse proxy with integrated security
// Copyright (C) 2026  The Arenet Authors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see https://www.gnu.org/licenses/.

package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
	"time"
)

// waitFor polls cond up to d, returning true once it holds. Keeps the
// liveness guards free of brittle fixed Sleeps while the Run goroutine
// drains the fake source.
func waitFor(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return cond()
}

// TestG_poll_advances_on_empty_delta (#382 D1/D2, guard 1): a poll that
// carries an empty delta (new[]/deleted[] both empty — the common idle
// case) still advances last_stream_poll_at (the liveness signal), but
// leaves last_decision_delta_at untouched (no activity happened).
func TestG_poll_advances_on_empty_delta(t *testing.T) {
	fixed := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	src := newFakeSource([]StreamDelta{{}}, false) // one empty delta
	c := NewConsumer(src, &stubSink{}, silentLogger())
	c.now = func() time.Time { return fixed }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)

	if !waitFor(time.Second, func() bool { return c.TotalDeltas() == 1 }) {
		t.Fatal("empty delta was never consumed")
	}

	if got := c.LastStreamPollAt(); !got.Equal(fixed) {
		t.Errorf("LastStreamPollAt = %v, want %v (empty poll must advance liveness)", got, fixed)
	}
	if got := c.LastDecisionDeltaAt(); !got.IsZero() {
		t.Errorf("LastDecisionDeltaAt = %v, want zero (empty poll is not activity)", got)
	}
}

// TestG_delta_advances_on_nonempty (#382 D2, guard 2): a poll carrying a
// non-empty delta advances BOTH timestamps.
func TestG_delta_advances_on_nonempty(t *testing.T) {
	fixed := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		delta StreamDelta
	}{
		{"new only", StreamDelta{New: []Decision{{UUID: "u1", Value: "1.2.3.4", Type: "ban"}}}},
		{"deleted only", StreamDelta{Deleted: []string{"old-uuid"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := newFakeSource([]StreamDelta{tc.delta}, false)
			c := NewConsumer(src, &stubSink{}, silentLogger())
			c.now = func() time.Time { return fixed }

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go c.Run(ctx)

			if !waitFor(time.Second, func() bool { return c.TotalDeltas() == 1 }) {
				t.Fatal("delta was never consumed")
			}
			if got := c.LastStreamPollAt(); !got.Equal(fixed) {
				t.Errorf("LastStreamPollAt = %v, want %v", got, fixed)
			}
			if got := c.LastDecisionDeltaAt(); !got.Equal(fixed) {
				t.Errorf("LastDecisionDeltaAt = %v, want %v (non-empty delta is activity)", got, fixed)
			}
		})
	}
}

// TestG_never_polled_is_zero (#382 D7/D8, guard 3): a fresh Consumer that
// has never received a delta reports zero timestamps (→ null at the wire).
func TestG_never_polled_is_zero(t *testing.T) {
	c := NewConsumer(newFakeSource(nil, false), &stubSink{}, silentLogger())

	if got := c.LastStreamPollAt(); !got.IsZero() {
		t.Errorf("fresh LastStreamPollAt = %v, want zero", got)
	}
	if got := c.LastDecisionDeltaAt(); !got.IsZero() {
		t.Errorf("fresh LastDecisionDeltaAt = %v, want zero", got)
	}
	snap := c.LivenessSnapshot()
	if !snap.LastStreamPollAt.IsZero() || !snap.LastDecisionDeltaAt.IsZero() {
		t.Errorf("fresh snapshot timestamps = %+v, want zero", snap)
	}
	if snap.TotalDeltas != 0 || snap.TotalEmits != 0 || snap.TotalTombstones != 0 {
		t.Errorf("fresh snapshot counters = %+v, want all zero", snap)
	}
}

// TestG_run_error_logged_not_ignored (#382 bonus, guard 8): the bouncer
// Run error (exposed since go-cs-bouncer v0.0.21) must be surfaced at WARN
// instead of silently discarded — but a clean ctx-cancel shutdown
// (context.Canceled) must NOT log, so a normal stop stays quiet.
func TestG_run_error_logged_not_ignored(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// Real error → one WARN record carrying the error text.
	logBouncerRunError(logger, errors.New("lapi stream died"))
	rec := decodeOneRecord(t, &buf)
	if rec["level"] != "WARN" {
		t.Errorf("level = %v, want WARN", rec["level"])
	}
	if msg, _ := rec["err"].(string); msg != "lapi stream died" {
		t.Errorf("err field = %q, want %q", msg, "lapi stream died")
	}

	// nil error and ctx-cancel → nothing logged (normal shutdown).
	buf.Reset()
	logBouncerRunError(logger, nil)
	logBouncerRunError(logger, context.Canceled)
	if buf.Len() != 0 {
		t.Errorf("nil/Canceled logged %q, want nothing", buf.String())
	}
}

func decodeOneRecord(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	line := bytes.TrimSpace(buf.Bytes())
	if len(line) == 0 {
		t.Fatal("no log record emitted, want one WARN")
	}
	var rec map[string]any
	if err := json.Unmarshal(line, &rec); err != nil {
		t.Fatalf("decode log record: %v (raw=%q)", err, line)
	}
	return rec
}
