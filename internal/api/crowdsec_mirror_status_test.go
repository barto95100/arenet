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

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type fakeStreamLiveness struct {
	snap StreamLivenessSnapshot
	ok   bool
}

func (f fakeStreamLiveness) StreamLiveness() (StreamLivenessSnapshot, bool) { return f.snap, f.ok }

// getMirrorStatus hits the real router so auth + routing are exercised.
func getMirrorStatus(t *testing.T, m *metricsTestEnv) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/security/crowdsec/mirror-status", nil)
	rec := httptest.NewRecorder()
	m.router.ServeHTTP(rec, req)
	var raw map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode body %q: %v", rec.Body.String(), err)
		}
	}
	return rec.Code, raw
}

// TestG_mirror_status_wire (#382 guard 4): the endpoint returns the exact
// agreed key set with the right types and values ("test the wire not the
// struct"). A non-empty snapshot renders real timestamps + counters.
func TestG_mirror_status_wire(t *testing.T) {
	m := newMetricsTestEnv(t)
	poll := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	delta := time.Date(2026, 12, 6, 9, 30, 0, 0, time.UTC)
	m.env.handler.SetStreamLivenessReader(fakeStreamLiveness{
		ok: true,
		snap: StreamLivenessSnapshot{
			LastStreamPollAt:    poll,
			LastDecisionDeltaAt: delta,
			TotalDeltas:         42,
			TotalEmits:          7,
			TotalTombstones:     3,
		},
	})

	code, raw := getMirrorStatus(t, m)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}

	wantKeys := []string{"enabled", "lastStreamPollAt", "lastDecisionDeltaAt", "secondsSinceLastPoll", "totalDeltas", "totalEmits", "totalTombstones"}
	for _, k := range wantKeys {
		if _, ok := raw[k]; !ok {
			t.Errorf("missing key %q in %v", k, raw)
		}
	}
	if len(raw) != len(wantKeys) {
		t.Errorf("response has %d keys %v, want exactly %d", len(raw), rawKeys(raw), len(wantKeys))
	}
	if raw["enabled"] != true {
		t.Errorf("enabled = %v, want true", raw["enabled"])
	}
	if raw["lastStreamPollAt"] != "2026-12-06T10:00:00Z" {
		t.Errorf("lastStreamPollAt = %v, want 2026-12-06T10:00:00Z", raw["lastStreamPollAt"])
	}
	if raw["lastDecisionDeltaAt"] != "2026-12-06T09:30:00Z" {
		t.Errorf("lastDecisionDeltaAt = %v, want 2026-12-06T09:30:00Z", raw["lastDecisionDeltaAt"])
	}
	if raw["totalDeltas"].(float64) != 42 || raw["totalEmits"].(float64) != 7 || raw["totalTombstones"].(float64) != 3 {
		t.Errorf("counters = %v/%v/%v, want 42/7/3", raw["totalDeltas"], raw["totalEmits"], raw["totalTombstones"])
	}
	// secondsSinceLastPoll: present, numeric, non-negative (time.Now-based).
	if s, ok := raw["secondsSinceLastPoll"].(float64); !ok || s < 0 {
		t.Errorf("secondsSinceLastPoll = %v, want non-negative number", raw["secondsSinceLastPoll"])
	}
}

// TestG_mirror_status_degraded (#382 guard 5): nil reader → enabled:false,
// all nulls, HTTP 200 (never 5xx — AC #13). Same for a reader that reports
// the mirror not running (ok=false).
func TestG_mirror_status_degraded(t *testing.T) {
	t.Run("nil reader", func(t *testing.T) {
		m := newMetricsTestEnv(t) // reader intentionally unset
		code, raw := getMirrorStatus(t, m)
		assertDisabled(t, code, raw)
	})
	t.Run("reader present but mirror not running", func(t *testing.T) {
		m := newMetricsTestEnv(t)
		m.env.handler.SetStreamLivenessReader(fakeStreamLiveness{ok: false})
		code, raw := getMirrorStatus(t, m)
		assertDisabled(t, code, raw)
	})
}

func assertDisabled(t *testing.T, code int, raw map[string]any) {
	t.Helper()
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (degraded is OK, not 5xx)", code)
	}
	if raw["enabled"] != false {
		t.Errorf("enabled = %v, want false", raw["enabled"])
	}
	if raw["lastStreamPollAt"] != nil {
		t.Errorf("lastStreamPollAt = %v, want null", raw["lastStreamPollAt"])
	}
	if raw["lastDecisionDeltaAt"] != nil {
		t.Errorf("lastDecisionDeltaAt = %v, want null", raw["lastDecisionDeltaAt"])
	}
	if raw["secondsSinceLastPoll"] != nil {
		t.Errorf("secondsSinceLastPoll = %v, want null", raw["secondsSinceLastPoll"])
	}
	if raw["totalDeltas"].(float64) != 0 {
		t.Errorf("totalDeltas = %v, want 0", raw["totalDeltas"])
	}
}

// TestG_mirror_status_never_polled_wire (#382 guard 3 wire counterpart): an
// enabled mirror that has not polled yet → enabled:true but null timestamps
// and null secondsSinceLastPoll.
func TestG_mirror_status_never_polled_wire(t *testing.T) {
	m := newMetricsTestEnv(t)
	m.env.handler.SetStreamLivenessReader(fakeStreamLiveness{ok: true}) // zero snapshot
	code, raw := getMirrorStatus(t, m)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if raw["enabled"] != true {
		t.Errorf("enabled = %v, want true", raw["enabled"])
	}
	if raw["lastStreamPollAt"] != nil || raw["lastDecisionDeltaAt"] != nil || raw["secondsSinceLastPoll"] != nil {
		t.Errorf("never-polled timestamps not null: poll=%v delta=%v secs=%v",
			raw["lastStreamPollAt"], raw["lastDecisionDeltaAt"], raw["secondsSinceLastPoll"])
	}
}

// TestG_seconds_since_derived (#382 guard 6): the pure derivation is exact
// on a fixed clock, clamps negatives to 0, and is nil for a zero instant.
func TestG_seconds_since_derived(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	if got := secondsSince(now, now.Add(-90*time.Second)); got == nil || *got != 90 {
		t.Errorf("secondsSince 90s ago = %v, want 90", i64val(got))
	}
	if got := secondsSince(now, time.Time{}); got != nil {
		t.Errorf("secondsSince zero-instant = %v, want nil", *got)
	}
	// Clock skew (poll timestamp slightly in the future) clamps to 0.
	if got := secondsSince(now, now.Add(5*time.Second)); got == nil || *got != 0 {
		t.Errorf("secondsSince future = %v, want 0", i64val(got))
	}
}

func i64val(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func rawKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}
