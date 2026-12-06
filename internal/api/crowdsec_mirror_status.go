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
	"net/http"
	"time"
)

// StreamLivenessSnapshot is the API-layer view of the CrowdSec mirror
// consumer's liveness (#382). Decoupled from internal/crowdsec so this
// package does not import the consumer — the cmd/arenet adapter translates
// crowdsec.StreamLiveness into this shape. Zero timestamps mean "never".
type StreamLivenessSnapshot struct {
	LastStreamPollAt    time.Time
	LastDecisionDeltaAt time.Time
	TotalDeltas         uint64
	TotalEmits          uint64
	TotalTombstones     uint64
}

// StreamLivenessReader is the read surface behind
// GET /api/v1/security/crowdsec/mirror-status. The bool reports whether
// the mirror consumer is configured and running (false → no LAPI key, so
// the endpoint reports disabled). Nil-tolerant per AC #13: a nil reader on
// the Handler yields the same disabled envelope, never a 5xx.
type StreamLivenessReader interface {
	StreamLiveness() (StreamLivenessSnapshot, bool)
}

// mirrorStatusResponse is the wire shape of the mirror-status endpoint
// (#382 D7). Timestamp fields are *string so they render as JSON null when
// never set (no omitempty — the key is always present for a stable
// contract). secondsSinceLastPoll is a server-derived convenience, null
// when the mirror has never polled.
type mirrorStatusResponse struct {
	Enabled              bool    `json:"enabled"`
	LastStreamPollAt     *string `json:"lastStreamPollAt"`
	LastDecisionDeltaAt  *string `json:"lastDecisionDeltaAt"`
	SecondsSinceLastPoll *int64  `json:"secondsSinceLastPoll"`
	TotalDeltas          uint64  `json:"totalDeltas"`
	TotalEmits           uint64  `json:"totalEmits"`
	TotalTombstones      uint64  `json:"totalTombstones"`
}

// crowdsecMirrorStatus handles GET /api/v1/security/crowdsec/mirror-status.
// Reports whether the StreamBouncer mirror consumer is alive: the last
// successful LAPI poll (the liveness signal, advances ~60s when healthy),
// the last non-empty decision delta (activity), and the in-memory delta/
// emit/tombstone counters. Admin-gated at the route mount (shares the
// /security/crowdsec/* group).
//
// AC #13 degraded paths — both return HTTP 200 with enabled=false, never a
// 5xx: (a) h.streamLiveness == nil (reader not wired), (b) the reader
// reports the mirror not running (no LAPI key configured).
func (h *Handler) crowdsecMirrorStatus(w http.ResponseWriter, r *http.Request) {
	resp := mirrorStatusResponse{Enabled: false}

	if h.streamLiveness != nil {
		if snap, ok := h.streamLiveness.StreamLiveness(); ok {
			resp.Enabled = true
			resp.LastStreamPollAt = rfc3339OrNil(snap.LastStreamPollAt)
			resp.LastDecisionDeltaAt = rfc3339OrNil(snap.LastDecisionDeltaAt)
			resp.SecondsSinceLastPoll = secondsSince(time.Now().UTC(), snap.LastStreamPollAt)
			resp.TotalDeltas = snap.TotalDeltas
			resp.TotalEmits = snap.TotalEmits
			resp.TotalTombstones = snap.TotalTombstones
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// rfc3339OrNil renders a time as an RFC 3339 UTC string, or nil for the
// zero instant (→ JSON null).
func rfc3339OrNil(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

// secondsSince derives whole seconds between now and t, clamped to >= 0 to
// absorb minor clock skew (a poll timestamp momentarily ahead of now).
// Returns nil for the zero instant (never polled).
func secondsSince(now, t time.Time) *int64 {
	if t.IsZero() {
		return nil
	}
	s := int64(now.Sub(t).Seconds())
	if s < 0 {
		s = 0
	}
	return &s
}
