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

package main

import (
	"github.com/barto95100/arenet/internal/api"
	"github.com/barto95100/arenet/internal/crowdsec"
)

// crowdsecLivenessAdapter bridges the global StreamBouncer mirror Consumer
// to the API layer's StreamLivenessReader seam (#382), keeping
// internal/api free of an internal/crowdsec import. Reads the process-wide
// consumer lazily on each request, so wiring it is safe even when no LAPI
// key is configured: GetGlobalConsumer returns nil and the adapter reports
// the mirror as not running (ok=false → enabled:false at the wire).
type crowdsecLivenessAdapter struct{}

// Interface guard.
var _ api.StreamLivenessReader = crowdsecLivenessAdapter{}

// StreamLiveness returns the current liveness snapshot, or ok=false when
// the mirror consumer is not configured/running.
func (crowdsecLivenessAdapter) StreamLiveness() (api.StreamLivenessSnapshot, bool) {
	c := crowdsec.GetGlobalConsumer()
	if c == nil {
		return api.StreamLivenessSnapshot{}, false
	}
	s := c.LivenessSnapshot()
	return api.StreamLivenessSnapshot{
		LastStreamPollAt:    s.LastStreamPollAt,
		LastDecisionDeltaAt: s.LastDecisionDeltaAt,
		TotalDeltas:         s.TotalDeltas,
		TotalEmits:          s.TotalEmits,
		TotalTombstones:     s.TotalTombstones,
	}, true
}
