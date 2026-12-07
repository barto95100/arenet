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
	"context"

	"github.com/barto95100/arenet/internal/banappeal"
	"github.com/barto95100/arenet/internal/observability"
)

// banAppealScenarioResolver adapts *observability.Store to the
// banappeal.BanResolver seam (#363 P2). It resolves ONLY the display
// scenario for a client IP from the local decision_event mirror — no LAPI
// round-trip. It is used to capture context server-side at submit time; the
// authoritative identity key is always the server-captured client IP, never
// a client-supplied identifier (anti-IDOR). Mirror of accessDeniedBanLookup.
//
// Fail-safe: a nil store (degraded metrics DB) or any lookup error maps to
// "no scenario", so the appeal is still recorded with an empty scenario.
type banAppealScenarioResolver struct {
	store *observability.Store
}

// ResolveScenario implements banappeal.BanResolver.
func (a banAppealScenarioResolver) ResolveScenario(ctx context.Context, ip string) (string, bool) {
	if a.store == nil {
		return "", false
	}
	ban, found, err := a.store.ActiveBanForIP(ctx, ip)
	if err != nil || !found {
		return "", false
	}
	return ban.Scenario, true
}

// Interface guard.
var _ banappeal.BanResolver = banAppealScenarioResolver{}
