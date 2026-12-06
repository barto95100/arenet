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

	"github.com/barto95100/arenet/internal/accessdenied"
	"github.com/barto95100/arenet/internal/observability"
)

// accessDeniedBanLookup adapts *observability.Store to the
// accessdenied.ActiveBanLookup seam (#362). It bridges the two packages
// so observability keeps no dependency on accessdenied — mirror of the
// automation / sink adapters in this directory.
//
// Fail-safe by construction: a nil store (degraded metrics DB) or any
// lookup error maps to "no active ban", so the access-denied page never
// fires on a degraded install and the client gets the classic 403.
type accessDeniedBanLookup struct {
	store *observability.Store
}

// ActiveBanForIP implements accessdenied.ActiveBanLookup over the local
// decision_event store. No LAPI round-trip (#362 D3).
func (a accessDeniedBanLookup) ActiveBanForIP(ctx context.Context, ip string) (accessdenied.BanInfo, bool) {
	if a.store == nil {
		return accessdenied.BanInfo{}, false
	}
	ban, found, err := a.store.ActiveBanForIP(ctx, ip)
	if err != nil || !found {
		return accessdenied.BanInfo{}, false
	}
	return accessdenied.BanInfo{
		Scenario:  ban.Scenario,
		Ts:        ban.Ts,
		ExpiresAt: ban.ExpiresAt,
	}, true
}

// Interface guard.
var _ accessdenied.ActiveBanLookup = accessDeniedBanLookup{}
