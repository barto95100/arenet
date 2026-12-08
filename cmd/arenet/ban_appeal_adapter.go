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
	"fmt"
	"time"

	"github.com/barto95100/arenet/internal/alerting"
	"github.com/barto95100/arenet/internal/api"
	"github.com/barto95100/arenet/internal/banappeal"
	"github.com/barto95100/arenet/internal/observability"
)

// banAppealAuditSink bridges banappeal's AuditSink seam (#363 P3b) to the
// api handler's audit recorder, so the signed-link resolve handler (a
// data-plane Caddy module) records a full audit entry without importing
// internal/api or the audit store.
type banAppealAuditSink struct {
	h *api.Handler
}

func (a banAppealAuditSink) RecordResolve(ctx context.Context, ev banappeal.ResolveAudit) {
	if a.h == nil {
		return
	}
	a.h.RecordBanAppealResolveAudit(ctx, ev.Action, ev.AppealUUID, ev.TargetIP,
		ev.TokenFingerprint, ev.UnbanDeleted, ev.UnbanError)
}

var _ banappeal.AuditSink = banAppealAuditSink{}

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

// ResolveScenario implements banappeal.BanResolver. It forwards the lookup
// error so the handler can distinguish an authoritative "not banned"
// (banned=false, err=nil → drop the submission, #404) from a degraded lookup
// (err != nil → fail open and persist). A nil store is a degraded lookup, not
// a "not banned" verdict.
func (a banAppealScenarioResolver) ResolveScenario(ctx context.Context, ip string) (string, bool, error) {
	if a.store == nil {
		return "", false, fmt.Errorf("ban-appeal: scenario resolver store unavailable")
	}
	ban, found, err := a.store.ActiveBanForIP(ctx, ip)
	if err != nil {
		return "", false, err
	}
	if !found {
		return "", false, nil
	}
	return ban.Scenario, true, nil
}

// Interface guard.
var _ banappeal.BanResolver = banAppealScenarioResolver{}

// banAppealAlertReader adapts *banappeal.Store to the alerting package's
// BanAppealReader seam (#363 P3a/P3b): the ban_appeal count-over-window
// source + the per-appeal link enrichment. It maps banappeal.Appeal rows to
// the alerting.PendingAppeal shape so alerting keeps no dependency on the
// banappeal package. A nil store is handled by the caller (the source is
// only registered when the store is available).
type banAppealAlertReader struct {
	store *banappeal.Store
}

func (a banAppealAlertReader) CountSince(ctx context.Context, since time.Time) (int, error) {
	return a.store.CountSince(ctx, since)
}

func (a banAppealAlertReader) ListPendingSince(ctx context.Context, since time.Time, limit int) ([]alerting.PendingAppeal, error) {
	rows, err := a.store.List(ctx, banappeal.ListFilter{
		Status:       banappeal.StatusPending,
		CreatedSince: since,
		Limit:        limit,
	})
	if err != nil {
		return nil, err
	}
	out := make([]alerting.PendingAppeal, 0, len(rows))
	for _, r := range rows {
		out = append(out, alerting.PendingAppeal{UUID: r.UUID, ClientIP: r.ClientIP, Scenario: r.Scenario})
	}
	return out, nil
}

// Interface guard.
var _ alerting.BanAppealReader = banAppealAlertReader{}
