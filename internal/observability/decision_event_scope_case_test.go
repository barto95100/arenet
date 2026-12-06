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

package observability

import (
	"context"
	"testing"
	"time"
)

// These guards pin the v2.87.4 fix for the #362 Access-Denied dogfood
// bug: CrowdSec LAPI returns a decision's scope CAPITALISED ("Ip",
// "Range", "AS") while the mirror's lookups compare against a lowercase
// literal ("ip"). The access-denied handler's ActiveBanForIP lookup —
// and the decisions-list scope filter — therefore never matched a real
// LAPI-native ban, and the branded page fell back to the generic 403.
//
// Fix: normalise scope to lowercase at the single write choke point
// (InsertDecisionEventBatch), so decision_event.scope is always canonical.

// scopeByValue reads back the stored scope for an exact value match
// (value is case-stable, so it isolates the scope-casing assertion).
func scopeByValue(ctx context.Context, t *testing.T, s *Store, value string) string {
	t.Helper()
	rows, err := s.QueryDecisionEvents(ctx, DecisionEventFilter{Value: value, Limit: 10})
	if err != nil {
		t.Fatalf("QueryDecisionEvents(value=%q): %v", value, err)
	}
	if len(rows) == 0 {
		t.Fatalf("QueryDecisionEvents(value=%q): no rows", value)
	}
	return rows[0].Scope
}

// TestInsertDecisionEventBatch_NormalizesScopeToLower pins the invariant:
// a LAPI-native capitalised scope is stored lowercase. RED before the fix
// (scope stored verbatim as "Ip").
func TestInsertDecisionEventBatch_NormalizesScopeToLower(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	now := time.Now()
	cases := []struct {
		uuid, value, rawScope, want string
	}{
		{"u-ip", "203.0.113.11", "Ip", "ip"},
		{"u-range", "203.0.113.0/24", "Range", "range"},
		{"u-as", "AS13335", "AS", "as"},
	}
	rows := make([]DecisionEvent, 0, len(cases))
	for _, c := range cases {
		rows = append(rows, DecisionEvent{
			UUID: c.uuid, Ts: now, Scope: c.rawScope, Value: c.value,
			Type: "ban", Scenario: "arenet/x", ExpiresAt: now.Add(time.Hour), DurationSeconds: 3600,
		})
	}
	if err := s.InsertDecisionEventBatch(ctx, rows); err != nil {
		t.Fatalf("InsertDecisionEventBatch: %v", err)
	}
	for _, c := range cases {
		if got := scopeByValue(ctx, t, s, c.value); got != c.want {
			t.Errorf("scope for %q = %q; want canonical lowercase %q (LAPI sent %q)", c.value, got, c.want, c.rawScope)
		}
	}
}

// TestActiveBanForIP_FindsLapiNativeCapitalizedScope is the user-facing
// guard: an active ban stored with the LAPI-native capitalised scope
// ("Ip") is detected by the access-denied lookup. RED before the fix
// (activeBanForIPSQL matches scope='ip', never 'Ip' → found=false →
// generic 403 instead of the branded "Accès restreint" page).
func TestActiveBanForIP_FindsLapiNativeCapitalizedScope(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	now := time.Now()
	if err := s.InsertDecisionEventBatch(ctx, []DecisionEvent{
		{UUID: "u-native", Ts: now.Add(-time.Minute), Scope: "Ip", Value: "92.184.144.212",
			Type: "ban", Scenario: "dogfood-362-4g", ExpiresAt: now.Add(10 * time.Minute), DurationSeconds: 600},
	}); err != nil {
		t.Fatalf("InsertDecisionEventBatch: %v", err)
	}

	ban, found, err := s.ActiveBanForIP(ctx, "92.184.144.212")
	if err != nil {
		t.Fatalf("ActiveBanForIP: %v", err)
	}
	if !found {
		t.Fatal("found=false for an active LAPI-native ('Ip') ban; the branded Access-Denied page would not be served")
	}
	if ban.Scenario != "dogfood-362-4g" {
		t.Errorf("scenario = %q; want %q", ban.Scenario, "dogfood-362-4g")
	}
}

// TestInsertDecisionEventBatch_ConflictHealsScope covers the prod-bascule
// self-heal: a legacy row already stored capitalised (written before the
// fix) is corrected to lowercase when the same decision UUID is re-fetched
// (every boot does a full LAPI fetch). RED before the fix (ON CONFLICT did
// not touch scope → the legacy 'Ip' row stayed 'Ip').
func TestInsertDecisionEventBatch_ConflictHealsScope(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	now := time.Now()
	// Simulate a pre-fix legacy row: write capitalised scope via raw SQL,
	// bypassing InsertDecisionEventBatch's normalisation.
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO decision_event (uuid, ts, scope, value, type, scenario, expires_at, duration_seconds)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"u-legacy", now.Add(-time.Hour).UTC().Unix(), "Ip", "198.51.100.5",
		"ban", "arenet/legacy", now.Add(time.Hour).UTC().Unix(), 7200,
	); err != nil {
		t.Fatalf("raw legacy insert: %v", err)
	}
	if got := scopeByValue(ctx, t, s, "198.51.100.5"); got != "Ip" {
		t.Fatalf("legacy row scope = %q; want the pre-fix capitalised 'Ip' (test setup wrong)", got)
	}

	// Re-fetch of the same decision UUID (boot full-fetch) through the
	// normalised write path must heal the stored scope.
	if err := s.InsertDecisionEventBatch(ctx, []DecisionEvent{
		{UUID: "u-legacy", Ts: now, Scope: "Ip", Value: "198.51.100.5",
			Type: "ban", Scenario: "arenet/legacy", ExpiresAt: now.Add(2 * time.Hour), DurationSeconds: 7200},
	}); err != nil {
		t.Fatalf("re-fetch InsertDecisionEventBatch: %v", err)
	}
	if got := scopeByValue(ctx, t, s, "198.51.100.5"); got != "ip" {
		t.Errorf("scope after re-fetch = %q; want healed lowercase 'ip'", got)
	}
}
