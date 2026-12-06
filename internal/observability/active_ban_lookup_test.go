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
	"strings"
	"testing"
	"time"
)

func seedBans(ctx context.Context, t *testing.T, s *Store, now time.Time) {
	t.Helper()
	rows := []DecisionEvent{
		// Active IP ban for the target — the one we want back.
		{UUID: "u-active", Ts: now.Add(-10 * time.Minute), Scope: "ip", Value: "203.0.113.7",
			Type: "ban", Scenario: "arenet/http-probing", ExpiresAt: now.Add(2 * time.Hour), DurationSeconds: 7200},
		// Older active ban for the same IP — must lose to the more recent one.
		{UUID: "u-older", Ts: now.Add(-3 * time.Hour), Scope: "ip", Value: "203.0.113.7",
			Type: "ban", Scenario: "arenet/old", ExpiresAt: now.Add(time.Hour), DurationSeconds: 3600},
		// Expired ban for the target — excluded by expires_at > now.
		{UUID: "u-expired", Ts: now.Add(-5 * time.Hour), Scope: "ip", Value: "203.0.113.7",
			Type: "ban", Scenario: "arenet/expired", ExpiresAt: now.Add(-time.Minute), DurationSeconds: 60},
		// Active captcha (not a ban) for the target — excluded by type.
		{UUID: "u-captcha", Ts: now, Scope: "ip", Value: "203.0.113.7",
			Type: "captcha", Scenario: "arenet/captcha", ExpiresAt: now.Add(time.Hour), DurationSeconds: 3600},
		// Active ban on a range scope for the target value — excluded by scope.
		{UUID: "u-range", Ts: now, Scope: "range", Value: "203.0.113.7",
			Type: "ban", Scenario: "arenet/range", ExpiresAt: now.Add(time.Hour), DurationSeconds: 3600},
		// Active ban for a different IP — excluded by value.
		{UUID: "u-other", Ts: now, Scope: "ip", Value: "198.51.100.9",
			Type: "ban", Scenario: "arenet/other", ExpiresAt: now.Add(time.Hour), DurationSeconds: 3600},
	}
	if err := s.InsertDecisionEventBatch(ctx, rows); err != nil {
		t.Fatalf("seed InsertDecisionEventBatch: %v", err)
	}
}

func TestActiveBanForIP_ReturnsMostRecentActive(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	seedBans(ctx, t, s, time.Now())

	ban, found, err := s.ActiveBanForIP(ctx, "203.0.113.7")
	if err != nil {
		t.Fatalf("ActiveBanForIP: %v", err)
	}
	if !found {
		t.Fatal("found=false; want the active IP ban")
	}
	if ban.Scenario != "arenet/http-probing" {
		t.Errorf("scenario = %q; want the most-recent active ban arenet/http-probing (not older/expired/captcha/range/other)", ban.Scenario)
	}
}

func TestActiveBanForIP_NoActiveBan(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	now := time.Now()
	// Only an expired ban for this IP.
	if err := s.InsertDecisionEventBatch(ctx, []DecisionEvent{
		{UUID: "u-exp", Ts: now.Add(-2 * time.Hour), Scope: "ip", Value: "203.0.113.50",
			Type: "ban", Scenario: "arenet/x", ExpiresAt: now.Add(-time.Minute), DurationSeconds: 60},
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}

	if _, found, err := s.ActiveBanForIP(ctx, "203.0.113.50"); err != nil || found {
		t.Errorf("found=%v err=%v; want found=false (ban expired), no error", found, err)
	}
	if _, found, _ := s.ActiveBanForIP(ctx, "203.0.113.99"); found {
		t.Error("found=true for an IP with no decision at all; want false")
	}
}

// TestActiveBanForIP_UsesValueTsIndex is G_ban_lookup_perf: the lookup
// the handler runs on every 403 must resolve via the (value, ts) index,
// never a full table scan.
func TestActiveBanForIP_UsesValueTsIndex(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	seedBans(ctx, t, s, time.Now())

	rows, err := s.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+activeBanForIPSQL, "203.0.113.7", time.Now().UTC().Unix())
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		plan.WriteString(detail)
		plan.WriteString("\n")
	}
	got := plan.String()
	if !strings.Contains(got, "idx_decision_event_value_ts") {
		t.Errorf("active-ban lookup does not use the (value, ts) index; plan:\n%s", got)
	}
	if strings.Contains(got, "SCAN decision_event") {
		t.Errorf("active-ban lookup does a full table SCAN; plan:\n%s", got)
	}
}
