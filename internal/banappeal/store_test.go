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

package banappeal

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/barto95100/arenet/internal/allowlist"
)

// withClock swaps the package clock seam for a test and restores it.
func withClock(t *testing.T, at time.Time) {
	t.Helper()
	prev := nowFunc
	nowFunc = func() time.Time { return at.UTC() }
	t.Cleanup(func() { nowFunc = prev })
}

func openTemp(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "security.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// G_open_creates_schema — both the appeals table and the signing
// singleton exist after Open.
func TestG_open_creates_schema(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	for _, tbl := range []string{"ban_appeals", "ban_appeal_signing"} {
		var name string
		err := s.db.QueryRowContext(ctx,
			`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&name)
		if err != nil || name != tbl {
			t.Errorf("table %q missing after Open (name=%q err=%v)", tbl, name, err)
		}
	}
}

// G_create_roundtrip — Create then GetByUUID returns identical fields;
// the UUID is a valid v4 and unique across calls.
func TestG_create_roundtrip(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	in := NewAppeal{ClientIP: "203.0.113.7", DecisionID: 42, Scenario: "arenet/http-probing", Message: "please"}
	a, err := s.Create(ctx, in)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := uuid.Parse(a.UUID); err != nil {
		t.Errorf("appeal_uuid %q is not a valid UUID: %v", a.UUID, err)
	}
	if a.Status != StatusPending {
		t.Errorf("status = %q; want pending", a.Status)
	}
	got, found, err := s.GetByUUID(ctx, a.UUID)
	if err != nil || !found {
		t.Fatalf("GetByUUID found=%v err=%v", found, err)
	}
	if got.ClientIP != in.ClientIP || got.DecisionID != in.DecisionID ||
		got.Scenario != in.Scenario || got.Message != in.Message {
		t.Errorf("roundtrip mismatch: got %+v want %+v", got, in)
	}
	b, err := s.Create(ctx, in)
	if err != nil {
		t.Fatalf("Create 2: %v", err)
	}
	if b.UUID == a.UUID {
		t.Error("two appeals share a UUID; want unique")
	}
}

// G_message_capped — an over-long message is truncated to MaxMessageLen
// runes on write.
func TestG_message_capped(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	long := strings.Repeat("é", MaxMessageLen+500) // multibyte, must not split
	a, err := s.Create(ctx, NewAppeal{Message: long})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, _, err := s.GetByUUID(ctx, a.UUID)
	if err != nil {
		t.Fatalf("GetByUUID: %v", err)
	}
	if n := len([]rune(got.Message)); n != MaxMessageLen {
		t.Errorf("stored message = %d runes; want capped at %d", n, MaxMessageLen)
	}
}

// G_resolve_single_use — pending→approved once; a second Resolve returns
// ErrNotPending and does NOT change the stored status. Unknown UUID →
// ErrNotFound. This is the D2 anti-replay invariant.
func TestG_resolve_single_use(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	a, err := s.Create(ctx, NewAppeal{ClientIP: "203.0.113.9", DecisionID: 7})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := s.Resolve(ctx, a.UUID, StatusApproved, "signed-link"); err != nil {
		t.Fatalf("first Resolve: %v", err)
	}
	// Second resolution (replay) must be refused and leave status untouched.
	if _, err := s.Resolve(ctx, a.UUID, StatusRejected, "signed-link"); err != ErrNotPending {
		t.Errorf("replay Resolve err = %v; want ErrNotPending", err)
	}
	got, _, _ := s.GetByUUID(ctx, a.UUID)
	if got.Status != StatusApproved {
		t.Errorf("status after replay = %q; want still approved", got.Status)
	}
	if got.ResolvedAt == nil || got.ResolvedBy != "signed-link" {
		t.Errorf("resolution not stamped: resolvedAt=%v by=%q", got.ResolvedAt, got.ResolvedBy)
	}
	if _, err := s.Resolve(ctx, "00000000-0000-0000-0000-000000000000", StatusApproved, "x"); err != ErrNotFound {
		t.Errorf("Resolve unknown uuid err = %v; want ErrNotFound", err)
	}
}

// G_list_recent_first — List returns most-recent-first and honours the
// limit cap / status filter.
func TestG_list_recent_first(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	var uuids []string
	for i := 0; i < 3; i++ {
		withClock(t, base.Add(time.Duration(i)*time.Minute))
		a, err := s.Create(ctx, NewAppeal{ClientIP: "203.0.113.1"})
		if err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
		uuids = append(uuids, a.UUID)
	}
	got, err := s.List(ctx, ListFilter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("List len = %d; want 3", len(got))
	}
	// Newest first = the last created.
	if got[0].UUID != uuids[2] || got[2].UUID != uuids[0] {
		t.Errorf("List order wrong: got[0]=%s got[2]=%s want newest=%s oldest=%s",
			got[0].UUID, got[2].UUID, uuids[2], uuids[0])
	}
	if pend, err := s.List(ctx, ListFilter{Status: StatusPending}); err != nil || len(pend) != 3 {
		t.Errorf("status filter pending: len=%d err=%v; want 3", len(pend), err)
	}
	if appr, err := s.List(ctx, ListFilter{Status: StatusApproved}); err != nil || len(appr) != 0 {
		t.Errorf("status filter approved: len=%d err=%v; want 0", len(appr), err)
	}
}

// G_count_since — CountSince counts only appeals at/after the cutoff.
func TestG_count_since(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		withClock(t, base.Add(time.Duration(i)*time.Minute))
		if _, err := s.Create(ctx, NewAppeal{ClientIP: "203.0.113.1"}); err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
	}
	// Appeals at base, +1m, +2m, +3m. Cutoff at +2m → 2 (the +2m and +3m).
	if n, err := s.CountSince(ctx, base.Add(2*time.Minute)); err != nil || n != 2 {
		t.Errorf("CountSince(+2m) = %d (err %v); want 2", n, err)
	}
	if n, _ := s.CountSince(ctx, base.Add(-time.Hour)); n != 4 {
		t.Errorf("CountSince(past) = %d; want 4 (all)", n)
	}
	if n, _ := s.CountSince(ctx, base.Add(time.Hour)); n != 0 {
		t.Errorf("CountSince(future) = %d; want 0", n)
	}
}

// G_allowlist_coexists — the ban-appeal store and the allowlist store run
// on the SAME security.db file without stepping on each other (non-
// regression: Phase 1 adds tables to an existing file).
func TestG_allowlist_coexists(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "security.db")

	al, err := allowlist.Open(ctx, path)
	if err != nil {
		t.Fatalf("allowlist.Open: %v", err)
	}
	defer al.Close()
	if _, err := al.Create(ctx, allowlist.Input{Name: "trusted", Entries: []allowlist.Entry{{CIDR: "10.0.0.0/8"}}}); err != nil {
		t.Fatalf("allowlist.Create: %v", err)
	}

	ba, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("banappeal.Open on shared file: %v", err)
	}
	defer ba.Close()
	if _, err := ba.Create(ctx, NewAppeal{ClientIP: "203.0.113.5"}); err != nil {
		t.Fatalf("banappeal.Create on shared file: %v", err)
	}

	// Both stores still read their own data.
	lists, err := al.List(ctx)
	if err != nil || len(lists) != 1 {
		t.Errorf("allowlist.List after banappeal writes: len=%d err=%v; want 1", len(lists), err)
	}
	appeals, err := ba.List(ctx, ListFilter{})
	if err != nil || len(appeals) != 1 {
		t.Errorf("banappeal.List: len=%d err=%v; want 1", len(appeals), err)
	}
}
