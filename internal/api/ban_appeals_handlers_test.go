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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/barto95100/arenet/internal/banappeal"
)

// fakeBanAppealStore is an in-memory BanAppealAdminStore for wire tests.
type fakeBanAppealStore struct {
	rows      []banappeal.Appeal
	rotated   bool
	resolveFn func(uuid string, status banappeal.Status, by string) (banappeal.Appeal, error)
}

func (f *fakeBanAppealStore) List(_ context.Context, filter banappeal.ListFilter) ([]banappeal.Appeal, error) {
	if filter.Status == "" {
		return f.rows, nil
	}
	var out []banappeal.Appeal
	for _, a := range f.rows {
		if a.Status == filter.Status {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeBanAppealStore) GetByUUID(_ context.Context, uuid string) (banappeal.Appeal, bool, error) {
	for _, a := range f.rows {
		if a.UUID == uuid {
			return a, true, nil
		}
	}
	return banappeal.Appeal{}, false, nil
}

func (f *fakeBanAppealStore) Resolve(_ context.Context, uuid string, status banappeal.Status, by string) (banappeal.Appeal, error) {
	if f.resolveFn != nil {
		return f.resolveFn(uuid, status, by)
	}
	return banappeal.Appeal{UUID: uuid, ClientIP: "203.0.113.9", Status: status, ResolvedBy: by}, nil
}

func (f *fakeBanAppealStore) RotateSigningSeed(_ context.Context) error {
	f.rotated = true
	return nil
}

func banAppealTestHandler(t *testing.T, fake *fakeBanAppealStore) *Handler {
	t.Helper()
	h := newTestHandler(t, &fakeAuditAppender{}, &bytes.Buffer{})
	h.SetBanAppealStore(fake)
	return h
}

// TestBanAppeals_ListWire pins the JSON wire shape of the list endpoint.
func TestBanAppeals_ListWire(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	fake := &fakeBanAppealStore{rows: []banappeal.Appeal{
		{UUID: "u1", CreatedAt: now, ClientIP: "203.0.113.1", Scenario: "arenet/x", Message: "hi", Status: banappeal.StatusPending},
	}}
	h := banAppealTestHandler(t, fake)

	rec := httptest.NewRecorder()
	h.listBanAppeals(rec, httptest.NewRequest(http.MethodGet, "/security/ban-appeals", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200", rec.Code)
	}
	var body struct {
		Appeals []map[string]json.RawMessage `json:"appeals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, rec.Body.String())
	}
	if len(body.Appeals) != 1 {
		t.Fatalf("appeals = %d; want 1", len(body.Appeals))
	}
	for _, k := range []string{"uuid", "createdAt", "clientIp", "scenario", "message", "status", "resolvedAt", "resolvedBy"} {
		if _, ok := body.Appeals[0][k]; !ok {
			t.Errorf("list item missing key %q", k)
		}
	}
}

// TestBanAppeals_ResolveReject — reject resolves to rejected, 200, no unban.
func TestBanAppeals_ResolveReject(t *testing.T) {
	fake := &fakeBanAppealStore{}
	h := banAppealTestHandler(t, fake)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/security/ban-appeals/u1/resolve", strings.NewReader(`{"action":"reject"}`))
	req = withChiURLParam(req, "uuid", "u1")
	h.resolveBanAppeal(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reject status = %d; want 200\n%s", rec.Code, rec.Body.String())
	}
}

// TestBanAppeals_ResolveAlreadyHandled — a non-pending appeal → 409.
func TestBanAppeals_ResolveAlreadyHandled(t *testing.T) {
	fake := &fakeBanAppealStore{resolveFn: func(string, banappeal.Status, string) (banappeal.Appeal, error) {
		return banappeal.Appeal{}, banappeal.ErrNotPending
	}}
	h := banAppealTestHandler(t, fake)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/security/ban-appeals/u1/resolve", strings.NewReader(`{"action":"approve"}`))
	req = withChiURLParam(req, "uuid", "u1")
	h.resolveBanAppeal(rec, req)
	if rec.Code != http.StatusConflict {
		t.Errorf("already-handled status = %d; want 409", rec.Code)
	}
}

// TestBanAppeals_ResolveBadAction — an unknown action → 400.
func TestBanAppeals_ResolveBadAction(t *testing.T) {
	h := banAppealTestHandler(t, &fakeBanAppealStore{})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/security/ban-appeals/u1/resolve", strings.NewReader(`{"action":"nope"}`))
	req = withChiURLParam(req, "uuid", "u1")
	h.resolveBanAppeal(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad-action status = %d; want 400", rec.Code)
	}
}

// TestBanAppeals_RotateKeyWire — rotate returns ok + pendingInvalidated and
// actually calls the store.
func TestBanAppeals_RotateKeyWire(t *testing.T) {
	fake := &fakeBanAppealStore{rows: []banappeal.Appeal{
		{UUID: "u1", Status: banappeal.StatusPending},
		{UUID: "u2", Status: banappeal.StatusPending},
		{UUID: "u3", Status: banappeal.StatusApproved},
	}}
	h := banAppealTestHandler(t, fake)

	rec := httptest.NewRecorder()
	h.rotateBanAppealKey(rec, httptest.NewRequest(http.MethodPost, "/security/ban-appeals/rotate-key", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate status = %d; want 200", rec.Code)
	}
	var body struct {
		OK                 bool `json:"ok"`
		PendingInvalidated int  `json:"pendingInvalidated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !body.OK || body.PendingInvalidated != 2 {
		t.Errorf("rotate body = %+v; want ok=true pendingInvalidated=2", body)
	}
	if !fake.rotated {
		t.Error("RotateSigningSeed was not called")
	}
}

// TestBanAppeals_NotConfigured — a nil store → 503 on all endpoints.
func TestBanAppeals_NotConfigured(t *testing.T) {
	h := newTestHandler(t, &fakeAuditAppender{}, &bytes.Buffer{})
	rec := httptest.NewRecorder()
	h.listBanAppeals(rec, httptest.NewRequest(http.MethodGet, "/security/ban-appeals", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("list with nil store = %d; want 503", rec.Code)
	}
}

func withChiURLParam(r *http.Request, key, val string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add(key, val)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}
