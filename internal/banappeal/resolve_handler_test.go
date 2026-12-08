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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fakeUnbanner records the IP it was asked to unban.
type fakeUnbanner struct {
	called  bool
	gotIP   string
	deleted int
	err     error
}

func (f *fakeUnbanner) UnbanIP(_ context.Context, ip string) (int, error) {
	f.called = true
	f.gotIP = ip
	return f.deleted, f.err
}

// fakeAuditSink captures the resolve audit events.
type fakeAuditSink struct{ events []ResolveAudit }

func (s *fakeAuditSink) RecordResolve(_ context.Context, ev ResolveAudit) {
	s.events = append(s.events, ev)
}

// setupResolve installs seams on a temp store with one pending appeal, and
// returns the handler, store, unbanner and the appeal.
func setupResolve(t *testing.T) (*ResolveHandler, *Store, *fakeUnbanner, *fakeAuditSink, Appeal) {
	t.Helper()
	store := openTemp(t)
	SetGlobalStore(store)
	SetGlobalClientIPFn(func(*http.Request) string { return testIP })
	ub := &fakeUnbanner{deleted: 2}
	SetGlobalUnbanner(ub)
	sink := &fakeAuditSink{}
	SetGlobalAuditSink(sink)
	resolveLimiter = newSlidingLimiter(100, rateWindow)
	t.Cleanup(func() {
		SetGlobalStore(nil)
		SetGlobalUnbanner(nil)
		SetGlobalAuditSink(nil)
		SetGlobalClientIPFn(nil)
		resolveLimiter = newSlidingLimiter(postMaxPerWindow, rateWindow)
	})
	appeal, err := store.Create(context.Background(), NewAppeal{ClientIP: "198.51.100.23", Scenario: "arenet/x"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return &ResolveHandler{}, store, ub, sink, appeal
}

// tokenFor mints a resolve token for an appeal + action via the store signer.
func tokenFor(t *testing.T, store *Store, appeal Appeal, action string) string {
	t.Helper()
	tok, err := store.Sign(map[string]string{
		claimAppealUUID: appeal.UUID,
		claimAction:     action,
		claimTargetIP:   appeal.ClientIP,
		claimIssuedAt:   "0",
	}, resolveTokenTTL)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return tok
}

func getResolve(t *testing.T, h *ResolveHandler, token string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, MountPathResolve+"?token="+url.QueryEscape(token), nil)
	if err := h.ServeHTTP(rec, req, nextNoop); err != nil {
		t.Fatalf("GET: %v", err)
	}
	return rec
}

func postResolve(t *testing.T, h *ResolveHandler, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, MountPathResolve, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := h.ServeHTTP(rec, req, nextNoop); err != nil {
		t.Fatalf("POST: %v", err)
	}
	return rec
}

// G_get_does_not_mutate — a GET with a valid token NEVER resolves the appeal
// or unbans (defuses email/scanner prefetch). THE headline security guard.
func TestG_get_does_not_mutate(t *testing.T) {
	h, store, ub, _, appeal := setupResolve(t)
	tok := tokenFor(t, store, appeal, ActionApprove)
	rec := getResolve(t, h, tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d; want 200 confirmation", rec.Code)
	}
	got, _, _ := store.GetByUUID(context.Background(), appeal.UUID)
	if got.Status != StatusPending {
		t.Errorf("GET mutated the appeal to %q; must stay pending", got.Status)
	}
	if ub.called {
		t.Error("GET triggered an unban; must never mutate")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("GET response not no-store")
	}
}

// G_confirmation_page_shows_action_and_target_ip — the GET page names the
// action and the target IP from the verified token.
func TestG_confirmation_page_shows_action_and_target_ip(t *testing.T) {
	h, store, _, _, appeal := setupResolve(t)
	body := getResolve(t, h, tokenFor(t, store, appeal, ActionApprove)).Body.String()
	if !strings.Contains(body, "approve") || !strings.Contains(body, appeal.ClientIP) {
		t.Errorf("confirmation page missing action/target IP; body:\n%s", body)
	}
}

// G_post_approve_unbans_stored_ip — POST approve resolves + unbans the
// SERVER-STORED IP.
func TestG_post_approve_unbans_stored_ip(t *testing.T) {
	h, store, ub, _, appeal := setupResolve(t)
	tok := tokenFor(t, store, appeal, ActionApprove)
	rec := postResolve(t, h, url.Values{"token": {tok}})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST status = %d; want 200", rec.Code)
	}
	got, _, _ := store.GetByUUID(context.Background(), appeal.UUID)
	if got.Status != StatusApproved {
		t.Errorf("status = %q; want approved", got.Status)
	}
	if !ub.called || ub.gotIP != appeal.ClientIP {
		t.Errorf("UnbanIP called=%v ip=%q; want true with stored ip %q", ub.called, ub.gotIP, appeal.ClientIP)
	}
}

// G_post_reject_no_unban — POST reject resolves to rejected and never unbans.
func TestG_post_reject_no_unban(t *testing.T) {
	h, store, ub, _, appeal := setupResolve(t)
	tok := tokenFor(t, store, appeal, ActionReject)
	postResolve(t, h, url.Values{"token": {tok}})
	got, _, _ := store.GetByUUID(context.Background(), appeal.UUID)
	if got.Status != StatusRejected {
		t.Errorf("status = %q; want rejected", got.Status)
	}
	if ub.called {
		t.Error("reject triggered an unban; must not")
	}
}

// G_post_second_time_returns_error — single-use via store.Resolve: a replay
// does not unban again.
func TestG_post_second_time_returns_error(t *testing.T) {
	h, store, ub, _, appeal := setupResolve(t)
	tok := tokenFor(t, store, appeal, ActionApprove)
	postResolve(t, h, url.Values{"token": {tok}}) // first: approves + unbans
	ub.called = false
	rec := postResolve(t, h, url.Values{"token": {tok}}) // replay
	if rec.Code != http.StatusOK {
		t.Errorf("replay status = %d; want neutral 200", rec.Code)
	}
	if ub.called {
		t.Error("replay triggered a SECOND unban; single-use violated")
	}
}

// G_expired_token_rejected_before_store_resolve — an expired token is refused
// and never resolves/unbans.
func TestG_expired_token_rejected_before_store_resolve(t *testing.T) {
	h, store, ub, _, appeal := setupResolve(t)
	// Mint with the clock in the past so it is already expired now.
	prev := nowFunc
	past := time.Now().Add(-8 * 24 * time.Hour)
	nowFunc = func() time.Time { return past }
	tok := tokenFor(t, store, appeal, ActionApprove)
	nowFunc = prev // back to now → token is expired

	rec := postResolve(t, h, url.Values{"token": {tok}})
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d; want neutral 200", rec.Code)
	}
	got, _, _ := store.GetByUUID(context.Background(), appeal.UUID)
	if got.Status != StatusPending {
		t.Error("expired token still resolved the appeal")
	}
	if ub.called {
		t.Error("expired token still triggered an unban")
	}
}

// G_token_action_not_from_url — the action comes from the verified token,
// never a URL/body field: a reject token + a body action=approve still rejects.
func TestG_token_action_not_from_url(t *testing.T) {
	h, store, ub, _, appeal := setupResolve(t)
	tok := tokenFor(t, store, appeal, ActionReject)
	postResolve(t, h, url.Values{"token": {tok}, "action": {"approve"}})
	got, _, _ := store.GetByUUID(context.Background(), appeal.UUID)
	if got.Status != StatusRejected {
		t.Errorf("status = %q; a body action=approve overrode the reject token", got.Status)
	}
	if ub.called {
		t.Error("body action=approve triggered an unban on a reject token")
	}
}

// G_token_target_ip_bound — a token whose target_ip does NOT match the stored
// appeal IP is refused; the unban never runs with a mismatched IP.
func TestG_token_target_ip_bound(t *testing.T) {
	h, store, ub, _, appeal := setupResolve(t)
	// Forge a token with a different target IP (as if an attacker tried to
	// bind the action to another IP).
	forged, _ := store.Sign(map[string]string{
		claimAppealUUID: appeal.UUID,
		claimAction:     ActionApprove,
		claimTargetIP:   "9.9.9.9",
		claimIssuedAt:   "0",
	}, resolveTokenTTL)
	rec := postResolve(t, h, url.Values{"token": {forged}})
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d; want neutral 200", rec.Code)
	}
	got, _, _ := store.GetByUUID(context.Background(), appeal.UUID)
	if got.Status != StatusPending {
		t.Error("IP-mismatched token still resolved the appeal")
	}
	if ub.called {
		t.Error("IP-mismatched token triggered an unban")
	}
}

// G_resolve_garbage_token_neutral — a forged/garbage token is refused,
// no mutation, no panic.
func TestG_resolve_garbage_token_neutral(t *testing.T) {
	h, store, ub, _, appeal := setupResolve(t)
	postResolve(t, h, url.Values{"token": {"garbage"}})
	if ub.called {
		t.Error("garbage token triggered an unban")
	}
	got, _, _ := store.GetByUUID(context.Background(), appeal.UUID)
	if got.Status != StatusPending {
		t.Error("garbage token mutated the appeal")
	}
}

// G_resolve_audited — a resolve decision records a full audit entry: action,
// appeal id, target IP, a non-empty token fingerprint, and the unban count.
func TestG_resolve_audited(t *testing.T) {
	h, store, _, sink, appeal := setupResolve(t)
	postResolve(t, h, url.Values{"token": {tokenFor(t, store, appeal, ActionApprove)}})
	if len(sink.events) == 0 {
		t.Fatal("no audit event recorded for the resolve decision")
	}
	ev := sink.events[len(sink.events)-1]
	if ev.Action != ActionApprove || ev.AppealUUID != appeal.UUID || ev.TargetIP != appeal.ClientIP {
		t.Errorf("audit event = %+v; want approve / %s / %s", ev, appeal.UUID, appeal.ClientIP)
	}
	if len(ev.TokenFingerprint) != 8 {
		t.Errorf("token fingerprint = %q; want 8 hex chars (never the clear token)", ev.TokenFingerprint)
	}
	if ev.UnbanDeleted != 2 {
		t.Errorf("audit UnbanDeleted = %d; want 2", ev.UnbanDeleted)
	}
}

// G_unban_failure_503_stays_approved — when the LAPI unban fails after a
// successful approve: status stays approved (Q1 option A), the response is a
// clear 503 (Q3), and the audit records the unban error.
func TestG_unban_failure_503_stays_approved(t *testing.T) {
	h, store, ub, sink, appeal := setupResolve(t)
	ub.err = errTest("lapi down")
	rec := postResolve(t, h, url.Values{"token": {tokenFor(t, store, appeal, ActionApprove)}})
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d; want 503 on unban failure", rec.Code)
	}
	got, _, _ := store.GetByUUID(context.Background(), appeal.UUID)
	if got.Status != StatusApproved {
		t.Errorf("status = %q; want approved (option A: keep approved, retry from admin UI)", got.Status)
	}
	if len(sink.events) == 0 || sink.events[len(sink.events)-1].UnbanError == "" {
		t.Error("audit did not record the unban error")
	}
}

// G_links_signed_match_resolve_handler — an approve_url minted by LinkBuilder
// (the link the alerting template renders, #405) is accepted end-to-end by the
// resolve handler: same seed, same claim keys, same TTL. Proves the email
// button actually resolves + unbans, not merely that a token verifies in
// isolation. Bites if LinkBuilder and the handler ever diverge on claims.
func TestG_links_signed_match_resolve_handler(t *testing.T) {
	h, store, ub, _, appeal := setupResolve(t)
	lb := NewLinkBuilder(store, "https://admin.example.fr")
	approve, _, ok := lb.ResolveLinks(appeal.UUID, appeal.ClientIP)
	if !ok {
		t.Fatal("ResolveLinks ok=false with a public URL set")
	}
	u, err := url.Parse(approve)
	if err != nil {
		t.Fatalf("parse approve_url: %v", err)
	}
	rec := postResolve(t, h, url.Values{"token": {u.Query().Get("token")}})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST of a LinkBuilder token = %d; want 200", rec.Code)
	}
	got, _, _ := store.GetByUUID(context.Background(), appeal.UUID)
	if got.Status != StatusApproved {
		t.Errorf("LinkBuilder approve_url not accepted by /resolve: status %q", got.Status)
	}
	if !ub.called || ub.gotIP != appeal.ClientIP {
		t.Errorf("unban not triggered by LinkBuilder token: called=%v ip=%q", ub.called, ub.gotIP)
	}
}

type errTest string

func (e errTest) Error() string { return string(e) }
