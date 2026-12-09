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
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const testIP = "203.0.113.50"

var reChallenge = regexp.MustCompile(`name="challenge" value="([^"]+)"`)

// stubResolver is a BanResolver returning a fixed scenario. err models a
// degraded lookup (store closed / DB error): banned is then meaningless and
// the handler must fail OPEN (persist), never treat the IP as not-banned.
type stubResolver struct {
	scenario string
	found    bool
	err      error
}

func (s stubResolver) ResolveScenario(context.Context, string) (string, bool, error) {
	return s.scenario, s.found, s.err
}

var nextNoop = caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })

// setupHandler installs fresh seams on a temp store and returns the handler
// + store. Limiters are reset to defaults.
func setupHandler(t *testing.T, resolver BanResolver) (*Handler, *Store) {
	t.Helper()
	store := openTemp(t)
	SetGlobalStore(store)
	SetGlobalClientIPFn(func(*http.Request) string { return testIP })
	SetGlobalBanResolver(resolver)
	SetGlobalTemplateProvider(nil)
	getLimiter = newSlidingLimiter(getMaxPerWindow, rateWindow)
	postLimiter = newSlidingLimiter(postMaxPerWindow, rateWindow)
	t.Cleanup(func() {
		SetGlobalStore(nil)
		SetGlobalBanResolver(nil)
		SetGlobalClientIPFn(nil)
		SetGlobalTemplateProvider(nil)
		getLimiter = newSlidingLimiter(getMaxPerWindow, rateWindow)
		postLimiter = newSlidingLimiter(postMaxPerWindow, rateWindow)
	})
	return &Handler{}, store
}

func doGET(t *testing.T, h *Handler) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, MountPath, nil)
	if err := h.ServeHTTP(rec, req, nextNoop); err != nil {
		t.Fatalf("GET ServeHTTP: %v", err)
	}
	return rec
}

// solve does a GET, extracts the challenge token, and computes the correct
// answer by verifying the token with the store (in-package test access).
func solve(t *testing.T, h *Handler, store *Store) (token string, answer string) {
	t.Helper()
	body := doGET(t, h).Body.String()
	m := reChallenge.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no challenge token in form body:\n%s", body)
	}
	token = m[1]
	claims, ok := store.Verify(token)
	if !ok {
		t.Fatalf("GET challenge token does not verify")
	}
	a, _ := strconv.Atoi(claims["a"])
	b, _ := strconv.Atoi(claims["b"])
	return token, strconv.Itoa(a + b)
}

func doPOST(t *testing.T, h *Handler, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, MountPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := h.ServeHTTP(rec, req, nextNoop); err != nil {
		t.Fatalf("POST ServeHTTP: %v", err)
	}
	return rec
}

func countAppeals(t *testing.T, store *Store) int {
	t.Helper()
	got, err := store.List(context.Background(), ListFilter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return len(got)
}

// TestG_get_renders_form_fresh_challenge — GET returns 200 HTML with a
// signed challenge; two GETs produce different tokens.
func TestG_get_renders_form_fresh_challenge(t *testing.T) {
	h, _ := setupHandler(t, stubResolver{})
	rec := doGET(t, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d; want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q; want text/html", ct)
	}
	t1 := reChallenge.FindStringSubmatch(rec.Body.String())
	t2 := reChallenge.FindStringSubmatch(doGET(t, h).Body.String())
	if t1 == nil || t2 == nil {
		t.Fatalf("missing challenge token")
	}
	if t1[1] == t2[1] {
		t.Errorf("two GETs returned the same challenge token; want fresh (salted) each time")
	}
}

// TestG_get_sets_no_store — the form must never be cached.
func TestG_get_sets_no_store(t *testing.T) {
	h, _ := setupHandler(t, stubResolver{})
	rec := doGET(t, h)
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q; want no-store", cc)
	}
	if p := rec.Header().Get("Pragma"); p != "no-cache" {
		t.Errorf("Pragma = %q; want no-cache", p)
	}
}

// TestG_post_valid_persists — a valid submission creates exactly one pending
// appeal, with the scenario resolved server-side and decision_id 0.
func TestG_post_valid_persists(t *testing.T) {
	h, store := setupHandler(t, stubResolver{scenario: "arenet/http-probing", found: true})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"please reconsider"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST status = %d; want 200", rec.Code)
	}
	appeals, _ := store.List(context.Background(), ListFilter{})
	if len(appeals) != 1 {
		t.Fatalf("appeals = %d; want 1", len(appeals))
	}
	a := appeals[0]
	if a.ClientIP != testIP {
		t.Errorf("client_ip = %q; want server-captured %q", a.ClientIP, testIP)
	}
	if a.DecisionID != 0 {
		t.Errorf("decision_id = %d; want 0 (anti-IDOR)", a.DecisionID)
	}
	if a.Scenario != "arenet/http-probing" {
		t.Errorf("scenario = %q; want the server-resolved one", a.Scenario)
	}
	if a.Status != StatusPending {
		t.Errorf("status = %q; want pending", a.Status)
	}
	if a.Message != "please reconsider" {
		t.Errorf("message = %q; want the submitted text", a.Message)
	}
}

// TestG_no_client_supplied_identifier — a forged decision_id/scenario/ip on
// ANY channel (form, query, cookie, header) is ignored; identity is
// server-derived only (anti-IDOR).
func TestG_no_client_supplied_identifier(t *testing.T) {
	h, store := setupHandler(t, stubResolver{scenario: "real-scenario", found: true})
	token, answer := solve(t, h, store)

	rec := httptest.NewRecorder()
	body := url.Values{
		"challenge":   {token},
		"answer":      {answer},
		"message":     {"hi"},
		"decision_id": {"999"},
		"scenario":    {"attacker-controlled"},
		"ip":          {"9.9.9.9"},
	}.Encode()
	req := httptest.NewRequest(http.MethodPost, MountPath+"?decision_id=888&ip=8.8.8.8", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Decision-Id", "777")
	req.Header.Set("X-Forwarded-For", "6.6.6.6")
	req.AddCookie(&http.Cookie{Name: "decision_id", Value: "666"})
	if err := h.ServeHTTP(rec, req, nextNoop); err != nil {
		t.Fatalf("POST: %v", err)
	}
	appeals, _ := store.List(context.Background(), ListFilter{})
	if len(appeals) != 1 {
		t.Fatalf("appeals = %d; want 1", len(appeals))
	}
	a := appeals[0]
	if a.DecisionID != 0 {
		t.Errorf("decision_id = %d; forged client value leaked in (want 0)", a.DecisionID)
	}
	if a.Scenario != "real-scenario" {
		t.Errorf("scenario = %q; forged client value leaked in (want server-resolved)", a.Scenario)
	}
	if a.ClientIP != testIP {
		t.Errorf("client_ip = %q; forged client value leaked in (want server-captured %q)", a.ClientIP, testIP)
	}
}

// TestG_post_rejects_bad_captcha — wrong answer → no appeal persisted.
func TestG_post_rejects_bad_captcha(t *testing.T) {
	h, store := setupHandler(t, stubResolver{})
	token, answer := solve(t, h, store)
	wrong := answer + "9" // guaranteed != the real sum
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {wrong}, "message": {"x"}})
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d; want a neutral 200 (non-oracular)", rec.Code)
	}
	if n := countAppeals(t, store); n != 0 {
		t.Errorf("appeals = %d; want 0 (bad captcha must not persist)", n)
	}
}

// TestG_post_rejects_tampered_or_expired_challenge — a forged or stale token
// is refused and nothing persists.
func TestG_post_rejects_tampered_or_expired_challenge(t *testing.T) {
	h, store := setupHandler(t, stubResolver{})
	token, answer := solve(t, h, store)
	tampered := token[:len(token)-1] + flipLast(token)
	doPOST(t, h, url.Values{"challenge": {tampered}, "answer": {answer}, "message": {"x"}})
	if n := countAppeals(t, store); n != 0 {
		t.Errorf("appeals = %d; want 0 (tampered token)", n)
	}
	// Empty / garbage token.
	doPOST(t, h, url.Values{"challenge": {"garbage"}, "answer": {answer}, "message": {"x"}})
	if n := countAppeals(t, store); n != 0 {
		t.Errorf("appeals = %d; want 0 (garbage token)", n)
	}
}

func flipLast(s string) string {
	last := s[len(s)-1]
	if last == 'A' {
		return "B"
	}
	return "A"
}

// TestG_post_body_cap — a body over the cap is rejected before persist.
func TestG_post_body_cap(t *testing.T) {
	h, store := setupHandler(t, stubResolver{})
	token, answer := solve(t, h, store)
	huge := strings.Repeat("x", 4096) // > 2 KiB
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {huge}})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d; want 400 (body cap)", rec.Code)
	}
	if n := countAppeals(t, store); n != 0 {
		t.Errorf("appeals = %d; want 0 (over-cap body must not persist)", n)
	}
}

// TestG_message_plain_text_capped — control chars are rejected; an overlong
// (but under body-cap) message is truncated at maxMessageChars.
func TestG_message_plain_text_capped(t *testing.T) {
	// Control char → rejected, no persist. (Banned stub so persistence is
	// gated only by the message check, not the #404 ban gate.)
	h, store := setupHandler(t, stubResolver{found: true})
	token, answer := solve(t, h, store)
	doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"bad\x00nul"}})
	if n := countAppeals(t, store); n != 0 {
		t.Errorf("appeals = %d; want 0 (control char rejected)", n)
	}

	// Overlong plain message → truncated at maxMessageChars.
	h2, store2 := setupHandler(t, stubResolver{found: true})
	token2, answer2 := solve(t, h2, store2)
	long := strings.Repeat("a", maxMessageChars+200) // 700 ASCII bytes < 2 KiB
	doPOST(t, h2, url.Values{"challenge": {token2}, "answer": {answer2}, "message": {long}})
	appeals, _ := store2.List(context.Background(), ListFilter{})
	if len(appeals) != 1 {
		t.Fatalf("appeals = %d; want 1", len(appeals))
	}
	if n := len([]rune(appeals[0].Message)); n != maxMessageChars {
		t.Errorf("stored message = %d runes; want capped at %d", n, maxMessageChars)
	}
}

// TestG_rate_limit_per_ip — over-budget submissions from one IP are refused
// with 429 and do not persist; GET minting is also limited.
func TestG_rate_limit_per_ip(t *testing.T) {
	h, store := setupHandler(t, stubResolver{found: true})
	// Shrink budgets for the test.
	postLimiter = newSlidingLimiter(2, rateWindow)
	getLimiter = newSlidingLimiter(100, rateWindow)

	persisted := 0
	for i := 0; i < 5; i++ {
		token, answer := solve(t, h, store)
		rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"x"}})
		if rec.Code == http.StatusOK {
			persisted++
		} else if rec.Code != http.StatusTooManyRequests {
			t.Errorf("unexpected status %d", rec.Code)
		}
	}
	if persisted != 2 {
		t.Errorf("persisted %d; want exactly the 2 within the per-IP POST budget", persisted)
	}
	if n := countAppeals(t, store); n != 2 {
		t.Errorf("appeals = %d; want 2", n)
	}

	// GET limiter: tighten and prove it 429s.
	getLimiter = newSlidingLimiter(1, rateWindow)
	if doGET(t, h).Code != http.StatusOK {
		t.Errorf("first GET should be 200")
	}
	if code := doGET(t, h).Code; code != http.StatusTooManyRequests {
		t.Errorf("second GET over budget = %d; want 429", code)
	}
}

// TestG_no_ban_neutral_200 — the GET form renders the full appeal form with a
// neutral 200 even when the client IP is not banned: serveForm does NO ban
// lookup, so the page is never an oracle for ban status. (The POST side — a
// not-banned submission must NOT persist — is owned by
// TestG_post_rejects_silently_when_not_banned so the two mechanisms stay
// one-test-each, #404.)
func TestG_no_ban_neutral_200(t *testing.T) {
	h, _ := setupHandler(t, stubResolver{found: false})
	rec := doGET(t, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET with no ban should be a neutral 200; got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `name="challenge"`) || !strings.Contains(body, "Submit appeal") {
		t.Errorf("GET with no ban must render the full form (no degraded/oracle page); body:\n%s", body)
	}
}

// TestG_post_rejects_silently_when_not_banned — a VALID submission (CAPTCHA
// solved) from an IP the resolver AUTHORITATIVELY reports as not banned
// (banned=false, err=nil) is answered with the same neutral 200 as a real
// success but NOTHING is persisted. This is the #404 fix: no more empty-
// scenario appeals polluting the admin history from non-banned IPs.
func TestG_post_rejects_silently_when_not_banned(t *testing.T) {
	h, store := setupHandler(t, stubResolver{found: false})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"let me in"}})
	if rec.Code != http.StatusOK {
		t.Errorf("not-banned POST status = %d; want neutral 200", rec.Code)
	}
	if n := countAppeals(t, store); n != 0 {
		t.Errorf("not-banned POST persisted %d appeal(s); want 0 (#404)", n)
	}
}

// TestG_not_banned_response_is_indistinguishable — the response to a rejected
// (not-banned) submission must be byte-for-byte and header-for-header
// identical to a real banned success, or the handler leaks ban status as an
// oracle (status, body length, Content-Type, cache headers, Set-Cookie). THE
// critical anti-oracle guard: a 2-byte Content-Length difference or a missing
// cookie is enough to make the whole #404 fix pointless as a privacy measure.
func TestG_not_banned_response_is_indistinguishable(t *testing.T) {
	hb, sb := setupHandler(t, stubResolver{scenario: "arenet/http-probing", found: true})
	tb, ab := solve(t, hb, sb)
	banned := doPOST(t, hb, url.Values{"challenge": {tb}, "answer": {ab}, "message": {"x"}})

	hn, sn := setupHandler(t, stubResolver{found: false})
	tn, an := solve(t, hn, sn)
	notBanned := doPOST(t, hn, url.Values{"challenge": {tn}, "answer": {an}, "message": {"x"}})

	if banned.Code != notBanned.Code {
		t.Errorf("status oracle: banned=%d not-banned=%d", banned.Code, notBanned.Code)
	}
	if b, n := banned.Body.String(), notBanned.Body.String(); b != n {
		t.Errorf("body oracle: banned and not-banned bodies differ\nbanned:\n%s\nnot-banned:\n%s", b, n)
	}
	if bh, nh := banned.Result().Header, notBanned.Result().Header; !reflect.DeepEqual(bh, nh) {
		t.Errorf("header oracle: headers differ\nbanned=%v\nnot-banned=%v", bh, nh)
	}
}

// TestG_persists_when_lookup_errors — fail-OPEN: when the ban lookup itself
// fails (degraded metrics DB), the handler must still persist the appeal with
// an empty scenario, NOT treat the IP as not-banned. Otherwise a transient DB
// error would silently swallow a genuinely-banned user's appeal behind a fake
// "received" page — an indirect DoS on the appeal channel.
func TestG_persists_when_lookup_errors(t *testing.T) {
	h, store := setupHandler(t, stubResolver{err: errors.New("db closed")})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"x"}})
	if rec.Code != http.StatusOK {
		t.Errorf("lookup-error POST status = %d; want fail-open 200", rec.Code)
	}
	got, _ := store.List(context.Background(), ListFilter{})
	if len(got) != 1 {
		t.Fatalf("lookup-error persisted %d appeal(s); want 1 (fail-open)", len(got))
	}
	if got[0].Scenario != "" {
		t.Errorf("fail-open scenario = %q; want empty", got[0].Scenario)
	}
}

// TestG_nil_resolver_still_persists — with NO resolver installed (degraded
// wiring / early boot) the handler cannot determine ban status, so it fails
// open and persists, exactly as before #404. Guards against accidentally
// treating "no resolver" as "not banned".
func TestG_nil_resolver_still_persists(t *testing.T) {
	h, store := setupHandler(t, nil)
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"x"}})
	if rec.Code != http.StatusOK {
		t.Errorf("nil-resolver POST status = %d; want 200", rec.Code)
	}
	if n := countAppeals(t, store); n != 1 {
		t.Errorf("nil-resolver persisted %d; want 1 (unchanged fail-open)", n)
	}
}

// TestG_store_absent_503 — a nil store seam yields a neutral 503, never a panic.
func TestG_store_absent_503(t *testing.T) {
	SetGlobalStore(nil)
	SetGlobalClientIPFn(func(*http.Request) string { return testIP })
	t.Cleanup(func() { SetGlobalClientIPFn(nil) })
	h := &Handler{}
	rec := doGET(t, h)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET with nil store = %d; want 503", rec.Code)
	}
}
