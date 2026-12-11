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

package accessdenied

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/barto95100/arenet/internal/securityheaders"
)

// fakeLookup is the injected ActiveBanLookup. It records how many times
// it was consulted and with which IP — the instrument for
// G_no_lapi_roundtrip_per_request (the handler must read this seam and
// nothing else).
type fakeLookup struct {
	ban    BanInfo
	found  bool
	calls  int
	lastIP string
}

func (f *fakeLookup) ActiveBanForIP(_ context.Context, ip string) (BanInfo, bool) {
	f.calls++
	f.lastIP = ip
	return f.ban, f.found
}

// newReq builds a request carrying a fresh caddy.Replacer (as a real
// Caddy request would) so static placeholder expansion can be asserted.
func newReq(remoteAddr string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://example.test/secret", nil)
	r.RemoteAddr = remoteAddr
	repl := caddy.NewReplacer()
	ctx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, repl)
	return r.WithContext(ctx)
}

// recNext is a next-handler that records whether it ran.
func recNext(called *bool) caddyhttp.HandlerFunc {
	return func(_ http.ResponseWriter, _ *http.Request) error {
		*called = true
		return nil
	}
}

// installLookup wires a lookup for the test and clears it afterwards.
func installLookup(t *testing.T, l ActiveBanLookup) {
	t.Helper()
	SetGlobalActiveBanLookup(l)
	t.Cleanup(func() { SetGlobalActiveBanLookup(nil) })
}

func TestG_access_denied_triggers_on_crowdsec_ban(t *testing.T) {
	fl := &fakeLookup{found: true, ban: BanInfo{
		Scenario:  "arenet/waf-rce",
		ExpiresAt: time.Now().Add(time.Hour),
	}}
	installLookup(t, fl)

	h := &Handler{Body: `<h1>Accès restreint</h1><p>s={arenet.ban.scenario}</p><p>ip={arenet.ban.ip}</p>`}
	called := false
	rec := httptest.NewRecorder()
	if err := h.ServeHTTP(rec, newReq("203.0.113.7:51000"), recNext(&called)); err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}

	if called {
		t.Error("next handler ran; a matched ban must finalise the response (not fall through to the classic 403)")
	}
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d; want 403", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q; want text/html", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "s=arenet/waf-rce") {
		t.Errorf("rendered body missing the ban scenario; got:\n%s", body)
	}
	if !strings.Contains(body, "ip=203.0.113.7") {
		t.Errorf("rendered body missing the banned IP; got:\n%s", body)
	}
}

// TestG_access_denied_sets_security_headers — the ban 403 page posts the four
// hardening headers (#423), with the configured CSP (here relaxed), so a banned
// client is not served a less-hardened page than the sibling static_response.
func TestG_access_denied_sets_security_headers(t *testing.T) {
	fl := &fakeLookup{found: true, ban: BanInfo{Scenario: "x", ExpiresAt: time.Now().Add(time.Hour)}}
	installLookup(t, fl)

	h := &Handler{Body: `<h1>restricted</h1>`, CSP: securityheaders.CSPRelaxed}
	rec := httptest.NewRecorder()
	called := false
	if err := h.ServeHTTP(rec, newReq("203.0.113.7:51000"), recNext(&called)); err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	hd := rec.Header()
	if got := hd.Get(securityheaders.HeaderCSP); got != securityheaders.CSPRelaxed {
		t.Errorf("CSP = %q; want the configured relaxed policy", got)
	}
	if got := hd.Get(securityheaders.HeaderFrameOptions); got != securityheaders.FrameOptions {
		t.Errorf("X-Frame-Options = %q; want %q", got, securityheaders.FrameOptions)
	}
	if got := hd.Get(securityheaders.HeaderContentTypeOptions); got != securityheaders.ContentTypeOptions {
		t.Errorf("X-Content-Type-Options = %q; want %q", got, securityheaders.ContentTypeOptions)
	}
	if got := hd.Get(securityheaders.HeaderReferrer); got != securityheaders.Referrer {
		t.Errorf("Referrer-Policy = %q; want %q", got, securityheaders.Referrer)
	}
}

// TestG_access_denied_csp_defaults_strict — an empty CSP config falls back to
// the strict policy, so a legacy/hand-written config is never left unhardened.
func TestG_access_denied_csp_defaults_strict(t *testing.T) {
	fl := &fakeLookup{found: true, ban: BanInfo{Scenario: "x", ExpiresAt: time.Now().Add(time.Hour)}}
	installLookup(t, fl)

	h := &Handler{Body: `<h1>restricted</h1>`} // CSP unset
	rec := httptest.NewRecorder()
	called := false
	if err := h.ServeHTTP(rec, newReq("203.0.113.7:51000"), recNext(&called)); err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	if got := rec.Header().Get(securityheaders.HeaderCSP); got != securityheaders.CSPStrict {
		t.Errorf("CSP = %q; want strict fallback", got)
	}
}

func TestG_access_denied_falls_back_on_no_ban(t *testing.T) {
	fl := &fakeLookup{found: false}
	installLookup(t, fl)

	h := &Handler{Body: `<h1>Accès restreint</h1>`}
	called := false
	rec := httptest.NewRecorder()
	if err := h.ServeHTTP(rec, newReq("198.51.100.4:40000"), recNext(&called)); err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}

	if !called {
		t.Error("next handler did not run; an IP with no active ban must fall through to the classic 403")
	}
	if rec.Body.Len() != 0 {
		t.Errorf("handler wrote a body on the no-ban path; want pass-through, got:\n%s", rec.Body.String())
	}
}

func TestG_ban_placeholders_html_escaped(t *testing.T) {
	fl := &fakeLookup{found: true, ban: BanInfo{
		Scenario:  `<img src=x onerror=alert(1)>`,
		ExpiresAt: time.Now().Add(time.Hour),
	}}
	installLookup(t, fl)

	h := &Handler{Body: `<p>{arenet.ban.scenario}</p>`}
	called := false
	rec := httptest.NewRecorder()
	if err := h.ServeHTTP(rec, newReq("203.0.113.9:1234"), recNext(&called)); err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	body := rec.Body.String()
	if strings.Contains(body, "<img src=x") {
		t.Errorf("scenario rendered UNESCAPED (reflected XSS); got:\n%s", body)
	}
	if !strings.Contains(body, "&lt;img") {
		t.Errorf("scenario not HTML-escaped; got:\n%s", body)
	}
}

func TestG_ban_remaining_computed_from_expires(t *testing.T) {
	fixed := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	nowFunc = func() time.Time { return fixed }
	t.Cleanup(func() { nowFunc = time.Now })

	fl := &fakeLookup{found: true, ban: BanInfo{
		Scenario:  "arenet/http-probing",
		ExpiresAt: fixed.Add(23*time.Hour + 45*time.Minute),
	}}
	installLookup(t, fl)

	h := &Handler{Body: `<p>r={arenet.ban.remaining}</p>`}
	called := false
	rec := httptest.NewRecorder()
	if err := h.ServeHTTP(rec, newReq("203.0.113.11:2222"), recNext(&called)); err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	if body := rec.Body.String(); !strings.Contains(body, "r=23h 45min") {
		t.Errorf("remaining not computed from expires_at - now; want 23h 45min; got:\n%s", body)
	}
}

// G_contact_placeholders_optional (emit-level, #362 D5/D10): contact
// resolves at EMIT via ResolveContact — empty config strips the block,
// a configured value keeps it and substitutes the placeholder. (The
// html-escaping half of the guard lives in the caddymgr emit test,
// where SanitizeErrorPageBody runs on the resolved body.)
func TestResolveContact(t *testing.T) {
	body := `before<!--arenet:contact--><a href="{arenet.contact.form_url}">contactez-nous ({arenet.contact.email})</a><!--/arenet:contact-->after`

	t.Run("empty strips block", func(t *testing.T) {
		out := ResolveContact(body, "", "")
		if strings.Contains(out, "contactez-nous") {
			t.Errorf("contact block kept with empty config; want stripped; got:\n%s", out)
		}
		if !strings.Contains(out, "before") || !strings.Contains(out, "after") {
			t.Errorf("surrounding content lost; got:\n%s", out)
		}
		if strings.Contains(out, ContactMarkerOpen) || strings.Contains(out, ContactMarkerClose) {
			t.Errorf("markers left in output; got:\n%s", out)
		}
	})

	t.Run("set keeps block and substitutes", func(t *testing.T) {
		out := ResolveContact(body, "abuse@example.test", "https://appeal.example.test/x")
		if !strings.Contains(out, "contactez-nous") {
			t.Errorf("contact block stripped despite configured values; got:\n%s", out)
		}
		if !strings.Contains(out, "https://appeal.example.test/x") {
			t.Errorf("form_url not substituted; got:\n%s", out)
		}
		if !strings.Contains(out, "abuse@example.test") {
			t.Errorf("email not substituted; got:\n%s", out)
		}
		if strings.Contains(out, ContactMarkerOpen) || strings.Contains(out, ContactMarkerClose) {
			t.Errorf("markers left in output; got:\n%s", out)
		}
	})

	t.Run("only one value set still keeps block", func(t *testing.T) {
		out := ResolveContact(body, "", "https://appeal.example.test/x")
		if !strings.Contains(out, "https://appeal.example.test/x") {
			t.Errorf("form_url not substituted when only URL set; got:\n%s", out)
		}
	})
}

func TestG_no_lapi_roundtrip_per_request(t *testing.T) {
	// The client-IP seam feeds the lookup; the handler's ONLY data
	// source must be the injected lookup, consulted exactly once.
	SetGlobalClientIPFn(func(_ *http.Request) string { return "192.0.2.123" })
	t.Cleanup(func() { SetGlobalClientIPFn(nil) })

	fl := &fakeLookup{found: true, ban: BanInfo{
		Scenario:  "arenet/bruteforce",
		ExpiresAt: time.Now().Add(time.Hour),
	}}
	installLookup(t, fl)

	h := &Handler{Body: `<p>{arenet.ban.scenario}</p>`}
	called := false
	rec := httptest.NewRecorder()
	if err := h.ServeHTTP(rec, newReq("10.0.0.1:9999"), recNext(&called)); err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	if fl.calls != 1 {
		t.Errorf("ActiveBanForIP consulted %d times; want exactly 1 (no extra data path / no LAPI)", fl.calls)
	}
	if fl.lastIP != "192.0.2.123" {
		t.Errorf("lookup IP = %q; want the seam-resolved client IP 192.0.2.123", fl.lastIP)
	}
}

// --- pure helpers ---------------------------------------------------------

func TestHumanizeRemaining(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{23*time.Hour + 45*time.Minute, "23h 45min"},
		{45 * time.Minute, "45min"},
		{0, "0min"},
		{-5 * time.Minute, "0min"},
		{time.Hour, "1h 00min"},
	}
	for _, c := range cases {
		if got := humanizeRemaining(c.d); got != c.want {
			t.Errorf("humanizeRemaining(%v) = %q; want %q", c.d, got, c.want)
		}
	}
}

func TestStripContactBlock(t *testing.T) {
	in := "A" + ContactMarkerOpen + "MID" + ContactMarkerClose + "B"
	if got := stripContactBlock(in); got != "AB" {
		t.Errorf("stripContactBlock = %q; want %q", got, "AB")
	}
	noMarkers := "no markers here"
	if got := stripContactBlock(noMarkers); got != noMarkers {
		t.Errorf("stripContactBlock(no markers) = %q; want unchanged", got)
	}
}
