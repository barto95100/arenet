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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// wantCSP is the exact CSP string every HTML response must carry. Pinned as a
// LITERAL (not banAppealCSP) so a silent change to the const rings a bell here.
const wantCSP = "default-src 'none'; style-src 'unsafe-inline'; " +
	"img-src 'self' data: https:; form-action 'self'; " +
	"base-uri 'none'; frame-ancestors 'none'"

// assertSecurityHeaders fails if any defence-in-depth header is missing/wrong.
func assertSecurityHeaders(t *testing.T, h http.Header, where string) {
	t.Helper()
	if got := h.Get("Content-Security-Policy"); got != wantCSP {
		t.Errorf("%s: CSP = %q\n          want %q", where, got, wantCSP)
	}
	if got := h.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("%s: X-Frame-Options = %q; want DENY", where, got)
	}
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("%s: X-Content-Type-Options = %q; want nosniff", where, got)
	}
	if got := h.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("%s: Referrer-Policy = %q; want no-referrer", where, got)
	}
}

// TestG_security_headers_builtin_form — GET of the built-in form carries every
// header.
func TestG_security_headers_builtin_form(t *testing.T) {
	h, _ := setupHandler(t, stubResolver{})
	assertSecurityHeaders(t, doGET(t, h).Header(), "GET built-in form")
}

// TestG_security_headers_custom_form — GET of a custom form template carries
// every header too (same writeHTML chokepoint).
func TestG_security_headers_custom_form(t *testing.T) {
	h, _ := setupHandler(t, stubResolver{})
	installTemplate(t, BanAppealTemplate{FormHTML: customTemplate})
	assertSecurityHeaders(t, doGET(t, h).Header(), "GET custom form")
}

// TestG_security_headers_builtin_confirmation — the post-submit confirmation
// (built-in) carries every header.
func TestG_security_headers_builtin_confirmation(t *testing.T) {
	h, store := setupHandler(t, stubResolver{scenario: "s", found: true})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"hi"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("confirmation status = %d; want 200", rec.Code)
	}
	assertSecurityHeaders(t, rec.Header(), "POST built-in confirmation")
}

// TestG_security_headers_custom_confirmation — a custom confirmation template
// carries every header.
func TestG_security_headers_custom_confirmation(t *testing.T) {
	h, store := setupHandler(t, stubResolver{scenario: "s", found: true})
	installTemplate(t, BanAppealTemplate{
		ConfirmHTML: `<!doctype html><html><head><title>ok</title></head>` +
			`<body><h1>Thanks {arenet.request.host}</h1></body></html>`,
	})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"hi"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("confirmation status = %d; want 200", rec.Code)
	}
	assertSecurityHeaders(t, rec.Header(), "POST custom confirmation")
}

// TestG_security_headers_error_path — a neutral error page (here: method not
// allowed) still carries every header.
func TestG_security_headers_error_path(t *testing.T) {
	h, _ := setupHandler(t, stubResolver{})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, MountPath, nil)
	if err := h.ServeHTTP(rec, req, nextNoop); err != nil {
		t.Fatalf("DELETE ServeHTTP: %v", err)
	}
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d; want 405", rec.Code)
	}
	assertSecurityHeaders(t, rec.Header(), "neutral error page")
}

// TestG_security_headers_resolve_page — the SIBLING resolve handler shares
// writeHTML, so the operator-facing approve/reject page is hardened too
// (option (a): one chokepoint covers both public _arenet handlers).
func TestG_security_headers_resolve_page(t *testing.T) {
	rh, store, _, _, appeal := setupResolve(t)
	rec := getResolve(t, rh, tokenFor(t, store, appeal, ActionApprove))
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve confirm status = %d; want 200", rec.Code)
	}
	assertSecurityHeaders(t, rec.Header(), "resolve confirm page")
}

// TestG_security_headers_allow_style_and_https_logo — the resources the CSP is
// meant to permit (an inline <style> block and an external https logo) still
// survive the sanitizer AND ship with the headers. If the sanitizer ever
// dropped them the operator's documented example pages would break; this guard
// is the tripwire. (CSP is browser-enforced; this proves server-side parity —
// the markup the browser must be allowed to load is actually emitted.)
func TestG_security_headers_allow_style_and_https_logo(t *testing.T) {
	h, _ := setupHandler(t, stubResolver{})
	tpl := `<!doctype html><html lang="en"><head><title>Appeal</title>` +
		`<style>body{backdrop-filter:blur(2px)} @keyframes x{to{opacity:1}}</style></head><body>` +
		`<img src="https://www.hacf.fr/content/images/logo.png" alt="logo">` +
		`<form method="post" action="{arenet.ban-appeal.action_url}">` +
		`<input name="answer" type="text"><input type="hidden" name="challenge" value="{arenet.ban-appeal.captcha_token}">` +
		`<textarea name="message"></textarea>` +
		`<p>{arenet.ban-appeal.captcha_question}</p><button type="submit">Go</button></form></body></html>`
	installTemplate(t, BanAppealTemplate{FormHTML: tpl})
	rec := doGET(t, h)
	body := rec.Body.String()
	assertSecurityHeaders(t, rec.Header(), "custom form with style+logo")
	if !strings.Contains(body, "backdrop-filter:blur(2px)") || !strings.Contains(body, "@keyframes") {
		t.Errorf("inline <style> effects did not survive sanitize (CSP style-src would be moot):\n%s", body)
	}
	if !strings.Contains(body, `src="https://www.hacf.fr/content/images/logo.png"`) {
		t.Errorf("external https logo did not survive sanitize (CSP img-src https: would be moot):\n%s", body)
	}
}
