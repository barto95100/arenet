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

// Package securityheaders is the single source of truth for the HTML
// defence-in-depth response headers Arenet posts on self-rendered pages: the
// ban-appeal pages (served in-process by internal/banappeal) and the ban 403
// error pages served by Caddy (internal/caddymgr static_response +
// internal/accessdenied handler). Keeping the values here means the ban-appeal
// CSP and the error-page CSP cannot silently diverge.
//
// Two CSP policies are offered:
//
//   - CSPStrict — the policy the ban-appeal pages use. No external scripts,
//     styles or fonts; inline <style> only. Applied to BUILT-IN pages, whose
//     markup is controlled and provably inline-only.
//
//   - CSPRelaxed — for OPERATOR-CUSTOM page bodies, which the error-page
//     sanitizer already permits to pull external stylesheets, web fonts and
//     images (the operator is a trusted admin). It still blocks scripts,
//     plugins and <base> via `default-src 'none'` (no script-src, no
//     'unsafe-eval') and blocks framing via frame-ancestors 'none'.
//
// Neither policy contains a `script-src` directive or `'unsafe-eval'`: script
// execution is denied by `default-src 'none'` in both, and nothing re-enables
// it. This invariant is pinned by the package tests.
package securityheaders

import "net/http"

const (
	// CSPStrict is the Content-Security-Policy for built-in (Arenet-authored)
	// HTML pages. Identical to the ban-appeal policy.
	CSPStrict = "default-src 'none'; style-src 'unsafe-inline'; " +
		"img-src 'self' data: https:; form-action 'self'; " +
		"base-uri 'none'; frame-ancestors 'none'"

	// CSPRelaxed is the Content-Security-Policy for operator-custom HTML page
	// bodies. It additionally permits external stylesheets (style-src https:),
	// web fonts (font-src https: data:) and keeps the same image policy. It
	// still has no script-src and no 'unsafe-eval', so scripts and plugins stay
	// blocked by default-src 'none', and frame-ancestors 'none' blocks framing.
	CSPRelaxed = "default-src 'none'; style-src 'unsafe-inline' https:; " +
		"font-src https: data:; img-src 'self' data: https:; " +
		"base-uri 'none'; frame-ancestors 'none'"

	// FrameOptions, ContentTypeOptions and Referrer are the request-independent
	// hardening headers, identical on every self-rendered page regardless of
	// built-in vs custom.
	FrameOptions       = "DENY"
	ContentTypeOptions = "nosniff"
	Referrer           = "no-referrer"
)

// Header names, centralised so the Go (http.Header) and Caddy (JSON map)
// emitters cannot drift on spelling.
const (
	HeaderCSP                = "Content-Security-Policy"
	HeaderFrameOptions       = "X-Frame-Options"
	HeaderContentTypeOptions = "X-Content-Type-Options"
	HeaderReferrer           = "Referrer-Policy"
)

// Apply sets the four hardening headers on an http.Header, with the given CSP
// (pass CSPStrict or CSPRelaxed). Used by the in-process Go handlers
// (ban-appeal, access-denied). Must be called before WriteHeader.
func Apply(h http.Header, csp string) {
	h.Set(HeaderCSP, csp)
	h.Set(HeaderFrameOptions, FrameOptions)
	h.Set(HeaderContentTypeOptions, ContentTypeOptions)
	h.Set(HeaderReferrer, Referrer)
}

// CaddyHeaders returns the four hardening headers as a Caddy `headers` map
// (header name → value list), with the given CSP. The caller merges any other
// headers it needs (e.g. Content-Type) into the same static_response headers
// field. Values are single-element slices, matching Caddy's http.Header shape.
func CaddyHeaders(csp string) map[string]any {
	return map[string]any{
		HeaderCSP:                []string{csp},
		HeaderFrameOptions:       []string{FrameOptions},
		HeaderContentTypeOptions: []string{ContentTypeOptions},
		HeaderReferrer:           []string{Referrer},
	}
}
