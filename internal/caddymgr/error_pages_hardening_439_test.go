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

package caddymgr

import (
	"fmt"
	"testing"

	"github.com/barto95100/arenet/internal/securityheaders"
	"github.com/barto95100/arenet/internal/storage"
)

// #439 — extend the #423 ban-403 hardening to every other built-in error page,
// the generic fallback, the unknown-host catch-all 404 and the maintenance 503.
// Option A: X-Frame-Options DENY uniform, F5 (maintenance) not embeddable.
//
// These tests assert on the EMITTED static_response headers map. Every expected
// value comes from securityheaders.CaddyHeaders(wantCSP) — no header string is
// hard-coded here (operator requirement #4), so a drift in the package values
// cannot pass unnoticed.

// assertSecurityHeaders checks that `headers` carries exactly the four
// securityheaders values for wantCSP AND preserves the HTML Content-Type.
// Extra headers (e.g. Retry-After on the maintenance 503) are allowed: the
// caller checks those separately so this helper stays reusable.
func assertSecurityHeaders(t *testing.T, headers map[string]any, wantCSP, where string) {
	t.Helper()
	for name, wv := range securityheaders.CaddyHeaders(wantCSP) {
		wantSlice, _ := wv.([]string)
		gotSlice, ok := headers[name].([]string)
		if !ok {
			t.Errorf("%s: header %q missing or wrong type: %v", where, name, headers[name])
			continue
		}
		if len(gotSlice) != len(wantSlice) || len(gotSlice) == 0 || gotSlice[0] != wantSlice[0] {
			t.Errorf("%s: header %q = %v; want %v", where, name, gotSlice, wantSlice)
		}
	}
	if ct, ok := headers["Content-Type"].([]string); !ok || len(ct) == 0 || ct[0] != "text/html; charset=utf-8" {
		t.Errorf("%s: Content-Type not preserved: %v", where, headers["Content-Type"])
	}
}

// findErrorRouteForCode returns the per-code error route for the given status.
func findErrorRouteForCode(t *testing.T, routes []httpRoute, code int) httpRoute {
	t.Helper()
	want := fmt.Sprintf("{http.error.status_code} == %d", code)
	for _, r := range routes {
		if len(r.Match) == 1 && r.Match[0].Expression == want {
			return r
		}
	}
	t.Fatalf("no error route emitted for code %d", code)
	return httpRoute{}
}

// findGenericFallbackRoute returns the host-only catch-all error route (the one
// with no status Expression) emitted last by buildErrorRoutesForRoute.
func findGenericFallbackRoute(t *testing.T, routes []httpRoute) httpRoute {
	t.Helper()
	for _, r := range routes {
		if len(r.Match) == 1 && r.Match[0].Expression == "" && len(r.Match[0].Host) > 0 {
			return r
		}
	}
	t.Fatalf("no generic fallback error route emitted")
	return httpRoute{}
}

// TestBuildErrorRoutes_AllBuiltinCodesUseStrictCSP — every built-in per-code
// error page (401/403/404/429/500/502/503/504) carries the strict CSP and the
// three fixed hardening headers, with its HTML Content-Type preserved.
func TestBuildErrorRoutes_AllBuiltinCodesUseStrictCSP(t *testing.T) {
	route := storage.Route{ID: "r1", Host: "example.com"}
	got := buildErrorRoutesForRoute(route, nil, "", "", nil)

	for _, code := range storage.SupportedErrorStatusCodes {
		r := findErrorRouteForCode(t, got, code)
		static := handlerByName(t, r, "static_response")
		headers, _ := static["headers"].(map[string]any)
		assertSecurityHeaders(t, headers, securityheaders.CSPStrict,
			fmt.Sprintf("built-in %d static_response", code))
	}
}

// TestBuildErrorRoutes_CustomNon403UsesRelaxedCSP — an operator-custom body on a
// non-403 code (502 here) pulls the relaxed CSP for THAT code only; a sibling
// built-in code on the same route stays strict (per-code decision).
func TestBuildErrorRoutes_CustomNon403UsesRelaxedCSP(t *testing.T) {
	route := storage.Route{
		ID:                 "r1",
		Host:               "example.com",
		ErrorPageOverrides: map[int]string{502: `<html><body>custom 502</body></html>`},
	}
	got := buildErrorRoutesForRoute(route, nil, "", "", nil)

	r502 := findErrorRouteForCode(t, got, 502)
	h502, _ := handlerByName(t, r502, "static_response")["headers"].(map[string]any)
	assertSecurityHeaders(t, h502, securityheaders.CSPRelaxed, "custom 502 static_response")

	r404 := findErrorRouteForCode(t, got, 404)
	h404, _ := handlerByName(t, r404, "static_response")["headers"].(map[string]any)
	assertSecurityHeaders(t, h404, securityheaders.CSPStrict, "built-in 404 static_response (sibling)")
}

// TestBuildErrorRoutes_GenericFallbackUsesStrictCSP — the host-only generic
// fallback always serves the built-in body, so it is always strict (F3).
func TestBuildErrorRoutes_GenericFallbackUsesStrictCSP(t *testing.T) {
	route := storage.Route{ID: "r1", Host: "example.com"}
	got := buildErrorRoutesForRoute(route, nil, "", "", nil)

	fallback := findGenericFallbackRoute(t, got)
	headers, _ := handlerByName(t, fallback, "static_response")["headers"].(map[string]any)
	assertSecurityHeaders(t, headers, securityheaders.CSPStrict, "generic fallback static_response")
}

// TestBuildErrorRoutes_Upstream503UsesStrictCSP — the 503 served through the
// errors chain (upstream unavailable, F1) is a DISTINCT emitter from the
// maintenance 503 (F5) and has its own custom criterion. Built-in → strict,
// operator-custom 503 page → relaxed. (Operator requirement #2.)
func TestBuildErrorRoutes_Upstream503UsesStrictCSP(t *testing.T) {
	builtin := buildErrorRoutesForRoute(storage.Route{ID: "r1", Host: "example.com"}, nil, "", "", nil)
	h := handlerByName(t, findErrorRouteForCode(t, builtin, 503), "static_response")["headers"].(map[string]any)
	assertSecurityHeaders(t, h, securityheaders.CSPStrict, "upstream 503 built-in static_response")

	custom := buildErrorRoutesForRoute(storage.Route{
		ID: "r1", Host: "example.com",
		ErrorPageOverrides: map[int]string{503: `<html><body>custom 503</body></html>`},
	}, nil, "", "", nil)
	hc := handlerByName(t, findErrorRouteForCode(t, custom, 503), "static_response")["headers"].(map[string]any)
	assertSecurityHeaders(t, hc, securityheaders.CSPRelaxed, "upstream 503 custom static_response")
}

// TestBuildErrorRoutes_429PreservesContentTypeWithHardening — the 429 throttle
// page keeps its HTML Content-Type alongside the four hardening headers.
// (Operator requirement #3 — no existing header is dropped.)
func TestBuildErrorRoutes_429PreservesContentTypeWithHardening(t *testing.T) {
	route := storage.Route{ID: "r1", Host: "example.com"}
	got := buildErrorRoutesForRoute(route, nil, "", "", nil)
	headers, _ := handlerByName(t, findErrorRouteForCode(t, got, 429), "static_response")["headers"].(map[string]any)
	assertSecurityHeaders(t, headers, securityheaders.CSPStrict, "429 static_response")
}

// TestCatchAllRoute_BuiltinUsesStrictCSP — the unknown-host 404 catch-all (F4),
// which bypasses the errors chain, carries the strict CSP for the built-in body.
func TestCatchAllRoute_BuiltinUsesStrictCSP(t *testing.T) {
	r := catchAllRoute(nil, false)
	headers, _ := handlerByName(t, r, "static_response")["headers"].(map[string]any)
	assertSecurityHeaders(t, headers, securityheaders.CSPStrict, "catch-all 404 static_response")
}

// TestCatchAllRoute_CustomUsesRelaxedCSP — a catch-all-default template body
// pulls the relaxed CSP.
func TestCatchAllRoute_CustomUsesRelaxedCSP(t *testing.T) {
	templates := map[string]storage.ErrorPageTemplate{
		"c": {ID: "c", Name: "c", IsCatchallDefault: true,
			Pages: map[int]string{404: "<html><body>CUSTOM CATCHALL</body></html>"}},
	}
	r := catchAllRoute(templates, false)
	headers, _ := handlerByName(t, r, "static_response")["headers"].(map[string]any)
	assertSecurityHeaders(t, headers, securityheaders.CSPRelaxed, "custom catch-all 404 static_response")
}

// TestMaintenance503_BuiltinStrictPreservesRetryAfter — the maintenance 503
// (F5) is non-embeddable (DENY) with the strict CSP for the built-in page, and
// the Retry-After header is preserved alongside the four hardening headers.
// (Operator requirements #2 dedicated 503 criterion + #3 Retry-After kept.)
func TestMaintenance503_BuiltinStrictPreservesRetryAfter(t *testing.T) {
	route := storage.Route{
		ID: "r1", Host: "example.com",
		MaintenanceConfig: &storage.MaintenanceConfig{RetryAfterSeconds: 300},
	}
	w := openMaintenanceWindow(route, map[string]any{"handler": "metrics"}, "", "", 0, 0)
	if w == nil {
		t.Fatal("maintenance window should open for a route with MaintenanceConfig")
	}
	resp := buildMaintenance503Route(w)
	headers, _ := handlerByName(t, resp, "static_response")["headers"].(map[string]any)
	assertSecurityHeaders(t, headers, securityheaders.CSPStrict, "maintenance 503 static_response")
	if ra, ok := headers["Retry-After"].([]string); !ok || len(ra) == 0 || ra[0] != "300" {
		t.Errorf("maintenance 503: Retry-After not preserved: %v", headers["Retry-After"])
	}
}

// TestMaintenance503_CustomUsesRelaxedCSP — an operator-custom global
// maintenance page pulls the relaxed CSP.
func TestMaintenance503_CustomUsesRelaxedCSP(t *testing.T) {
	route := storage.Route{
		ID: "r1", Host: "example.com",
		MaintenanceConfig: &storage.MaintenanceConfig{RetryAfterSeconds: 0},
	}
	w := openMaintenanceWindow(route, map[string]any{"handler": "metrics"},
		"<html><body>custom maintenance</body></html>", "", 0, 0)
	if w == nil {
		t.Fatal("maintenance window should open")
	}
	resp := buildMaintenance503Route(w)
	headers, _ := handlerByName(t, resp, "static_response")["headers"].(map[string]any)
	assertSecurityHeaders(t, headers, securityheaders.CSPRelaxed, "custom maintenance 503 static_response")
}
