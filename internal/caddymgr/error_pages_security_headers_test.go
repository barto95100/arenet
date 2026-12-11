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
	"testing"

	"github.com/barto95100/arenet/internal/securityheaders"
	"github.com/barto95100/arenet/internal/storage"
)

// find403Route returns the per-code 403 error route emitted for a route.
func find403Route(t *testing.T, routes []httpRoute) httpRoute {
	t.Helper()
	for _, r := range routes {
		if len(r.Match) == 1 && r.Match[0].Expression == "{http.error.status_code} == 403" {
			return r
		}
	}
	t.Fatalf("no 403 error route emitted")
	return httpRoute{}
}

// handlerByName returns the first handler map in the chain with the given name.
func handlerByName(t *testing.T, r httpRoute, name string) map[string]any {
	t.Helper()
	for _, h := range r.Handle {
		if h["handler"] == name {
			return h
		}
	}
	t.Fatalf("no %q handler on the 403 route; handlers=%v", name, r.Handle)
	return nil
}

// cspOf returns the Content-Security-Policy value from a static_response-style
// headers map.
func cspOf(t *testing.T, headers map[string]any) string {
	t.Helper()
	v, ok := headers[securityheaders.HeaderCSP].([]string)
	if !ok || len(v) == 0 {
		t.Fatalf("no CSP header in %v", headers)
	}
	return v[0]
}

func assertFixedHardeningHeaders(t *testing.T, headers map[string]any, where string) {
	t.Helper()
	want := map[string]string{
		securityheaders.HeaderFrameOptions:       securityheaders.FrameOptions,
		securityheaders.HeaderContentTypeOptions: securityheaders.ContentTypeOptions,
		securityheaders.HeaderReferrer:           securityheaders.Referrer,
	}
	for name, wantVal := range want {
		v, ok := headers[name].([]string)
		if !ok || len(v) != 1 || v[0] != wantVal {
			t.Errorf("%s: header %q = %v; want [%q]", where, name, headers[name], wantVal)
		}
	}
}

// TestBuildErrorRoutes_403_BuiltinUsesStrictCSP — a route with no custom error
// content serves the ban 403 with the STRICT CSP, and the static_response and
// the arenet_access_denied handler carry the SAME header values (#423).
func TestBuildErrorRoutes_403_BuiltinUsesStrictCSP(t *testing.T) {
	route := storage.Route{ID: "r1", Host: "example.com"}
	got := buildErrorRoutesForRoute(route, nil, "", "", nil)
	r403 := find403Route(t, got)

	static := handlerByName(t, r403, "static_response")
	ad := handlerByName(t, r403, "arenet_access_denied")
	staticHeaders, _ := static["headers"].(map[string]any)

	if got := cspOf(t, staticHeaders); got != securityheaders.CSPStrict {
		t.Errorf("static_response CSP = %q; want strict", got)
	}
	adCSP, _ := ad["csp"].(string)
	if adCSP != securityheaders.CSPStrict {
		t.Errorf("arenet_access_denied csp = %q; want strict", adCSP)
	}
	if got := cspOf(t, staticHeaders); got != adCSP {
		t.Errorf("static_response CSP %q != access_denied csp %q; must be identical on both paths", got, adCSP)
	}
	assertFixedHardeningHeaders(t, staticHeaders, "static_response")
}

// TestBuildErrorRoutes_403_CustomUsesRelaxedCSP — a route with an operator-custom
// 403 body serves the ban 403 with the RELAXED CSP on both paths.
func TestBuildErrorRoutes_403_CustomUsesRelaxedCSP(t *testing.T) {
	route := storage.Route{
		ID:                 "r1",
		Host:               "example.com",
		ErrorPageOverrides: map[int]string{403: `<html><body>custom 403</body></html>`},
	}
	got := buildErrorRoutesForRoute(route, nil, "", "", nil)
	r403 := find403Route(t, got)

	static := handlerByName(t, r403, "static_response")
	ad := handlerByName(t, r403, "arenet_access_denied")
	staticHeaders, _ := static["headers"].(map[string]any)

	if got := cspOf(t, staticHeaders); got != securityheaders.CSPRelaxed {
		t.Errorf("static_response CSP = %q; want relaxed (custom body)", got)
	}
	if adCSP, _ := ad["csp"].(string); adCSP != securityheaders.CSPRelaxed {
		t.Errorf("arenet_access_denied csp = %q; want relaxed (custom body)", adCSP)
	}
	assertFixedHardeningHeaders(t, staticHeaders, "static_response (custom)")
}

// TestBuildErrorRoutes_403_CustomAccessDeniedUsesRelaxedCSP — a custom
// access-denied template body (even with the built-in 403 generic page) also
// pulls the relaxed CSP, so the two 403 paths stay consistent.
func TestBuildErrorRoutes_403_CustomAccessDeniedUsesRelaxedCSP(t *testing.T) {
	templates := map[string]storage.ErrorPageTemplate{
		"t1": {ID: "t1", AccessDenied: `<html><body>custom restricted</body></html>`},
	}
	route := storage.Route{ID: "r1", Host: "example.com", ErrorPageTemplateID: "t1"}
	got := buildErrorRoutesForRoute(route, templates, "", "", nil)
	r403 := find403Route(t, got)

	static := handlerByName(t, r403, "static_response")
	ad := handlerByName(t, r403, "arenet_access_denied")
	staticHeaders, _ := static["headers"].(map[string]any)

	if got := cspOf(t, staticHeaders); got != securityheaders.CSPRelaxed {
		t.Errorf("static_response CSP = %q; want relaxed (custom access-denied body)", got)
	}
	if adCSP, _ := ad["csp"].(string); adCSP != securityheaders.CSPRelaxed {
		t.Errorf("arenet_access_denied csp = %q; want relaxed (custom access-denied body)", adCSP)
	}
}
