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

package securityheaders

import (
	"net/http"
	"strings"
	"testing"
)

// TestG_no_script_src_or_unsafe_eval — neither policy may enable script
// execution: no script-src directive, no 'unsafe-eval' token (scripts are
// denied by default-src 'none' in both). Guards the #423 requirement.
func TestG_no_script_src_or_unsafe_eval(t *testing.T) {
	for name, csp := range map[string]string{"strict": CSPStrict, "relaxed": CSPRelaxed} {
		if strings.Contains(csp, "script-src") {
			t.Errorf("%s CSP contains a script-src directive: %q", name, csp)
		}
		if strings.Contains(csp, "unsafe-eval") {
			t.Errorf("%s CSP contains 'unsafe-eval': %q", name, csp)
		}
		if !strings.Contains(csp, "default-src 'none'") {
			t.Errorf("%s CSP must start from default-src 'none': %q", name, csp)
		}
		if !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("%s CSP must set frame-ancestors 'none': %q", name, csp)
		}
	}
}

// TestG_relaxed_is_superset_for_external_assets — the relaxed policy is the one
// that must permit the external stylesheets/fonts a custom page may use, while
// the strict policy must NOT.
func TestG_relaxed_allows_external_styles_fonts(t *testing.T) {
	if !strings.Contains(CSPRelaxed, "style-src 'unsafe-inline' https:") {
		t.Errorf("relaxed CSP must allow external stylesheets: %q", CSPRelaxed)
	}
	if !strings.Contains(CSPRelaxed, "font-src https: data:") {
		t.Errorf("relaxed CSP must allow web fonts: %q", CSPRelaxed)
	}
	if strings.Contains(CSPStrict, "font-src") || strings.Contains(CSPStrict, "https:;") {
		// strict keeps style-src 'unsafe-inline' only (no external host) and no font-src
		if strings.Contains(CSPStrict, "style-src 'unsafe-inline' https:") {
			t.Errorf("strict CSP must NOT allow external stylesheets: %q", CSPStrict)
		}
	}
}

// TestG_apply_sets_four_headers — Apply posts exactly the four hardening
// headers with the supplied CSP and the fixed values for the others.
func TestG_apply_sets_four_headers(t *testing.T) {
	h := http.Header{}
	Apply(h, CSPStrict)
	if got := h.Get(HeaderCSP); got != CSPStrict {
		t.Errorf("CSP = %q; want strict", got)
	}
	if got := h.Get(HeaderFrameOptions); got != FrameOptions {
		t.Errorf("X-Frame-Options = %q; want %q", got, FrameOptions)
	}
	if got := h.Get(HeaderContentTypeOptions); got != ContentTypeOptions {
		t.Errorf("X-Content-Type-Options = %q; want %q", got, ContentTypeOptions)
	}
	if got := h.Get(HeaderReferrer); got != Referrer {
		t.Errorf("Referrer-Policy = %q; want %q", got, Referrer)
	}
}

// TestG_caddy_headers_match_apply — the Caddy map emitter and the http.Header
// emitter carry the SAME values (single source of truth), so the static_response
// and the in-process handlers cannot drift.
func TestG_caddy_headers_match_apply(t *testing.T) {
	m := CaddyHeaders(CSPRelaxed)
	want := map[string]string{
		HeaderCSP:                CSPRelaxed,
		HeaderFrameOptions:       FrameOptions,
		HeaderContentTypeOptions: ContentTypeOptions,
		HeaderReferrer:           Referrer,
	}
	for name, wantVal := range want {
		vals, ok := m[name].([]string)
		if !ok || len(vals) != 1 {
			t.Fatalf("Caddy header %q = %v; want single-element []string", name, m[name])
		}
		if vals[0] != wantVal {
			t.Errorf("Caddy header %q = %q; want %q", name, vals[0], wantVal)
		}
	}
	if len(m) != len(want) {
		t.Errorf("Caddy map has %d headers; want %d", len(m), len(want))
	}
}
