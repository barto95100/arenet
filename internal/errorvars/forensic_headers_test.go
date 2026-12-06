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

package errorvars

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// serveWithHeaders runs the handler against a request carrying the given
// User-Agent and Referer, returning the Replacer so a test can resolve
// what static_response would substitute at serve time (#385).
func serveWithHeaders(t *testing.T, userAgent, referer string) *caddy.Replacer {
	t.Helper()
	repl := caddy.NewReplacer()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl))

	next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })
	if err := (&Handler{}).ServeHTTP(httptest.NewRecorder(), req, next); err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	return repl
}

// TestArenetErrorVars_G_user_agent_escaped (#385 guard 2): a User-Agent
// carrying a <script> tag resolves to its HTML-escaped form, never the raw
// reflector — the whole point of exposing it via arenet_error_vars instead
// of the F42-defanged {http.request.header.user-agent}.
func TestArenetErrorVars_G_user_agent_escaped(t *testing.T) {
	const rawUA = `Mozilla/5.0 "><script>alert(1)</script>`
	repl := serveWithHeaders(t, rawUA, "")

	got := repl.ReplaceKnown("{"+PlaceholderUserAgent+"}", "")
	if want := html.EscapeString(rawUA); got != want {
		t.Errorf("{%s} = %q, want %q", PlaceholderUserAgent, got, want)
	}
	if strings.Contains(got, "<script>") {
		t.Errorf("{%s} leaked a raw <script> tag: %q", PlaceholderUserAgent, got)
	}
}

// TestArenetErrorVars_G_referer_escaped (#385 guard 3): same for Referer.
func TestArenetErrorVars_G_referer_escaped(t *testing.T) {
	const rawRef = `http://evil.example/<img src=x onerror=alert(1)>`
	repl := serveWithHeaders(t, "", rawRef)

	got := repl.ReplaceKnown("{"+PlaceholderReferer+"}", "")
	if want := html.EscapeString(rawRef); got != want {
		t.Errorf("{%s} = %q, want %q", PlaceholderReferer, got, want)
	}
	if strings.Contains(got, "<img") {
		t.Errorf("{%s} leaked a raw <img tag: %q", PlaceholderReferer, got)
	}
}

// TestArenetErrorVars_G_arenet_forensic_vars_set_on_replacer (#385 guard 4):
// both forensic keys are present on the Replacer after ServeHTTP (couple
// handler→consumer, not just that the handler compiled). A missing/absent
// header resolves to the empty string, NOT the literal token — so the page
// shows nothing rather than "{arenet.request.user_agent}".
func TestArenetErrorVars_G_arenet_forensic_vars_set_on_replacer(t *testing.T) {
	repl := serveWithHeaders(t, "curl/8.0", "http://ref.example/x")

	for _, key := range []string{PlaceholderUserAgent, PlaceholderReferer} {
		literal := "{" + key + "}"
		if got := repl.ReplaceKnown(literal, ""); got == literal {
			t.Errorf("{%s} not set on the Replacer after ServeHTTP (resolved to its literal token)", key)
		}
	}
	if got := repl.ReplaceKnown("{"+PlaceholderUserAgent+"}", ""); got != "curl/8.0" {
		t.Errorf("{%s} = %q, want curl/8.0", PlaceholderUserAgent, got)
	}

	// Absent header → empty string (key IS set, value empty), never the
	// literal token leaking into the page.
	bare := serveWithHeaders(t, "", "")
	literal := "{" + PlaceholderUserAgent + "}"
	if got := bare.ReplaceKnown(literal, ""); got == literal {
		t.Errorf("absent User-Agent left {%s} as its literal token; want empty string", PlaceholderUserAgent)
	}
}
