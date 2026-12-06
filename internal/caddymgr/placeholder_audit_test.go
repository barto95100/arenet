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
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/barto95100/arenet/internal/errorvars"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// errorPagePlaceholdersTS is the operator-facing source of truth: the list
// the error-page editor offers. The Go side (F42 allowlist +
// arenet_error_vars handler + Caddy's own replacer) must actually
// substitute every one of these at serve time. #367 and #365 were exactly
// the failure of this invariant: a token offered in the UI that stayed
// literal in the served page. This test is the cross-boundary tripwire
// that was missing.
const errorPagePlaceholdersTS = "../../web/frontend/src/lib/api/error-templates.ts"

var tsTokenRe = regexp.MustCompile(`token:\s*'(\{[^']+\})'`)

// extractOfferedPlaceholders parses the ERROR_PAGE_PLACEHOLDERS array out
// of the TypeScript source and returns its tokens. Fails the test if the
// file or the array cannot be found — a silent empty list would make the
// audit vacuously pass (guard skill §4).
func extractOfferedPlaceholders(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(errorPagePlaceholdersTS)
	if err != nil {
		t.Fatalf("read TS source: %v", err)
	}
	src := string(raw)
	const marker = "export const ERROR_PAGE_PLACEHOLDERS"
	start := strings.Index(src, marker)
	if start < 0 {
		t.Fatalf("marker %q not found in %s", marker, errorPagePlaceholdersTS)
	}
	// The array ends at the first "];" after the marker.
	end := strings.Index(src[start:], "];")
	if end < 0 {
		t.Fatalf("end of ERROR_PAGE_PLACEHOLDERS array not found")
	}
	block := src[start : start+end]

	matches := tsTokenRe.FindAllStringSubmatch(block, -1)
	if len(matches) == 0 {
		t.Fatalf("no tokens extracted from ERROR_PAGE_PLACEHOLDERS — regex or source changed")
	}
	tokens := make([]string, 0, len(matches))
	for _, m := range matches {
		tokens = append(tokens, m[1])
	}
	return tokens
}

// serveTimeReplacer builds a caddy.Replacer populated the way Caddy's HTTP
// pipeline populates it when static_response renders an error body:
//   - NewTestReplacer seeds every {http.request.*} from a real request;
//   - the {http.error.*} + {http.reverse_proxy.status_code} keys are set
//     exactly as server.go:1189-1196 / the reverse_proxy handler set them;
//   - arenet_error_vars sets the {arenet.request.*} keys;
//   - {time.now.year} / {system.hostname} come from the global replacer.
//
// The request carries attacker-ish bytes so the escaped tokens are proven
// to neutralise HTML metacharacters, not merely to expand.
func serveTimeReplacer(t *testing.T) *caddy.Replacer {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/items?id=42", nil)
	req.Host = `app.example.com`
	req.Header.Set("User-Agent", `Mozilla/5.0 "><script>alert(1)</script>`)
	req.Header.Set("Referer", `http://evil.example/<img src=x onerror=alert(1)>`)

	// Seed the per-request context the way caddyhttp/server.go:1412-1422
	// does, so lazily-resolved tokens that read the vars table or the
	// access-log fields (e.g. {http.request.uuid}) don't nil-panic
	// outside a live server.
	ctx := context.WithValue(req.Context(), caddyhttp.VarsCtxKey, map[string]any{})
	ctx = context.WithValue(ctx, caddyhttp.ExtraLogFieldsCtxKey, new(caddyhttp.ExtraLogFields))
	req = req.WithContext(ctx)

	repl := caddyhttp.NewTestReplacer(req) // seeds http.request.* + installs repl in req ctx

	// Mirror caddyhttp/server.go errorHandler: these keys only exist
	// while serving an error, so a serve-time audit must set them.
	repl.Set("http.error.status_code", 403)
	repl.Set("http.error.status_text", http.StatusText(403))
	repl.Set("http.error.id", "a1b2c3d4")
	repl.Set("http.error.message", "access denied")
	// Set by the reverse_proxy handler when it catches an upstream 4xx/5xx.
	repl.Set("http.reverse_proxy.status_code", 502)

	// arenet_error_vars sets {arenet.request.*} (host/path + the #385
	// forensic headers) on the same replacer.
	rec := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })
	if err := (&errorvars.Handler{}).ServeHTTP(rec, req, next); err != nil {
		t.Fatalf("arenet_error_vars ServeHTTP: %v", err)
	}
	return repl
}

// TestG_all_offered_placeholders_substitute (#385 guard 1): every token the
// editor offers resolves to a real value at serve time — never its literal
// form. This is the audit: a token that stays literal (the #367/#365 class)
// fails here, naming itself.
func TestG_all_offered_placeholders_substitute(t *testing.T) {
	const sentinel = "\x00UNRESOLVED\x00"
	repl := serveTimeReplacer(t)

	for _, tok := range extractOfferedPlaceholders(t) {
		got := repl.ReplaceKnown(tok, sentinel)
		if got == tok {
			t.Errorf("offered placeholder %s stayed LITERAL at serve time — it is not substituted (the #367/#365 bug class)", tok)
			continue
		}
		if got == sentinel || got == "" {
			t.Errorf("offered placeholder %s resolved to empty/unknown at serve time (got sentinel)", tok)
		}
	}
}

// TestG_forensic_placeholders_offered (#385 guard 7): the two new forensic
// header tokens are present in the editor's offered list. Without this, the
// handler could set keys nobody can use.
func TestG_forensic_placeholders_offered(t *testing.T) {
	offered := extractOfferedPlaceholders(t)
	have := make(map[string]bool, len(offered))
	for _, tok := range offered {
		have[tok] = true
	}
	for _, want := range []string{"{arenet.request.user_agent}", "{arenet.request.referer}"} {
		if !have[want] {
			t.Errorf("forensic placeholder %s is not offered in ERROR_PAGE_PLACEHOLDERS", want)
		}
	}
}

// TestG_raw_request_headers_still_defanged (#385 guard 5): the RAW
// {http.request.header.*} tokens stay defanged by F42 — only the escaped
// arenet.* forms are the sanctioned header surface. Non-regression.
func TestG_raw_request_headers_still_defanged(t *testing.T) {
	for _, raw := range []string{
		"{http.request.header.user-agent}",
		"{http.request.header.referer}",
		"{http.request.header.x-forwarded-for}",
	} {
		got := neutralizeDangerousPlaceholders(raw)
		if got == raw {
			t.Errorf("raw header placeholder %s was NOT defanged — F42 regression (reflected XSS)", raw)
		}
		if !strings.HasPrefix(got, "&#123;") {
			t.Errorf("defanged %s = %q, want leading &#123;", raw, got)
		}
	}

	// The escaped arenet forms must NOT be defanged (they are not
	// {http.request.*} — the regex must leave them whole).
	for _, safe := range []string{"{arenet.request.user_agent}", "{arenet.request.referer}"} {
		if got := neutralizeDangerousPlaceholders(safe); got != safe {
			t.Errorf("arenet forensic placeholder %s was altered by defang: %q", safe, got)
		}
	}
}
