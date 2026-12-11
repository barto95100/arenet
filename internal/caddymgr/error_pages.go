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
	"log/slog"
	"regexp"
	"strings"

	"github.com/microcosm-cc/bluemonday"

	"github.com/barto95100/arenet/internal/accessdenied"
	"github.com/barto95100/arenet/internal/errorvars"
	"github.com/barto95100/arenet/internal/securityheaders"
	"github.com/barto95100/arenet/internal/storage"
)

// Step R — caddymgr-side emit of per-route custom error pages.
//
// SUPPORTED PLACEHOLDERS (Phase 1.1 docs)
//
// Operators write Caddy runtime placeholders inside their template
// body — NOT Go template syntax. The static_response handler
// expands them at serve time via repl.ReplaceKnown
// (staticresp.go:208). Go template syntax {{.X}} is passed through
// literally and renders as visible text — V2 backlog if there's
// real demand (would need a Caddy templates handler wrap).
//
// Inside an errors-block route (set by HTTPErrorConfig.WithError
// at server.go:778-800 BEFORE the error route runs) :
//
//   {http.error.status_code}    HTTP status code (e.g. 403)
//   {http.error.status_text}    Status text (e.g. "Forbidden")
//   {http.error.id}             Per-error Caddy-generated UUID
//   {http.error.message}        Error message string
//   {http.error.trace}          Handler trace (debug-only ; tends to leak internals)
//
// Inside a reverse_proxy handle_response error path (Phase 1.1
// FIX 3 ; upstream returns 4xx/5xx) :
//
//   {http.reverse_proxy.status_code}    Upstream's literal status
//                                        (verified reverseproxy.go:1113)
//
// Standard request placeholders reach the error pipeline because
// WithError uses a shallow copy of *Request with the same Replacer
// (server.go:778-785). BUT most of the {http.request.*} namespace
// reflects raw, attacker-controlled bytes into a text/html body —
// reflected XSS (F42). neutralizeDangerousPlaceholders below defangs
// every {http.request.*} token NOT in safeRequestPlaceholders by
// rewriting its '{' to the HTML entity &#123;, so Caddy's replacer no
// longer matches it and the token renders as literal text. The
// trade-off is concrete: an operator who types {http.request.host} or
// {http.request.uri.path} in a template sees the literal token in the
// served page, by design — not a rendering bug.
//
// Safe (expand at serve time — in safeRequestPlaceholders) :
//   {http.request.method}            GET / POST / etc. (RFC 7230 token)
//   {http.request.uri_escaped}       Full URI, url.QueryEscape'd ('<' → %3C)
//   {http.request.uri.path_escaped}  Path only, url.QueryEscape'd ('<' → %3C)
//   {http.request.uuid}              Per-request Caddy UUID (forensic ID)
//   {http.request.remote.host}       Client IP (parsed socket peer)
//
// Defanged (render literally — raw reflectors, F42) :
//   {http.request.host}              Host header — no escaped variant in Caddy
//   {http.request.uri}               raw URI incl. client query bytes
//   {http.request.uri.path}          raw decoded path — use path_escaped instead
//   {http.request.header.*}          any request header (attacker-settable)
//   {http.request.orig_uri}          raw original URI
//
// Operators who need the path should reach for the *_escaped forms. A
// future Caddy templates-handler wrap (tracked as a backlog issue) could
// expose host/path safely via contextual escaping.
//
// Reference : https://caddyserver.com/docs/json/apps/http/#errors
//
// Wire shape verified against caddy v2.11.3 :
//   - modules/caddyhttp/server.go:758 (HTTPErrorConfig { Routes RouteList })
//   - modules/caddyhttp/staticresp.go:127 (static_response handler)
//   - modules/caddyhttp/celmatcher.go:82 (http.matchers.expression module)
//
// Resolution order at emit time, in this priority :
//   1. Route.ErrorPageOverrides[code]      (per-route override)
//   2. Template.Pages[code]                (template the route opted into)
//   3. arenetDefaultErrorPages[code]       (built-in default)
//
// First non-empty hit wins. Empty body at any layer falls through.
//
// HTML sanitization : every emitted body passes through the
// bluemonday policy below. Defense-in-depth against a compromised-
// admin reflected-XSS scenario even though the CRUD endpoint is
// RequireAdmin-gated. See Phase R.0 audit.

// errorPageSanitizer is the process-global bluemonday policy
// applied to every emitted body. Allocated once via UGCPolicy()
// then loosened to permit branded error pages (inline + external
// CSS, common <meta> tags) while keeping <script> / <iframe> /
// <object> / event handlers blocked.
//
// bluemonday.Policy is documented as goroutine-safe after the
// AllowXxx wiring completes ; we call those wirings only here.
//
// Phase 2.2 — AllowUnsafe(true) is set explicitly so that the
// CSS rules inside operator-typed <style> blocks survive the
// sanitize pass. Without it, bluemonday strips the inner text
// of any <style> token (sanitize.go:431-440 only emits the
// inner text when AllowUnsafe is true). Pre-2.2 the builtin
// Arenet branded page (which uses a <style> block in <head>
// for the dark theme rules) rendered in prod as bare HTML
// with no styling — matching neither the operator's preview
// nor any reasonable "branded" expectation.
//
// Safety analysis (verified empirically by the 6 test cases
// in error_pages_test.go's "AllowUnsafe safety probe"
// section) :
//
//   - <script> is NOT in AllowElements, so it's stripped by
//     the element policy BEFORE the AllowUnsafe gate matters
//     at the TextToken switch.
//   - <iframe>, <object>, <embed> same : not declared, stripped.
//   - Inline event handlers (onclick, onerror, ...) are
//     stripped by UGCPolicy's attribute allowlist regardless
//     of AllowUnsafe.
//   - The ONLY effect of AllowUnsafe here is preserving the
//     textual content of <style> elements (which are explicitly
//     allowed by our AllowElements call above).
//
// One remaining risk : CSS at-rules that load external
// resources (@import / @charset) can exfil to a tracking
// server via the stylesheet network fetch. stripDangerousAtRules
// (post-sanitize pass) handles that. Operator-supplied url()
// references (background-image, @font-face, ...) are left
// untouched so legitimate branding assets (logos, brand fonts)
// still load — the operator is a trusted admin role.
var errorPageSanitizer = func() *bluemonday.Policy {
	p := bluemonday.UGCPolicy()
	p.AllowStyling()
	p.AllowElements("style", "head", "html", "body", "meta", "title", "link")
	p.AllowAttrs("rel", "href", "media", "type", "crossorigin").OnElements("link")
	p.AllowAttrs("name", "content", "charset", "http-equiv").OnElements("meta")
	p.AllowAttrs("lang").OnElements("html")
	p.AllowUnsafe(true)
	return p
}()

// dangerousAtRulesRE matches CSS at-rules that load external
// resources : @import (loads another stylesheet ; classic
// CSS-based exfil pivot) + @charset (lower-severity but
// still operator-side noise). Both are stripped from <style>
// content via stripDangerousAtRules.
//
// Intentionally NOT stripping url(...) references — legitimate
// branding assets (logos, custom fonts via @font-face) use them.
// The operator role is admin-only, so we trust the operator's
// intent for url() ; @import is the asymmetric risk because
// it cascades into another stylesheet that the operator
// may not have authored.
//
// Pattern : (?i) case-insensitive ; (?s) dot matches newline
// so multi-line @import declarations are caught.
var dangerousAtRulesRE = regexp.MustCompile(`(?is)@(?:import|charset)\b[^;]*;?`)

// styleBlockRE matches the entire <style>...</style> element
// including the tags. The capture group isolates the inner
// CSS text so stripDangerousAtRules can operate on it without
// risk of mangling adjacent HTML.
var styleBlockRE = regexp.MustCompile(`(?is)<style\b[^>]*>(.*?)</style>`)

// stripDangerousAtRules removes @import / @charset declarations
// from every <style> block in the input. Returns the modified
// HTML. Non-<style> content (inline style="" attributes, body
// text) is untouched.
//
// Defence in depth : even though the operator typed the @import
// themselves (admin role), a compromised admin account /
// reflected XSS via template content / future "import template
// from URL" feature could plant a tracking @import without
// triggering visible browser dev-tools fetches.
func stripDangerousAtRules(html string) string {
	return styleBlockRE.ReplaceAllStringFunc(html, func(match string) string {
		// Extract inner CSS, strip at-rules, re-wrap.
		inner := styleBlockRE.FindStringSubmatch(match)[1]
		cleanInner := dangerousAtRulesRE.ReplaceAllString(inner, "")
		// Preserve the original <style> opening tag (with any
		// attributes like media="print") by substring-replacing
		// the inner text inside the match.
		return strings.Replace(match, inner, cleanInner, 1)
	})
}

// SanitizeErrorPageBody is the exported sanitize pipeline used
// by both the caddymgr emit path AND the API preview endpoint
// (Phase 2.2 — preview now mirrors prod sanitize for visual
// parity in the operator's editor iframe). Single source of
// truth ; any future tightening lands here.
//
// Steps :
//  1. bluemonday Sanitize (elements + attrs allowlist, with
//     AllowUnsafe to preserve <style> content)
//  2. stripDangerousAtRules (remove @import / @charset from
//     <style> blocks)
//  3. postSanitize (re-prepend <!doctype html> that bluemonday
//     strips by design)
//
// Returns the sanitized body ready to write into either a
// Caddy static_response.body field (prod) or an HTTP response
// (preview).
func SanitizeErrorPageBody(body string) string {
	return neutralizeDangerousPlaceholders(postSanitize(stripDangerousAtRules(errorPageSanitizer.Sanitize(body))))
}

// dangerousPlaceholderPrefixes are the Caddy replacer namespaces that
// resolve process/host state independent of the request, so they would
// leak into a PUBLIC static_response body regardless of who triggers
// the 5xx. Verified against Caddy v2.11.3 replacer.go:
//   - {env.*}  → os.Getenv (replacer.go:382-384) — process secrets
//   - {file.*} → readFileIntoBuffer (replacer.go:350-361) — arbitrary
//     on-disk file contents
//
// Our own {arenet.*} sentinels are substituted in Go before Caddy ever
// sees the body, so they are not in this list. The {http.request.*}
// namespace is handled separately (requestPlaceholderRe) because only
// SOME of it is safe.
var dangerousPlaceholderPrefixes = []string{"{env.", "{file."}

// safeRequestPlaceholders is the allowlist of {http.request.*} tokens
// that may expand in an operator page body served as text/html. Each
// either carries no attacker-controlled bytes — {http.request.uuid} is
// Caddy-generated, {http.request.method} is an RFC 7230 token the
// net/http server rejects '<' in, {http.request.remote.host} is a
// parsed IP — or is percent-escaped so a '<' from the client cannot
// survive into the HTML (the *_escaped forms). Every OTHER
// {http.request.*} token reflects the raw request into the page: F42 —
// {http.request.uri} appends the client's raw query verbatim, so a
// visitor sent to /?<svg/onload=…> gets script execution in the site's
// origin; {http.request.host} and {http.request.header.*} are the same
// class. Those are defanged.
//
// v2.84.3 (#365): {http.request.uri.path_escaped} joins the list. Caddy
// resolves it with url.QueryEscape(req.URL.Path) (replacer.go:179-180), so a
// '<' in the client's path survives into the body as %3C — the same escaping
// guarantee that makes {http.request.uri_escaped} safe. It is the sanctioned
// way to show the request PATH; the raw {http.request.uri.path} stays defanged.
// Any addition here is pinned by TestSafeRequestPlaceholders_AllowlistIsXSSSafe_F42,
// which fails until the new token is justified as XSS-safe.
var safeRequestPlaceholders = map[string]bool{
	"{http.request.uri_escaped}":      true,
	"{http.request.orig_uri_escaped}": true,
	"{http.request.uri.path_escaped}": true,
	"{http.request.uuid}":             true,
	"{http.request.method}":           true,
	"{http.request.remote.host}":      true,
}

// requestPlaceholderRe matches one {http.request.<anything>} placeholder.
// [^}]* so header tokens with '-' ({http.request.header.User-Agent}) and
// defaults with ':' are matched whole, not left half-defanged.
var requestPlaceholderRe = regexp.MustCompile(`\{http\.request\.[^}]*\}`)

// neutralizeDangerousPlaceholders defangs the Caddy placeholders that
// must not expand in an operator-supplied page body by replacing the
// opening brace with its HTML entity (&#123;). The text still RENDERS
// as "{env.FOO}" in the browser, but Caddy's placeholder replacer scans
// for a literal '{' and no longer matches, so the value is never
// expanded at serve time.
//
// Two families are defanged:
//   - {env.*} / {file.*}, always — process secrets and host files;
//   - every {http.request.*} NOT in safeRequestPlaceholders — the raw
//     request reflectors behind F42.
//
// Applied AFTER bluemonday (which passes {…} through as ordinary text),
// on the final operator content. It is idempotent: an already-defanged
// body has no literal '{' left for either pass to match, so re-running
// it at emission on a stored, already-sanitized body is a no-op. Our
// {arenet.maintenance.*} sentinels are substituted in Go before Caddy
// sees the body and are left untouched here.
func neutralizeDangerousPlaceholders(s string) string {
	for _, prefix := range dangerousPlaceholderPrefixes {
		if strings.Contains(s, prefix) {
			s = strings.ReplaceAll(s, prefix, "&#123;"+prefix[1:])
		}
	}
	s = requestPlaceholderRe.ReplaceAllStringFunc(s, func(tok string) string {
		if safeRequestPlaceholders[tok] {
			return tok
		}
		return "&#123;" + tok[1:]
	})
	return s
}

// ArenetDefaultErrorPages returns the built-in default body
// for the given supported status code, plus a present flag.
// The internal map is unexported (immutability defence — a
// shared exported map would let callers mutate the global)
// but the accessor lets other packages (internal/api Phase
// 2.1 surface) materialise the builtin into a virtual
// template visible in the operator UI.
//
// Returns ("", false) for unsupported codes.
func ArenetDefaultErrorPages(code int) (string, bool) {
	body, ok := arenetDefaultErrorPages[code]
	return body, ok
}

// ArenetDefaultErrorPagesMap returns a shallow copy of the
// full builtin map. Used by the /api/v1/error-templates list
// handler to synthesise the virtual "arenet-default" entry.
// Copy semantics : the caller may not mutate the returned
// map's strings (Go strings are immutable) but the map
// itself is a fresh allocation, so adding/removing keys on
// the returned value does NOT touch the global.
func ArenetDefaultErrorPagesMap() map[int]string {
	out := make(map[int]string, len(arenetDefaultErrorPages))
	for k, v := range arenetDefaultErrorPages {
		out[k] = v
	}
	return out
}

// ArenetDefaultAccessDeniedPage returns the built-in "Accès restreint"
// body (#362), so the API's virtual "arenet-default" template entry can
// surface it and an operator can duplicate-then-customise it. The const
// is unexported (single source of truth); this is the read accessor.
func ArenetDefaultAccessDeniedPage() string {
	return arenetDefaultAccessDeniedPage
}

// arenetDefaultErrorPages is the built-in fallback used when no
// template / override matches. Slate dark theme matching the
// Arenet brand. Operators get a recognisable Arenet-branded page
// for free without configuring anything ; opt-in for custom
// branding starts here.
//
// Body strings carry Caddy runtime placeholders
// ({http.error.status_code}, {http.request.uri}, ...) which the
// static_response handler expands at serve time.
var arenetDefaultErrorPages = map[int]string{
	401: arenetDefaultPage(401, "Unauthorized", "Authentication is required to access this resource."),
	403: arenetDefaultPage(403, "Forbidden", "Access to this resource has been denied."),
	404: arenetDefaultPage(404, "Not Found", "The requested resource could not be located on this server."),
	429: arenetDefaultPage(429, "Too Many Requests", "Rate limit exceeded. Please retry after a short wait."),
	500: arenetDefaultPage(500, "Internal Server Error", "An unexpected condition was encountered."),
	502: arenetDefaultPage(502, "Bad Gateway", "The upstream service returned an invalid response."),
	503: arenetDefaultPage(503, "Service Unavailable", "The service is temporarily unable to handle the request."),
	504: arenetDefaultPage(504, "Gateway Timeout", "The upstream service did not respond in time."),
}

// arenetDefaultPage produces a minimal, brand-aligned HTML body
// for one status code. ~1.5 KiB per body — well under the 1 MiB
// cap. The duplicate %d/%s vs format args is intentional ; the
// status code appears twice in the rendered HTML (large hero +
// the <title> tag).
func arenetDefaultPage(code int, title, msg string) string {
	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%d %s</title>
<style>
  body { background:#0d1117; color:#c9d1d9; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif; margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; }
  .card { max-width:520px; text-align:center; }
  .code { font-family:"SF Mono",Menlo,Consolas,monospace; font-size:96px; font-weight:600; color:#58a6ff; margin:0; line-height:1; letter-spacing:-2px; }
  h1 { font-size:24px; font-weight:500; margin:16px 0 8px; color:#f0f6fc; }
  p { color:#8b949e; line-height:1.5; margin:8px 0; }
  .meta { margin-top:32px; padding-top:16px; border-top:1px solid #21262d; color:#6e7681; font-size:12px; font-family:"SF Mono",Menlo,Consolas,monospace; }
  a { color:#58a6ff; text-decoration:none; }
</style>
</head>
<body>
<div class="card">
  <p class="code">%d</p>
  <h1>%s</h1>
  <p>%s</p>
  <div class="meta">
    {http.request.method} {http.request.uri_escaped} · request id: {http.request.uuid}<br>
    <a href="https://github.com/barto95100/arenet">powered by Arenet</a>
  </div>
</div>
</body>
</html>`, code, title, code, title, msg)
}

// arenetGenericErrorPage is the branded body served by the
// per-host generic fallback error route (buildErrorRoutesForRoute).
// Unlike arenetDefaultPage it hard-codes NO status code: the
// {http.error.status_code} placeholder renders whatever status the
// errors subroute is dispatching, so a SINGLE body covers every
// intercepted code that has no dedicated per-code page.
//
// Why this exists: the reverse_proxy handle_response block intercepts
// ~40 upstream 4xx/5xx codes, but only the 8 SupportedErrorStatusCodes
// have a per-code branded page. Before this fallback, any other
// intercepted code (400, 402, 405, 406, 409, 501, 505, ...) was
// re-raised into the errors chain, matched no route, and finalized as
// a bare empty-body response — the exact symptom that made an upstream
// 400 (e.g. Home Assistant rejecting an untrusted X-Forwarded-For
// proxy) undiagnosable. The generic page guarantees a legible branded
// body for every intercepted status.
//
// The body carries the same Caddy runtime placeholders the
// static_response handler expands at serve time.
var arenetGenericErrorPage = fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{http.error.status_code} · Arenet</title>
<style>
  body { background:#0d1117; color:#c9d1d9; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif; margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; }
  .card { max-width:520px; text-align:center; }
  .code { font-family:"SF Mono",Menlo,Consolas,monospace; font-size:96px; font-weight:600; color:#58a6ff; margin:0; line-height:1; letter-spacing:-2px; }
  h1 { font-size:24px; font-weight:500; margin:16px 0 8px; color:#f0f6fc; }
  p { color:#8b949e; line-height:1.5; margin:8px 0; }
  .meta { margin-top:32px; padding-top:16px; border-top:1px solid #21262d; color:#6e7681; font-size:12px; font-family:"SF Mono",Menlo,Consolas,monospace; }
  a { color:#58a6ff; text-decoration:none; }
</style>
</head>
<body>
<div class="card">
  <p class="code">{http.error.status_code}</p>
  <h1>%s</h1>
  <p>%s</p>
  <div class="meta">
    {http.request.method} {http.request.uri_escaped} · request id: {http.request.uuid}<br>
    <a href="https://github.com/barto95100/arenet">powered by Arenet</a>
  </div>
</div>
</body>
</html>`, "Request could not be completed", "The server or an upstream service returned an error for this request.")

// arenetDefaultAccessDeniedPage is the built-in branded "Accès
// restreint" body (#362, D8 on-by-default) rendered by the
// arenet_access_denied handler to a client with an ACTIVE CrowdSec ban,
// in place of the generic 403. Slate theme matching the other built-ins.
//
// Placeholders: the {arenet.ban.*} tokens are in TEXT position so they
// survive SanitizeErrorPageBody and are expanded at serve time by the
// handler. The contact block sits between the arenet:contact markers and
// uses {arenet.contact.*}; both the markers and the contact tokens are
// resolved at EMIT by accessdenied.ResolveContact BEFORE sanitize (so
// the form_url survives in the href — bluemonday would otherwise
// URL-encode a {placeholder} there). {http.request.uuid} is on the F42
// safe allowlist.
const arenetDefaultAccessDeniedPage = `<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Accès restreint · Arenet</title>
<style>
  body { background:#0d1117; color:#c9d1d9; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif; margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; }
  .card { max-width:560px; text-align:center; }
  .code { font-family:"SF Mono",Menlo,Consolas,monospace; font-size:96px; font-weight:600; color:#f85149; margin:0; line-height:1; letter-spacing:-2px; }
  h1 { font-size:24px; font-weight:500; margin:16px 0 8px; color:#f0f6fc; }
  p { color:#8b949e; line-height:1.5; margin:8px 0; }
  .info { margin:20px auto 0; padding:14px 18px; max-width:420px; text-align:left; background:#161b22; border:1px solid #21262d; border-radius:8px; font-size:13px; }
  .info p { margin:4px 0; color:#c9d1d9; }
  .cta { margin-top:20px; }
  .meta { margin-top:32px; padding-top:16px; border-top:1px solid #21262d; color:#6e7681; font-size:12px; font-family:"SF Mono",Menlo,Consolas,monospace; }
  a { color:#58a6ff; text-decoration:none; }
</style>
</head>
<body>
<div class="card">
  <p class="code">403</p>
  <h1>Accès restreint</h1>
  <p>Votre adresse IP a été temporairement restreinte suite à une activité suspecte détectée par notre système de protection.</p>
  <div class="info">
    <p>Raison : {arenet.ban.scenario}</p>
    <p>Détectée le : {arenet.ban.created_at}</p>
    <p>Cette restriction expirera automatiquement dans {arenet.ban.remaining} (le {arenet.ban.expires_at}).</p>
  </div>
  <!--arenet:contact--><p class="cta">Si vous pensez qu'il s'agit d'une erreur, <a href="{arenet.contact.form_url}">contactez-nous</a>. ({arenet.contact.email})</p><!--/arenet:contact-->
  <div class="meta">
    {arenet.ban.ip} · request id: {http.request.uuid}<br>
    <a href="https://github.com/barto95100/arenet">powered by Arenet</a>
  </div>
</div>
</body>
</html>`

// resolveAccessDeniedBody returns the RAW (un-sanitized, contact-
// unresolved) access-denied template body for a route (#362):
//  1. the route's chosen template's AccessDenied, if non-empty;
//  2. else the route-default template's AccessDenied, if non-empty;
//  3. else the built-in arenetDefaultAccessDeniedPage.
//
// The caller resolves the contact block (accessdenied.ResolveContact)
// and sanitizes (SanitizeErrorPageBody). There is no per-route override
// layer for access-denied — it is a template-level field only (#362
// scope lock).
// The returned bool is true when the body comes from an operator template
// (custom) rather than the built-in default, so the caller can pick the CSP
// from the same resolution that chose the body — no parallel predicate.
func resolveAccessDeniedBody(route storage.Route, templates map[string]storage.ErrorPageTemplate) (string, bool) {
	if route.ErrorPageTemplateID != "" {
		if tmpl, ok := templates[route.ErrorPageTemplateID]; ok && tmpl.AccessDenied != "" {
			return tmpl.AccessDenied, true
		}
	}
	for _, t := range templates {
		if t.IsRouteDefault && t.AccessDenied != "" {
			return t.AccessDenied, true
		}
	}
	return arenetDefaultAccessDeniedPage, false
}

// postSanitize re-prepends the `<!doctype html>` declaration
// that bluemonday strips by design (sanitize.go:241 — "DocType
// is not handled as there is no safe parsing mechanism"). The
// DOCTYPE is a static, parameter-less string ; re-adding it
// is safe because it doesn't carry user content. Without it,
// browsers fall into quirks mode and rendering of the
// operator's CSS becomes unpredictable.
//
// The check skips bodies that don't look like a full HTML
// document (operator wrote just `<h1>403</h1>`) — those don't
// benefit from a DOCTYPE prefix and browsers will quirks-render
// the fragment anyway.
func postSanitize(s string) string {
	trimmed := strings.TrimLeft(s, " \t\n\r")
	// Only re-prepend if the output starts with <html ...> — that's
	// the marker that the operator intended a full document.
	if strings.HasPrefix(strings.ToLower(trimmed), "<html") {
		return "<!doctype html>\n" + s
	}
	return s
}

// resolveCatchallBody (v2.9.10 Bug 1) picks the HTML body for the
// catch-all route emitted by catchAllRoute. Resolution order:
//
//  1. The first template in `templates` whose IsCatchallDefault is
//     true and whose Pages[404] is a non-empty string — returned
//     sanitised with the same bluemonday policy applied to per-
//     route templates.
//  2. Else arenetDefaultErrorPages[404] (the builtin branded body
//     shared with per-route 404 responses).
//
// Empty-body protection: a flagged template whose Pages[404] is
// missing or empty falls through to the builtin. The catch-all
// always serves SOMETHING — never a blank response.
//
// The templates map is the same one buildConfigJSON already builds
// from storage.ListErrorPageTemplates; resolveCatchallBody just
// re-uses it to keep the storage read count at one per reload.
// The returned bool is true when the body comes from a catch-all-default
// template (custom) rather than the built-in 404, so the caller picks the CSP
// from the same resolution that chose the body.
func resolveCatchallBody(templates map[string]storage.ErrorPageTemplate) (string, bool) {
	for _, t := range templates {
		if !t.IsCatchallDefault {
			continue
		}
		if body, ok := t.Pages[404]; ok && body != "" {
			return SanitizeErrorPageBody(body), true
		}
		break
	}
	if body, ok := arenetDefaultErrorPages[404]; ok && body != "" {
		return body, false
	}
	return "", false
}

// resolveErrorPage returns the HTML body to emit for the given
// (route, statusCode) tuple after applying the 3-layer resolution
// order. Empty result means no body is configured — caller skips
// the error route for this code (Caddy falls back to its bare
// status-line response with no body).
//
// templates is the lookup map keyed by template ID, built from
// store.ListErrorPageTemplates(). A dangling
// Route.ErrorPageTemplateID (template deleted) is treated as if
// the route had no template ref : layer 2 falls through to
// layer 3 (built-in default).
// The returned bool is true when the body comes from operator content (the
// per-route override, the route's template or the route-default template —
// layers 1-3) rather than the built-in default (layer 4). The caller picks the
// CSP (strict vs relaxed) from this SAME value, so the policy always matches
// the body that is actually served; there is no second predicate to drift (the
// #423 is403PageCustom / isAccessDeniedCustom helpers were removed for #439).
func resolveErrorPage(route storage.Route, code int, templates map[string]storage.ErrorPageTemplate) (string, bool) {
	if body, ok := route.ErrorPageOverrides[code]; ok && body != "" {
		return body, true
	}
	if route.ErrorPageTemplateID != "" {
		if tmpl, ok := templates[route.ErrorPageTemplateID]; ok {
			if body, ok := tmpl.Pages[code]; ok && body != "" {
				return body, true
			}
		}
	}
	// v2.51 — the operator's default for routes that chose nothing.
	//
	// Sits BELOW the route's own template on purpose: an explicit choice
	// must keep winning. And it is a separate flag from the catch-all
	// one, because an operator read "default catch-all page" as meaning
	// this and was surprised — the two are different decisions (an
	// unknown host may deserve a neutral 404 while real routes get the
	// branded set), and merging them would have changed behaviour under
	// existing installations without anyone asking.
	if body := routeDefaultErrorPage(templates, code); body != "" {
		return body, true
	}
	if body, ok := arenetDefaultErrorPages[code]; ok && body != "" {
		return body, false
	}
	return "", false
}

// routeDefaultErrorPage returns the body for code from the template the
// operator flagged as the route default, or "" when none is flagged or
// it defines nothing for that code.
//
// Falling through on a code the template leaves blank is deliberate: a
// template that only customises 404 and 502 should not blank out the
// other six, it should let Arenet's own pages serve them.
func routeDefaultErrorPage(templates map[string]storage.ErrorPageTemplate, code int) string {
	for _, t := range templates {
		if !t.IsRouteDefault {
			continue
		}
		if body, ok := t.Pages[code]; ok && body != "" {
			return SanitizeErrorPageBody(body)
		}
		// At most one template carries the flag (storage enforces it),
		// so there is nothing further to look at.
		break
	}
	return ""
}

// errorStaticResponseHeaders builds the static_response `headers` map for a
// self-rendered HTML error / system page. The Content-Type is always present;
// the four defence-in-depth headers (CSP + XFO + nosniff + Referrer) are always
// merged in with the given CSP. #439 generalised this from the ban-403-only
// scope of #423 to every built-in error page, the generic fallback, the
// unknown-host catch-all 404 and the maintenance 503. The caller merges any
// extra header it needs (e.g. Retry-After on the maintenance 503) into the
// returned map afterwards.
func errorStaticResponseHeaders(csp string) map[string]any {
	h := map[string]any{"Content-Type": []string{"text/html; charset=utf-8"}}
	for k, v := range securityheaders.CaddyHeaders(csp) {
		h[k] = v
	}
	return h
}

// cspForCustom returns the Content-Security-Policy for a page body: the relaxed
// policy for an operator-custom body (the error-page sanitizer lets it pull
// external stylesheets, web fonts and images), the strict policy otherwise.
// Single chokepoint so every emitter (error chain, catch-all, maintenance)
// maps the same custom flag to the same policy — the `custom` flag itself comes
// from the SAME resolver that chose the body (resolveErrorPage /
// resolveAccessDeniedBody / resolveCatchallBody / resolveMaintenancePage), so
// the CSP can never disagree with what is actually served.
func cspForCustom(custom bool) string {
	if custom {
		return securityheaders.CSPRelaxed
	}
	return securityheaders.CSPStrict
}

// buildErrorRoutesForRoute returns the httpRoute entries that
// should appear under apps.http.servers.<srv>.errors.routes for
// ONE upstream route's host set. One httpRoute per supported
// status code that has a resolvable body.
//
// Each emitted entry carries a matcher set with :
//   - Host : the route's primary host + aliases (scopes the
//     error page to THIS route's traffic ; api.example.com 403
//     doesn't fire the admin.example.com 403 template)
//   - Expression : CEL `{http.error.status_code} == <code>`
//     (dispatches by the in-flight error's status)
//
// The two fields AND-combine inside one matcherSet per Caddy
// docs. One code per route = trivial expressions + the operator
// can disable a single code without affecting the others.
func buildErrorRoutesForRoute(route storage.Route, templates map[string]storage.ErrorPageTemplate, contactEmail, contactFormURL string, logger *slog.Logger) []httpRoute {
	// AllHosts always returns at least [Host] (possibly "") so we
	// check Host explicitly. A route without a Host shouldn't have
	// made it past storage validation, but defence-in-depth keeps
	// the error route emission tight when an obscure code path
	// calls in with a half-initialised Route.
	if route.Host == "" {
		return nil
	}
	hosts := route.AllHosts()

	if route.ErrorPageTemplateID != "" {
		if _, ok := templates[route.ErrorPageTemplateID]; !ok && logger != nil {
			logger.Warn("error_pages: template ref dangling ; route falls back to built-in defaults",
				"route_id", route.ID,
				"host", route.Host,
				"missing_template_id", route.ErrorPageTemplateID,
			)
		}
	}

	out := make([]httpRoute, 0, len(storage.SupportedErrorStatusCodes)+1)
	for _, code := range storage.SupportedErrorStatusCodes {
		body, custom := resolveErrorPage(route, code, templates)
		if body == "" {
			continue
		}
		clean := SanitizeErrorPageBody(body)
		// #367: set the HTML-escaped {arenet.request.*} placeholders on
		// the Replacer BEFORE static_response expands the body.
		handle := []map[string]any{{"handler": errorvars.HandlerName}}
		// #423/#439: every built-in error page carries the defence-in-depth
		// headers (CSP, X-Frame-Options, nosniff, Referrer-Policy). The CSP is
		// strict for a built-in body and relaxed for an operator-custom one, the
		// custom flag coming from the SAME resolveErrorPage call that chose the
		// body (no parallel predicate). #439 extended this from the 403-only
		// scope of #423 to every code; XFO stays DENY uniformly (no error page
		// is embeddable).
		csp := cspForCustom(custom)
		// #362: on the 403 route, slot the access-denied handler between
		// error_vars and static_response. On an active CrowdSec ban it
		// serves the branded "Accès restreint" body and finalises; on no
		// ban it falls through to the generic 403 static_response below.
		// Contact is resolved at EMIT (ResolveContact) before sanitize —
		// see the accessdenied.Handler doc for why not at runtime.
		if code == 403 {
			adBody, adCustom := resolveAccessDeniedBody(route, templates)
			// The 403 route's CSP is relaxed if EITHER the 403 page OR the
			// access-denied body is custom, so the static_response and the
			// arenet_access_denied handler emit the SAME value on both paths.
			if adCustom {
				csp = securityheaders.CSPRelaxed
			}
			cleanAD := SanitizeErrorPageBody(accessdenied.ResolveContact(
				adBody, contactEmail, contactFormURL))
			handle = append(handle, map[string]any{
				"handler": accessdenied.HandlerName,
				"body":    cleanAD,
				"csp":     csp,
			})
		}
		handle = append(handle, map[string]any{
			"handler":     "static_response",
			"status_code": fmt.Sprintf("%d", code),
			"headers":     errorStaticResponseHeaders(csp),
			"body":        clean,
		})
		out = append(out, httpRoute{
			Match: []matcherSet{{
				Host:       hosts,
				Expression: fmt.Sprintf("{http.error.status_code} == %d", code),
			}},
			Handle: handle,
		})
	}
	// Generic fallback (empty-body-400 class fix). MUST be last: Caddy
	// evaluates errors subroutes in order, so the per-code routes above
	// win for the 8 customizable codes, and any OTHER intercepted status
	// (400, 402, 405, 409, 501, ...) falls through to this catch-all
	// instead of finalizing as a bare empty-body response. No per-code
	// Expression → matches every error status for this host; the body
	// renders the live {http.error.status_code} placeholder so one page
	// serves them all. status_code echoes the dispatched error status so
	// the client still receives the upstream's real code, not a rewrite.
	out = append(out, httpRoute{
		Match: []matcherSet{{Host: hosts}},
		Handle: []map[string]any{
			// #367: same vars-before-static_response ordering as the
			// per-code routes above.
			{"handler": errorvars.HandlerName},
			{
				"handler":     "static_response",
				"status_code": "{http.error.status_code}",
				// #439: the generic fallback always serves the built-in
				// arenetGenericErrorPage, so its CSP is always strict.
				"headers": errorStaticResponseHeaders(securityheaders.CSPStrict),
				"body":    arenetGenericErrorPage,
			},
		},
	})
	return out
}

// buildErrorRoutesForServer aggregates the per-route error routes
// for every route in `routes` whose hosts belong on this server
// (HTTP vs HTTPS — TLS-enabled routes land on the HTTPS server).
// Returns the slice ready to plug into httpServer.Errors.Routes,
// or nil if no route has any error config (the caller omits the
// Errors field entirely to keep the emitted JSON tight for the
// no-feature case).
//
// tlsScope picks which routes contribute :
//   - true  → only routes with TLSEnabled (HTTPS server)
//   - false → only routes WITHOUT TLSEnabled (plain-HTTP server)
//
// The split mirrors how the primary routes are dispatched between
// servers (httpRoutes vs httpsRoutes) in buildConfigJSON.
func buildErrorRoutesForServer(routes []storage.Route, templates map[string]storage.ErrorPageTemplate, contactEmail, contactFormURL string, tlsScope bool, logger *slog.Logger) []httpRoute {
	var out []httpRoute
	for _, r := range routes {
		if r.TLSEnabled != tlsScope {
			continue
		}
		out = append(out, buildErrorRoutesForRoute(r, templates, contactEmail, contactFormURL, logger)...)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
