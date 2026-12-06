<!-- Arenet spec — error-page placeholder audit + forensic headers (#385) — 2026-12-06 -->

# #385 — Error-page placeholder audit + forensic headers

**Target**: v2.87.3 (grouped — re-milestoned from v2.88.0, operator GO).
Born from #367 (literal `{arenet.request.*}` on the
catch-all): offered placeholders must be proven to **substitute at serve time**,
not merely appear in an emission golden.

## Investigation findings

**Offered list** (`ERROR_PAGE_PLACEHOLDERS`, `web/frontend/src/lib/api/error-templates.ts`) — 14 tokens:
`{http.error.status_code|status_text|id|message}`, `{http.reverse_proxy.status_code}`,
`{http.request.method}`, `{http.request.uri_escaped}`, `{http.request.uri.path_escaped}`,
`{arenet.request.host}`, `{arenet.request.path}`, `{http.request.uuid}`,
`{http.request.remote.host}`, `{time.now.year}`, `{system.hostname}`.

**F42 allowlist** (`safeRequestPlaceholders`, `error_pages.go:259`): `uri_escaped`,
`orig_uri_escaped`, `uri.path_escaped`, `uuid`, `method`, `remote.host`. Every other
`{http.request.*}` (incl. **all** `{http.request.header.*}`) is defanged
(`{` → `&#123;`). `{env.*}`/`{file.*}` always defanged. `{arenet.request.*}` is not
matched by the `http.request` regex → passes through, set HTML-escaped by
`arenet_error_vars` (#367).

**Forensic headers** (`user-agent`, `referer`, `x-forwarded-for`): all three are
`{http.request.header.*}` → **defanged today, none allowlisted, none offered**. Raw
reflection would be reflected-XSS (header is attacker-controlled free text). The #367
mechanism (escaped value in text position) exposes them safely.

**Serve-time test feasibility**: `caddyhttp.NewTestReplacer(req)` (replacer.go:51)
populates `{http.request.*}` from a real request; `{http.error.*}` are set by
`repl.Set(...)` at serve time (server.go:1189-1196) and can be set identically in a
test; `{arenet.request.*}` via the `arenet_error_vars` handler; `{time.now.year}` /
`{system.hostname}` from the global replacer. `repl.ReplaceKnown(...)` is the exact
call `static_response` makes — asserting on it is asserting on what the browser gets
(the errorvars tests already rely on this equivalence). No Caddy boot needed.

## Decisions

| # | Decision |
|---|----------|
| D0 | Milestone v2.88.0 → **v2.87.3** (operator GO), grouped. |
| D1 | **Audit guard = cross-boundary tripwire.** A Go test reads the TS `ERROR_PAGE_PLACEHOLDERS` list (regex-extract the tokens — the TS file is the single source of truth operators see) and, for **each** token, proves it substitutes at serve time via a real `caddy.Replacer` populated the way Caddy's pipeline does. Fails if a token is offered but stays literal (the #367/#365 bug class). |
| D2 | The serve-time replacer is built from: `NewTestReplacer(req)` (request vars) + `repl.Set("http.error.*", …)` + `repl.Set("http.reverse_proxy.status_code", …)` (mirror server.go) + `errorvars.Handler.ServeHTTP` (arenet vars). Request uses attacker-ish host/path/UA so escaped tokens are proven to carry no raw `<`. |
| D3 | **Forensic headers: expose `{arenet.request.user_agent}` and `{arenet.request.referer}`**, HTML-escaped, via `arenet_error_vars` (same proven #367 path, text position). Add both to `ERROR_PAGE_PLACEHOLDERS`. |
| D4 | **Exclude `x-forwarded-for`** by default: client-spoofable unless behind a trusted front proxy, and the real client IP is already offered as `{http.request.remote.host}` (parsed, allowlisted). Exposing an escaped XFF invites operator misinterpretation for no new safe signal. (Operator may override → trivial to add a third var.) |
| D5 | Raw `{http.request.header.*}` stays **defanged** (F42 holds — non-goal: no raw header exposure). The new vars are the *only* sanctioned header surface. |

## Guards (TDD, RED-first)

1. `G_all_offered_placeholders_substitute` — every token in the TS list expands at serve time (non-literal, non-sentinel). The core #385 tripwire.
2. `G_user_agent_escaped` — `{arenet.request.user_agent}` from a `<script>`-laced UA → `&lt;script&gt;…`, no raw `<`.
3. `G_referer_escaped` — same for `{arenet.request.referer}`.
4. `G_arenet_forensic_vars_set_on_replacer` — handler sets the new keys on the Replacer (couple handler→consumer).
5. `G_raw_request_headers_still_defanged` — `{http.request.header.user-agent}` (raw) still defanged by `neutralizeDangerousPlaceholders` (F42 non-regression).
6. `G_f42_allowlist_unchanged` — `safeRequestPlaceholders` still the 6-token set (reuse/extend `TestSafeRequestPlaceholders_AllowlistIsXSSSafe_F42`); the new vars are `arenet.*`, NOT added to the F42 allowlist.
7. `G_forensic_placeholders_offered` — the TS list contains the two new `{arenet.request.user_agent|referer}` tokens (frontend vitest or the Go extractor).

## Non-goals

- No raw/unescaped header exposure. No XFF by default (D4). No new template engine
  (errorvars stays a fixed key-setter, never Caddy `templates`). No change to the
  built-in default pages (the new vars are opt-in for custom templates).

## Verification

`go test -race ./internal/errorvars/... ./internal/caddymgr/... ./internal/api/...`,
frontend `npm run check` + the error-templates vitest. No new Caddy emission shape →
no golden; the existing emission goldens must stay byte-identical (the handler gains
two `repl.Set` calls — no JSON change, since arenet_error_vars carries no config).
