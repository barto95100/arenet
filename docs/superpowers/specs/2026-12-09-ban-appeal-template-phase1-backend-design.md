<!-- Arenet spec — #403 Ban Appeal customizable form, Phase 1 (backend core). -->

# #403 Ban Appeal customizable form — Phase 1: backend render pipeline

**Issue:** #403. **Target:** v2.89.0. **Phase:** 1 of 3 (security-critical).
**Status:** spec → GO → guards (RED) → impl → PR → **deep security review**.
**Découpage GO'd:** P1 backend → P2 API+backup → P3 frontend editor. P4
(built-in rebranding) reportée v2.89.1+.

## Goal

Make the public ban-appeal form page (`GET /_arenet/ban-appeal`) rendered from
an **operator-supplied HTML template** instead of the frozen Go string. When no
template is configured, fall back to the **current built-in, byte-identical**
(zero regression). All Phase-2/#404 security invariants of the handler are
preserved unchanged. **Backend only** — no API endpoint, no UI, no backup wiring
(those are P2/P3). The template can only be set in P1 via the storage layer /
tests; the operator cannot yet edit it (that is P2+P3), so P1 ships dark.

Out of P1 (→ P2): REST GET/PUT, OpenAPI, audit event, preview endpoint,
backup/restore. (→ P3): CodeMirror editor, Variables panel, settings page, i18n.
(→ P4): a redesigned built-in default honoring the AreNET design system.

## Why per-request Go resolution, not emit-time (GO'd architectural finding)

Error pages resolve placeholders at **config-emit time** because they are static
and served by Caddy `static_response`. The ban-appeal form **cannot**:

1. The CAPTCHA (`a`, `b`, signed `token`) is minted **fresh on every GET**
   (`handler.go:146-162`). It is not knowable at config-build time.
2. Several placeholders land in **attribute position**, which bluemonday mangles
   (`{` → `%7B`, memory bluemonday-mangles-placeholders): `action_url`
   (`<form action>`), `captcha_token` (`<input value>`), `message_maxlen`
   (`<textarea maxlength>`).

Therefore the handler itself, per GET, does: **load template → substitute ALL
placeholders (incl. the fresh CAPTCHA) → sanitize → serve** (resolve-first, the
same ordering rule error-pages uses at emit, applied here at serve time). Cost is
negligible: the GET path is already rate-limited (30/10 min per IP,
`getMaxPerWindow`).

## Architecture

- **Storage (main BoltDB singleton, mirror of `MaintenancePageConfig`).** New
  `storage.BanAppealTemplateConfig` in a new `bucketBanAppealTemplate`, single
  key `"config"`, with `GetBanAppealTemplateConfig` / `PutBanAppealTemplateConfig`
  (precedent: `storage/maintenance_page_config.go:49,70`). Fields:
  - `FormHTML string` — the custom form-page template. Empty → built-in fallback.
    Cap: **≤ 64 KiB** (generous for one styled page incl. a `<style>` block and a
    small data-URI logo; 40× the built-in; far from the 1 MiB error-page cap, so
    an obese template cannot spam the P3 editor/preview).
  - `SuccessMessage string` — operator confirmation text. **Plain text** (not
    HTML), `html.EscapeString` applied on every insertion, ≤ 500 chars (aligned
    with the appeal-message cap). Empty → confirm page keeps today's built-in
    wording byte-identical.
  - `validate()` enforces the caps + the **required-placeholder** rule (§D2).
  The template is UI-editable config, so it belongs in the main DB (where backup
  lives), **not** on the banappeal `security.db`.
- **Seam into the handler (mirror of the existing `atomic.Pointer` seams).** New
  `banappeal.TemplateProvider` seam — `SetGlobalTemplateProvider(func() BanAppealTemplate)`
  / `GlobalTemplateProvider()`. Returns the current config snapshot (FormHTML +
  SuccessMessage), or a zero value. Installed at boot by cmd/arenet from the main
  `storage.Store` (next to `SetGlobalStore`, main.go:1528). nil/zero →
  built-in. The handler stays fully decoupled (it already gets everything via
  seams).
- **Dedicated sanitizer, inside `internal/banappeal` (D1).** `caddymgr` already
  imports `banappeal` (manager.go:80), so `banappeal` **cannot** import `caddymgr`
  (cycle) — `caddymgr.SanitizeErrorPageBody` is unreachable, and D1 wants a
  dedicated policy anyway. New `internal/banappeal/sanitize.go`: `banAppealSanitizer`
  = a bluemonday policy scoped to a styled HTML form (see §Sanitizer policy).
- **No Caddy route change.** The `/_arenet/ban-appeal` route already exists
  (manager.go:4197) and is untouched. P1 changes only the handler's render path +
  storage + seam + cmd wiring. **No config golden** — the non-regression
  instrument is HTML-output byte-identity, not emitted JSON.

### Render pipeline (serve time, per GET)

`serveForm` and `rejectForm` change from calling `formPage(...)` to:

1. `tpl := GlobalTemplateProvider()` snapshot.
2. If `tpl.FormHTML == ""` → **built-in `formPage(a, b, token, note)`,
   unchanged** → return (byte-identical fallback, no sanitize pass).
3. Else: `resolved := substitutePlaceholders(tpl.FormHTML, vals)` where `vals`
   are the 7 placeholder values (HTML-escaped per position), including the fresh
   `a`, `b`, `token`, and the optional `note`.
4. `safe := banAppealSanitizer.Sanitize(resolved)` → `writeHTML(w, 200, safe)`.

The POST path (`serveSubmit`) is **unchanged** except that `confirmPage()` uses
`tpl.SuccessMessage` when set (escaped), else today's default text. Every
security check in `serveSubmit` (body cap, CAPTCHA verify, rate limit, control-
char reject, #404 not-banned drop, server-derived identity) is **untouched**.

## Placeholders (fixed set of 7 — D4, aligned with the issue)

| Placeholder | Value (P1) | Position | Resolution |
|---|---|---|---|
| `{arenet.request.host}` | `r.Host` | text (attacker-influenced) | escaped, serve time |
| `{arenet.request.path}` | `r.URL.Path` | text (attacker-influenced) | escaped, serve time |
| `{arenet.ban-appeal.message_maxlen}` | `maxMessageChars` (500) | attribute | int → escaped, serve time |
| `{arenet.ban-appeal.captcha_question}` | `"a + b"` | text | escaped, serve time |
| `{arenet.ban-appeal.captcha_token}` | signed token (fresh/GET) | attribute | escaped, serve time |
| `{arenet.ban-appeal.action_url}` | `MountPath` constant | attribute | escaped, serve time |
| `{arenet.ban-appeal.success_message}` | `tpl.SuccessMessage` (or default) | text | escaped, serve time |

- **No Go template engine** (repo convention: literal substitution + escaping,
  as errorvars/accessdenied). Substitution via a fixed map, `html.EscapeString`
  on every value **before** substitution, then the sanitizer runs on the whole
  document (attribute placeholders are now real escaped values, so bluemonday
  validates them instead of mangling a `{…}` token — the whole point of
  resolve-before-sanitize).
- Request-reflected `host`/`path` are escaped at substitution AND pass through the
  sanitizer, so they cannot break out of text or attribute context.

## Sanitizer policy — `banAppealSanitizer` (D1, dedicated)

Base `bluemonday.UGCPolicy()` + `AllowStyling()` + the error-page document
elements (`style`, `head`, `html`, `body`, `meta`, `title`) + `AllowUnsafe(true)`
so a `<style>` block survives (same rationale as `errorPageSanitizer`), **PLUS**
the form elements the appeal page needs, scoped tight:

- `<form>`: `method` (**`post`/`get` only**), `action`, `accept-charset`
- `<input>`: `type` (**`text`/`hidden`/`submit` only** — no `file`, `password`,
  `image`, `color`, …), `name`, `value`, `id`, `required`, `inputmode`,
  `autocomplete`, `maxlength`, `placeholder`
- `<textarea>`: `name`, `id`, `rows`, `maxlength`, `placeholder`
- `<button>`: `type` (**`submit`/`button` only** — no `reset`)
- `<label>`: `for`

The `input[type]` / `button[type]` / `method` allow-lists are enforced via
bluemonday `AllowAttrs(...).Matching(regex).OnElements(...)` so a disallowed value
drops the attribute (guard `G_sanitize_restricts_input_type_whitelist`:
`type="file"` → stripped). A `javascript:` URL in `action` (or any href) is
rejected by bluemonday's default URL-scheme policy (http/https/mailto only) — we
rely on that default and assert it, we do not `AllowURLSchemes` anything wider.

`<script>`, `<iframe>`, `<object>`, `<embed>`, and all `on*` event-handler
attributes are **never** allow-listed → stripped (guards
`G_sanitize_strips_script_tag`, `G_sanitize_strips_handler_attrs`). The template
is admin-authored (admin RBAC in P2) but served on the **public** surface, so the
sanitizer is the defense against an operator pasting an XSS payload that would
execute in a banned visitor's browser. The policy is **dedicated** (not an
extension of `errorPageSanitizer`) so widening the form surface can never
accidentally weaken error pages (D1).

## Decisions (locked)

- **D1 — dedicated `banAppealSanitizer`.** ✅ Own policy in `internal/banappeal`.
- **D2 — strict save-time validation, actionable message.** ✅ `validate()`
  rejects a non-empty `FormHTML` that is missing any **required** placeholder or
  the POST method, with a specific message: `ban-appeal template: missing
  required placeholder {arenet.ban-appeal.captcha_token}` / `... requires a
  method="post" form`. Required set: `captcha_token`, `captcha_question`,
  `action_url`, and a `method="post"` (case-insensitive substring check — a form
  with no captcha field would silently always-reject every appellant). Caps:
  `FormHTML` ≤ 1 MiB, `SuccessMessage` ≤ 500 chars (mirror error-template caps).
- **D3 — fallback byte-identical.** ✅ Empty `FormHTML` → the current
  `formPage(...)` output, unchanged, no sanitize pass. Guard
  `G_fallback_byte_identical_when_unset` (sha256 over the rendered body).
- **D4 — fixed 7-placeholder set.** ✅ Exactly the issue's list; any other `{…}`
  is passed through as literal text by substitution and then sanitized.

## D5 `success_message` — GO'd (sibling config field)

A sibling `SuccessMessage string` field on the config (constraints in §Storage):
(a) the text the built-in confirm page shows after a successful POST (plain text,
`html.EscapeString`, empty → today's default byte-identical), and (b) the value
the `{arenet.ban-appeal.success_message}` placeholder resolves to inside the form
template. Honors all 7 placeholders without templating the confirm page (no scope
creep), keeps one global config object, and the confirm page stays security-
neutral (escaped text + built-in minimal chrome).

## Security invariants preserved (unchanged from P2/#404 — guarded)

- **No GET oracle:** the form is identical whether or not the IP is banned; the
  render path does **no** ban lookup. A custom template cannot introduce one.
- **#404 not-banned drop stays indistinguishable:** the POST success/drop paths
  are untouched; `confirmPage()` (with or without `SuccessMessage`) is returned
  identically for a real persist and a not-banned drop. Guard
  `G_not_banned_response_still_indistinguishable`.
- **No bouncer-gate dependency reintroduced:** P1 touches no route/emission.
- **Body cap, rate limit, control-char reject:** all in `serveSubmit`, untouched.
  A custom template does not exempt any of them. Guards `G_body_cap_still_2kib`,
  `G_rate_limit_still_enforced`.

## Guards (TDD, RED-first) — security-weighted

Rendering (`internal/banappeal`, httptest + direct render):
- `G_fallback_byte_identical_when_unset` — no template configured → GET body
  sha256 == current built-in `formPage` output. **The non-regression instrument.**
- `G_attr_placeholder_survives_sanitize` — a custom template with
  `{arenet.ban-appeal.action_url}`/`{...captcha_token}`/`{...message_maxlen}` in
  attribute position renders a **working** `action="/_arenet/ban-appeal"`,
  `value="<real token>"`, `maxlength="500"` after sanitize (no `%7B`). **The key
  fix against bluemonday.**
- `G_captcha_token_always_fresh_per_GET` — two GETs with a custom template → two
  **different** rendered tokens (freshness survives templating).
- `G_sanitize_strips_script_tag` — a custom template containing `<script>` →
  rendered output has no `<script>`.
- `G_sanitize_strips_handler_attrs` — a custom template with `onload=`/`onclick=`
  → rendered output has no `on*` handler attribute.
- `G_sanitize_restricts_input_type_whitelist` — a custom template with
  `<input type="file">` (and a `<button type="reset">`, `method="dialog">`) →
  the disallowed `type`/`method` values are stripped.
- `G_placeholder_values_escaped` — a hostile `Host`/path reflected via
  `{arenet.request.host}` is HTML-escaped, cannot break context.
- `G_success_message_resolves_in_form_placeholder` — a custom template using
  `{arenet.ban-appeal.success_message}` renders the stored `SuccessMessage`,
  HTML-escaped.
- `G_success_message_escaped_in_confirm_page` — a `SuccessMessage` containing
  `<script>` renders escaped on the confirm page (no live tag).

Validation (`storage`, unit):
- `G_no_captcha_placeholder_breaks_save` — `PutBanAppealTemplateConfig` with a
  `FormHTML` lacking `{arenet.ban-appeal.captcha_token}` is rejected with the
  specific actionable message; same for a missing `method="post"`.

Security non-regression (`internal/banappeal`, httptest):
- `G_not_banned_response_still_indistinguishable` — with a custom template, a
  not-banned POST still returns byte-identical to a real-persist success.
- `G_rate_limit_still_enforced` — over-limit GET/POST with a custom template →
  429, no row.
- `G_body_cap_still_2kib` — POST body > 2 KiB with a custom template → rejected.

Each reinjection restored via `cp` (never `git checkout`); commit before
injecting. No golden config (P1 changes no emission).

## Non-goals (P1)

REST endpoint, OpenAPI, audit event, preview endpoint, backup/restore (P2);
CodeMirror editor, Variables panel, settings page, i18n, iframe preview (P3);
redesigned built-in default (P4). No multi-template / per-vhost (single global
config, issue non-goal). No new external dep (bluemonday already vendored).

## Validation

`gofmt -s`, `go vet ./...`, `go test -race -count=1 ./internal/banappeal/...
./internal/storage/... ./cmd/arenet/...`. Frontend untouched. PR dédiée P1 → CI
→ ping review approfondie sécurité. No merge without explicit GO. No P2 before P1
merged.
