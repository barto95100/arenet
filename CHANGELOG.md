# Changelog

All notable changes to Arenet are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Each release below mirrors its GitHub release notes and git tag. Older releases
(≤ v2.83.0) are not backfilled here; see the
[GitHub releases](https://github.com/barto95100/arenet/releases) and
`docs/roadmap.md` for the earlier high-level history.

## [Unreleased]

## [2.96.0] - 2026-12-17

SvelteKit 2 → 3 frontend migration (#444). Like v2.95.1 this is build-time
only: the SvelteKit frontend is compiled and embedded via `embed.FS`, Node is
not present at runtime, and the shipped binary's runtime behaviour is
unchanged — same static SPA (`adapter-static`, `200.html` fallback), same
embedded output, same Go `spaHandler` routing and asset serving (verified by a
local smoke: deep-links `/routes`, `/security/decisions`, `/observability` and
`/admin/users` all resolve to the SPA shell).

### Security

- **Frontend advisory count to 0 (#444, #445)** — the migration and a bounded
  set of security bumps clear every remaining `npm audit` advisory (previously
  6: one high + five moderate). `@sveltejs/kit` 3.x clears the high (nine
  server-runtime advisories unreachable in the static build) and the
  `@sveltejs/adapter-static` moderate; `vitest` / `@vitest/coverage-v8`
  4.1.12 clear the `@vitest/mocker` path-traversal and code-injection
  advisories; `semver` is pinned `>=7.8.6` (ReDoS) via an override. `npm audit`
  now reports 0 vulnerabilities.

### Changed

- **SvelteKit 2 → 3 migration (#444)** — `@sveltejs/kit` 2.57 → 3.5.3,
  `@sveltejs/adapter-static` 3 → 4.0.1, `svelte` → 5.61.1, and the new kit 3
  peer `@opentelemetry/api` added explicitly. Project config moved from
  `svelte.config.js` (removed) into the `sveltekit()` plugin in
  `vite.config.ts`; `tsconfig.json` now extends `$app/tsconfig`. The `goto`
  `replaceState` option was renamed to `replace`. `vite` and
  `@sveltejs/vite-plugin-svelte` already satisfied the kit 3 peers and were
  left untouched.
- **`$lib` alias bridged via the deprecated `alias` option (#444, #447)** — kit
  3 no longer generates the `$lib` alias automatically. It is restored through
  the kit `alias` plugin option so the existing imports resolve unchanged; this
  option is deprecated in kit 3 (build warning, does not fail CI). Migrating the
  imports to the sanctioned `#lib` subpath imports is tracked in #447.
- **Obsolete `cookie` dependency override dropped (#444)** — it pinned `cookie`
  to 0.7.2 tree-wide, but kit 3 depends on `cookie` 2.x (and its named exports);
  2.x is well past the advisory the override originally guarded, and kit 3 is
  its only consumer.

## [2.95.1] - 2026-12-15

Build-toolchain maintenance only — no change to the shipped binary's runtime
behaviour. Node.js is a build-time dependency (the SvelteKit frontend is
compiled and embedded via `embed.FS`) and is not present at runtime, so the
items below affect the build host and CI only.

### Security

- **Frontend dependency audit — bounded `npm audit fix` (#445)** — a bounded
  (no `--force`, semver-respecting) audit fix on the embedded frontend's
  dependency tree takes the advisory count from 14 to 5, with 0 critical
  remaining. The transitive upgrades include `undici`, `vite`, `nanoid`,
  `browserslist`, `source-map-js` and `devalue`; the change is lockfile-only
  and leaves every `package.json` range untouched. The 5 remaining advisories
  are all in `@sveltejs/kit` / `@sveltejs/adapter-static` server-runtime code
  paths that are not reachable in Arenet's static (`adapter-static`) build;
  clearing them requires a SemVer-major migration tracked in #444 (SvelteKit
  2 → 3), targeted for v2.96.0.

### Changed

- **Docker release actions bumped to Node 24 runtime majors (#445)** — the
  release workflow's `docker/setup-buildx-action` (v3 → v4),
  `docker/login-action` (v3 → v4) and `docker/build-push-action` (v6 → v7) now
  run on the Node 24 action runtime, clearing the Node 20 deprecation warning.
  No action inputs or behaviour changed; the bump was validated end to end on
  the v2.95.1 release build (both native runners and the multi-arch manifest).
- **Node 24 build toolchain pinned (#445)** — `web/frontend/.nvmrc` pins Node
  24 and an advisory `engines` field (`"node": ">=24"`, warn-only, no
  `engine-strict`) is declared on the frontend package; CI keeps its floating
  `node-version: '24'`.

## [2.95.0] - 2026-12-11

### Security

- **Hardening headers on the remaining error and system pages (#439)** —
  extending #423, the four defence-in-depth headers (`Content-Security-Policy`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`) are now set on every self-rendered HTML page
  served on proxied hosts: the built-in error pages for 401/404/429/500/502/503/504,
  the generic fallback page, the unknown-host catch-all 404 and the maintenance
  503. The CSP is strict for built-in bodies and relaxed for an operator-custom
  page (external stylesheets, web fonts and images allowed; scripts, plugins and
  framing still blocked); the strict/relaxed choice comes from the same
  resolution that selects the body, so the policy always matches what is served.
  All header values come from the shared `securityheaders` package, so they
  cannot drift from the ban-appeal and 403 policies. `X-Frame-Options: DENY` is
  applied uniformly — the maintenance page is intentionally not embeddable. The
  `Retry-After` header on the maintenance 503 is preserved alongside. 301
  redirects (no body) and the text/plain forward-auth 503 are out of scope.

## [2.94.0] - 2026-12-11

### Changed

- **Ban-appeal control-character reject now re-renders the form (#429)** — a
  submission whose message carries a disallowed control character is no longer
  answered with a dead-end 400 page. It now re-renders the appeal form through
  the same path as a CAPTCHA miss or an empty message: status 200, a fresh
  challenge, the inline note "Your message contained characters that are not
  allowed. Please use plain text.", and nothing persisted. The visitor's text
  is echoed back with the control characters stripped (and HTML-escaped), so
  they keep the rest and can retry. The reject is reached only after a valid
  CAPTCHA, so it reveals nothing new about CAPTCHA validity.

### Security

- **Hardening headers on the ban 403 page (#423)** — the 403 "access denied"
  page served by Caddy (both the generic 403 and the branded CrowdSec "Accès
  restreint" page) now carries `Content-Security-Policy`, `X-Frame-Options:
  DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`,
  closing the gap with the ban-appeal pages (v2.91.0). The CSP is strict for the
  built-in pages (identical to the ban-appeal policy) and relaxed for an
  operator-custom error body (external stylesheets, web fonts and images
  allowed; scripts, plugins and framing still blocked), so an existing custom
  403 page does not break. The header values live in one shared place, so the
  ban-appeal and error-page policies cannot drift. Scope is the 403 page only;
  the 429 (throttle) and 503 (maintenance) pages share the same gap and are
  tracked separately.

## [2.93.1] - 2026-12-11

### Fixed

- **Ban-appeal "Apply language" button rendered as plain text (#435)** — in
  Security → Ban appeals → Custom form, the button controlling the built-in
  pages language (#422) used undefined Tailwind utilities and carried no border
  class, so it painted as unframed plain text instead of a button. It now uses
  the shared secondary button style (visible outline, distinct disabled state)
  and is disabled until the selected language actually differs from the saved
  one. UI-only; no API or built-in-page rendering change.

## [2.93.0] - 2026-12-10

### Added

- **Ban-appeal built-in pages language (#422)** — a new instance-level setting
  selects the language of the *built-in* ban-appeal pages — the appeal form, the
  confirmation, the neutral error pages and the operator decision (resolve)
  pages — between English (the default) and French. It is set from
  Security → Ban appeals, carried in the ban-appeal template config, the
  `GET`/`PUT /api/security/ban-appeals/template` payload and the backup. A custom
  template is unaffected: the operator still owns its wording. English stays the
  default and renders byte-for-byte identically to v2.92.0 — the built-in pages
  are unchanged, only their language is now selectable.

### Security

- **Strict base64 decoding of ban-appeal tokens (#425)** — `Verify` now decodes
  the signed payload and the signature with `base64.RawURLEncoding.Strict()`,
  rejecting non-canonical encodings (trailing padding bits set) that decode to
  the same bytes. This closes a token-string malleability behind the HMAC
  check; its practical impact was already nil because the signed resolve link
  is single-use by appeal state, not by token string. A legitimately signed
  token is never rejected — `Sign` always emits canonical encoding.

## [2.92.0] - 2026-12-10

### Added

- **Ban-appeal rejects an empty message (#421)** — a blank or whitespace-only
  appeal message is no longer persisted. It is rejected after the CAPTCHA via
  the same non-oracular re-render as a CAPTCHA miss (status 200, a fresh
  challenge, the inline note "Please enter a message.", nothing stored). The
  built-in form's message field also gains a client-side `required` attribute;
  the server validation stays authoritative. Note: the `ban_appeal` alerting
  source counts persisted appeals, so empty submissions — previously stored and
  counted — no longer contribute to that count; a threshold tuned to the old,
  noise-inclusive volume may read lower.
- **Ban-appeal keeps the visitor's message on a reject (#420)** — after a reject
  (CAPTCHA miss or empty message) the form now pre-fills the message field with
  the text the visitor typed, instead of clearing it. The built-in `<textarea>`
  is filled automatically; a custom template can place the new optional
  `{arenet.ban-appeal.message_value}` placeholder inside its `<textarea>`. The
  echoed value is HTML-escaped, control-stripped (newlines and tabs kept),
  trimmed and capped at the message length limit, and carries only the message
  (never the CAPTCHA fields). It is empty on the first display, so a template
  adopting it stays byte-identical to v2.91.0 on first render. The editor's
  Variables panel offers it as a 9th chip.

## [2.91.0] - 2026-12-10

### Added

- **Ban-appeal `{arenet.ban-appeal.error_message}` placeholder (#413)** — a
  custom ban-appeal form template can now show the inline failure note a visitor
  sees when a CAPTCHA retry is needed, via a new optional placeholder. It is
  never required, HTML-escaped at substitution, and empty on the first display
  (so a template adopting it stays byte-identical to v2.90.0). The built-in form
  already showed this note; custom templates previously dropped it. The editor's
  Variables panel offers it as an 8th chip with a sample value, and the preview
  renders a sample error for a custom template so operators can see where it
  lands.

### Security

- **Hardened the ban-appeal pages with response security headers** — every HTML
  response of the public `/_arenet/ban-appeal` form + confirmation and the
  operator approve/reject pages now carries a strict `Content-Security-Policy`
  (`default-src 'none'` with inline styles, `img-src 'self' data: https:`,
  `form-action 'self'`, `frame-ancestors 'none'`), plus `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. These are
  defence-in-depth behind the existing sanitizer on the admin-authored template.
  Scripts remain forbidden (no `script-src`). A custom template using an external
  web font (via `@font-face`/`@import` from a URL) is blocked by the policy — use
  system fonts or a `data:` URI; a logo hosted over https is allowed.

## [2.90.0] - 2026-12-09

### Added

- **Ban-appeal customizable confirmation page (#403 follow-up)** — operators can
  now customize the page a visitor sees after submitting an appeal, alongside
  the form template, under **Security → Ban Appeals → Custom form**
  (Confirmation page sub-tab). It renders through the same server-side sanitize
  pipeline as the form (empty → the built-in confirmation, byte-identical), with
  `{arenet.ban-appeal.success_message}`, `{arenet.request.host}` and
  `{arenet.request.path}` resolved HTML-escaped. The confirmation template rides
  backup/restore/export with the form template. Inline `<svg>` is stripped by
  the sanitizer, so the editor hint directs operators to put animations and
  modern CSS in a `<style>` block.
- **Ban-appeal custom-form field-name validation** — the form template is now
  rejected at save time unless its inputs are named `challenge`, `answer` and
  `message` (the names the submission handler reads), with an inline error
  naming the missing field. Previously a template with the right placeholders
  but wrong field names passed validation and then broke every appeal.

### Fixed

- **Ban-appeal template editor preview was too small and scrolled away** — the
  custom-form preview column is now pinned (sticky) and the preview iframe is
  bounded to one viewport, so it stays on screen while the operator scrolls a
  long template, mirroring the Settings → Error pages editor. Previously the
  preview was a short fixed-height box that disappeared as soon as the CodeMirror
  buffer grew past it (#403 follow-up).

## [2.89.0] - 2026-12-09

### Added

- **Ban-appeal customizable public form (#403)** — operators can now replace the
  built-in `/_arenet/ban-appeal` form with a custom HTML template, edited under
  **Security → Ban Appeals → Custom form**. Shipped in three phases: the backend
  render pipeline resolves + sanitizes the operator template per request, with a
  byte-identical fallback to the built-in form when unconfigured (P1, #412); a
  viewer/admin REST surface (`GET`/`PUT` plus a `POST …/preview`) that validates
  required placeholders + `method="post"` before persisting, audits saves with
  size-metadata only (never the template body, which may be operator-private),
  and round-trips through backup/restore (P2, #414); and a CodeMirror editor with
  a server-rendered sandboxed (`sandbox=""`) preview, a Variables panel for the 7
  fixed placeholders, inline required-placeholder feedback with a greyed Save, and
  a revert-to-built-in confirmation (P3, #415). The preview always renders through
  the server, so what the operator sees is byte-for-byte the sanitized form a
  visitor receives. The `{arenet.ban-appeal.error_message}` placeholder is a
  tracked follow-up (#413).
- **Ban-appeal placeholders in the alert rule editor (#411)** — the alerting rule
  editor now documents the `ban_appeal` source's template placeholders inline, so
  an operator composing a notification rule sees the available fields without
  leaving the form.

### Changed

- **Release pipeline gates on a green main CI (#407)** — `release.yml` now runs a
  `preflight` job that refuses to build or publish a release unless the `ci`
  workflow for the tagged commit concluded `success`. The workflow builds
  artefacts but runs no tests of its own, so a `v*` tag on a red main used to
  ship anyway (v2.88.0 was tagged from a main whose frontend CI had been broken
  since ban-appeal phase 3c). The gate (`scripts/require-main-green.sh`, replayed
  by `scripts/test-require-main-green.sh`) blocks on red, cancelled or missing CI
  runs and waits out an in-progress one; a `workflow_dispatch` dry-run is a no-op.

## [2.88.1] - 2026-12-08

### Added

- **Ban-appeal alert template placeholders (#405)** — the `ban_appeal` alert
  source now surfaces the signed approve/reject links, the history-UI link and
  the appeal's IP / scenario / UUID through the notification template
  (`{{.Context.approve_url}}`, `{{.Context.reject_url}}`, `{{.Context.history_url}}`,
  `{{.Context.client_ip}}`, `{{.Context.scenario}}`, `{{.Context.appeal_uuid}}`,
  plus the full `{{range .Context.pending}}` list). The flat fields mirror the
  first pending appeal; `history_url` is the always-present backstop when a
  window holds several. URLs render empty (so `{{if}}` branches skip) unless
  `ARENET_PUBLIC_URL` is set, while the IP / scenario / UUID are emitted either
  way. Finishes what #363 P3a started — the pending list was already built but
  dropped the scenario, UUID and links before they reached the template.

### Fixed

- **Ban-appeal: empty appeals from non-banned IPs (#404)** — a valid POST to
  `/_arenet/ban-appeal` was persisted even when the client IP had no active ban
  in the `decision_event` mirror, so the admin **Security → Ban Appeals**
  history filled with empty-scenario appeals from IPs that were never banned.
  Submission is now gated on an authoritative ban verdict: a provably not-banned
  IP is answered with the same neutral success page but nothing is persisted,
  while a failed lookup (degraded metrics DB) still fails open and records the
  appeal so a genuinely-banned user is never silently dropped. The not-banned
  response is byte-, header- and status-identical to a real success, so ban
  status is not leaked as an oracle.

### Documentation

- **CrowdSec: `cscli`-origin decisions and the stream delta (#397)** — the
  operator CrowdSec guide (EN + FR) now documents that a hand-added
  `cscli decisions add` is not delivered over the LAPI `/v1/decisions/stream`
  delta the decision mirror consumes — only the full fetch at startup picks it
  up. Such a decision can be absent from the `decision_event` mirror (and from
  `/security/decisions`, the branded Access-Denied page and the ban-appeal
  flow) while `cscli decisions list` still shows it as active. This is expected
  CrowdSec behaviour, not a mirror regression; the note gives the two reliable
  mirror-test paths (restart after the add, or ban via Arenet's WAF / Security
  Automation path).

## [2.88.0] - 2026-12-07

### Added

- **Self-serve ban-appeal form (#363)** — a public page at
  `/_arenet/ban-appeal` that a CrowdSec-banned client can reach (a dedicated
  exact-path route whose chain omits the bouncer gate), lets them solve an
  internal no-JS CAPTCHA and submit a short plain-text message, and records a
  pending appeal. Opt-in via `ARENET_BAN_APPEAL_ENABLED` (default off, so the
  emitted Caddy config is byte-identical until enabled). The custom
  Access-Denied page's contact link (`ARENET_CONTACT_FORM_URL`) can point here.
- **Operator notification + 1-click resolve (#363)** — a `ban_appeal`
  count-over-window alert source routes to the existing channels (never
  including the appellant's message). When `ARENET_PUBLIC_URL` is set, the
  alert carries signed approve/reject links: a GET shows a confirmation page,
  only the POST acts (prefetch-safe), and approve lifts the IP's active
  decisions via LAPI by IP (`contains=true`, so range bans are covered too).
- **Ban Appeals history UI (#363)** — Security → Ban Appeals lists appeals with
  their status, lets an admin approve/reject (session-authed, audited with the
  real actor), and rotate the link-signing key (a confirmation modal names how
  many pending links it invalidates). New `ARENET_PUBLIC_URL` config for
  building absolute links (https origin; a malformed value warns and falls back,
  never crashes boot).

### Security

- The appeal form is the only path a banned IP can reach, and is hardened
  accordingly: exact-path match (no tunneling), 2 KiB body cap, per-IP rate
  limits, HMAC-signed CAPTCHA, server-derived identity only (the authoritative
  key is the server-captured client IP — no client-supplied `decision_id`/`ip`
  is ever trusted, anti-IDOR), and no-store responses. Signed resolve links are
  single-use, 7-day-expiring, and carry a token fingerprint (never the clear
  token) into the audit log.

## [2.87.4] - 2026-12-06

### Fixed

- Access-Denied page not served for a real CrowdSec ban (#362 regression
  found in the v2.87.3 dogfood). CrowdSec LAPI returns a decision's `scope`
  capitalised (`Ip`) while `type` stays lowercase (`ban`); the mirror stored
  the scope verbatim, but the active-ban lookup compared against the
  lowercase literal `'ip'`, so a banned client was served the generic 403
  instead of the branded page. Decision scope is now normalised to lowercase
  at the single write boundary (the same fix also repairs the decisions-list
  scope filter), and legacy capitalised rows self-heal on the next boot full
  fetch ([#362](https://github.com/barto95100/arenet/issues/362)).

## [2.87.3] - 2026-12-06

### Added

- Custom **"Access Denied"** error page served to a CrowdSec-banned client in
  place of the generic 403: ban scenario, remaining duration and an optional
  contact CTA, editable from the error-page template editor
  ([#362](https://github.com/barto95100/arenet/issues/362)).
- `GET /api/v1/security/crowdsec/mirror-status` (admin): StreamBouncer
  mirror-consumer liveness — last successful LAPI poll, last decision delta, and
  the delta/emit/tombstone counters. `enabled: false` when no LAPI key is
  configured; `/healthz` is untouched
  ([#382](https://github.com/barto95100/arenet/issues/382)).
- Error-page forensic placeholders `{arenet.request.user_agent}` and
  `{arenet.request.referer}`, HTML-escaped via `arenet_error_vars`
  ([#385](https://github.com/barto95100/arenet/issues/385)).
- This `CHANGELOG.md` (Keep a Changelog) and a `CONTRIBUTING.md` documenting the
  "every PR adds a changelog line" rule
  ([#379](https://github.com/barto95100/arenet/issues/379)).

### Changed

- go-cs-bouncer `StreamBouncer.Run` now returns an error (v0.0.21); it is surfaced
  at WARN instead of being discarded. Control flow is unchanged
  ([#382](https://github.com/barto95100/arenet/issues/382)).

### Fixed

- Cross-boundary audit guard proves **every** error-page placeholder offered in the
  editor actually substitutes at serve time (not just in an emission golden) — the
  structural guard missing in #367/#365; the raw `{http.request.header.*}` forms
  stay F42-defanged ([#385](https://github.com/barto95100/arenet/issues/385)).

## [2.87.2] - 2026-12-06

### Fixed

- Error-pages editor: the preview pane is now sticky and viewport-bounded, no
  longer scrolling out of view with the code editor
  ([#390](https://github.com/barto95100/arenet/issues/390), follow-up of #386).

## [2.87.1] - 2026-11-24

### Fixed

- Catch-all routes not injecting the `{arenet.request.*}` placeholders
  ([#367](https://github.com/barto95100/arenet/issues/367) follow-up).
- Error-page editor losing changes when switching between error codes
  ([#384](https://github.com/barto95100/arenet/issues/384)).
- Error-page editor preview pane enlarged to show the full rendered card including
  the meta block ([#386](https://github.com/barto95100/arenet/issues/386)).

## [2.87.0] - 2026-11-24

### Added

- Error pages: `{arenet.request.host}` and `{arenet.request.path}` placeholders —
  HTML-escaped and safe to use alongside the F42-defanged `{http.request.*}`, shown
  readably (not percent-encoded), click-to-insert from the editor
  ([#367](https://github.com/barto95100/arenet/issues/367)).

### Security

- Host/path are rendered by a minimal `arenet_error_vars` handler (two pre-escaped
  replacer values), deliberately **not** Caddy's `templates` handler — whose
  function map (`readFile`, `httpInclude`, `env`, Sprig) would turn operator-authored
  error bodies into a secret-exfiltration / LFI / SSRF surface. The F42 defang of raw
  `{http.request.*}` is unchanged.

## [2.86.1] - 2026-11-24

### Fixed

- Allowlist delete modal stayed open (orphan dialog, empty name, silent confirm)
  after a successful delete; it now closes on success and on the no-selection path,
  and the confirm button is disabled without a selection
  ([#377](https://github.com/barto95100/arenet/issues/377)). Additive
  `confirmDisabled` prop on `ConfirmDialog` — no breaking change. Frontend only.

## [2.86.0] - 2026-11-23

### Security

- Coraza v3.7.0 → v3.8.1 (+ libinjection-go v0.3.2 → v0.3.3, transitive): the 12
  outstanding `govulncheck` advisories on Coraza drop to 0 (6 fixed in v3.8.0, 6 in
  v3.8.1). coreruleset v4.25.0 unchanged. No functional change; no API break.

### Changed

- Defensive guard: `Export`/`Import` panic on `len(allowlists) > 1` (misuse
  protection, follow-up of #364/#372). Non-regression goldens:
  `caddy.Validate` + `arenet_waf` emission byte-identical.

## [2.85.0] - 2026-11-23

### Added

- **AreNET Allowlist**: manage trusted IPs/CIDRs to exempt Security Automation bans.
  Security → Allowlists UI (SvelteKit), dedicated SQLite store (`security.db`),
  per-category scope (block / throttle / audit), stable slug, backup/restore
  (export/import, K.3 backward-compatible). INFO line `automation: ban skipped
  (allowlisted)`. Lock-free resolver (`atomic.Pointer`, rebuild on mutation).
  Fail-closed on an unreadable `security.db` (empty allowlist + WARN).

### Notes

- Covers **only** AreNET bans (`origin=arenet`); for native CrowdSec decisions /
  Community Blocklist / `cscli`, use `cscli allowlist` on the CrowdSec side.
  Option A AreNET-native (no dependency on a CrowdSec write API that does not exist
  in a release yet). Non-regression golden: nil checker = byte-identical to v2.84.5.

## [2.84.5] - 2026-11-23

### Security

- Dependency bump (no functional change): CrowdSec v1.6.3 → v1.8.1 (bouncer v0.15.0,
  go-cs-bouncer v0.0.21, go-cs-lib v0.0.25, Go 1.26.1), Caddy v2.11.7 → v2.11.9,
  go-jose/v4 → v4.1.6 (GHSA-mgcc-cww5-fp2q, JWS/ACME path). Advisories GO-2026-5641
  and GO-2026-6865 eliminated (klauspost/compress v1.20.2 pinned).

### Notes

- 12 pre-existing Coraza v3.7.0 advisories tracked separately (bumped in v2.86.0).
  Unblocks CrowdSec 1.7+/1.8+ integrations for future features.

## [2.84.4] - 2026-11-21

### Changed

- Security Automation ([#355](https://github.com/barto95100/arenet/issues/355)): the
  "decision already active in LAPI mirror" skip is now logged at **INFO** (was Debug)
  and sampled — at most one line per `(src_ip, scenario)` per 5 minutes, carrying
  `mirror_expires_at` so an operator sees when the suppressing decision clears.
- GeoIP ([#356](https://github.com/barto95100/arenet/issues/356)): the boot
  "effective config" line reports the MMDB path actually opened (env path, built-in
  `(default)`, or `disabled`) instead of a misleading `geoip_mmdb=unset`.

### Added

- `ARENET_LOG_FORMAT=json` now works — one JSON object per line via
  `slog.NewJSONHandler` ([#358](https://github.com/barto95100/arenet/issues/358));
  flag `--log-format`, env, TOML `log-format`. `text` (default) unchanged.

## [2.84.3] - 2026-11-21

### Fixed

- Error-page templates ([#365](https://github.com/barto95100/arenet/issues/365)):
  `{http.request.uri.path_escaped}` is now a supported placeholder (URL-escaped by
  Caddy → XSS-safe). The raw `{http.request.host}` / `{http.request.uri.path}` still
  render as literal text **by design** (reflected-XSS protection, F42); the editor now
  shows a note explaining it, and the stale in-code comment implying they expand is
  corrected.

### Docs

- Security Automation ([#361](https://github.com/barto95100/arenet/issues/361)): the
  Debug lines `tick read volume` (`waf=N`) and `group evaluated` (`in_window=M`) are
  documented — `waf` is a feed-health gauge over the widest window; `in_window` is the
  per-`(src_ip, source)` count compared to the threshold (`in_window ≤ waf`, not a bug).

### Guards

- `TestSafeRequestPlaceholders_AllowlistIsXSSSafe_F42` pins the exact set of unescaped
  `{http.request.*}` placeholders; a frontend mirror asserts the click-to-insert panel
  never offers a defanged reflector.

## [2.84.2] - 2026-11-21

### Fixed

- `ARENET_LOG_LEVEL` is now honoured. Previously the handler level was derived from
  `ARENET_DEV` alone, so a production boot stayed at Info and `ARENET_LOG_LEVEL=debug`
  did nothing (making the v2.84.1 Debug instrumentation unreachable in production).

### Changed

- New `--log-level` flag / `ARENET_LOG_LEVEL` env / `log-level` TOML key (`debug`,
  `info`, `warn`, `error`; precedence flag > env > file > default). The boot "Arenet
  starting" line now carries `log_level=<effective>`. The systemd unit comment for
  the phantom `ARENET_LOG_FORMAT=json` (then read nowhere) is corrected (tracked #358).

### Docs

- `docs/operations/env-vars.md` documents `ARENET_LOG_LEVEL`.

## [2.84.1] - 2026-11-21

### Changed

- Security Automation ban observability (ban logic unchanged): INFO
  `automation: ban pushed` on every successful push to CrowdSec LAPI (scenario,
  source IP, trigger count, duration); Debug `tick read volume` and `group evaluated`
  to localise where a burst stops short of a ban.

### Added

- `G7` permanent end-to-end guard: the real forwarder → VolumeTracker → trigger →
  writer chain fires exactly one ban with no MMDB present, and fails if the forwarder
  ever stops feeding the tracker.

### Notes

- Resolves the "0 ban" ambiguity between a broken chain and a legitimate skip. Gotcha:
  after `cscli decisions delete`, allow ~5-7 min for the delete to propagate to the
  streaming-bouncer `decision_event` mirror before re-testing the same source
  (tracked #355). Follow-ups #355, #356.

## [2.84.0] - 2026-11-20

### Added

- Security Automation ban observability: in-UI recent bans + Country/AS enrichment
  ([#353](https://github.com/barto95100/arenet/pull/353)).

## [2.83.1] - 2026-11-20

### Fixed

- Security Automation: count pre-LRU request volume for the threshold check, so a
  burst from a single vector can reach `threshold ≥ 2` (the LRU dedupe previously
  collapsed rows before the counted table)
  ([#352](https://github.com/barto95100/arenet/pull/352)).

[Unreleased]: https://github.com/barto95100/arenet/compare/v2.96.0...HEAD
[2.96.0]: https://github.com/barto95100/arenet/compare/v2.95.1...v2.96.0
[2.95.1]: https://github.com/barto95100/arenet/compare/v2.95.0...v2.95.1
[2.95.0]: https://github.com/barto95100/arenet/compare/v2.94.0...v2.95.0
[2.94.0]: https://github.com/barto95100/arenet/compare/v2.93.1...v2.94.0
[2.93.1]: https://github.com/barto95100/arenet/compare/v2.93.0...v2.93.1
[2.93.0]: https://github.com/barto95100/arenet/compare/v2.92.0...v2.93.0
[2.92.0]: https://github.com/barto95100/arenet/compare/v2.91.0...v2.92.0
[2.91.0]: https://github.com/barto95100/arenet/compare/v2.90.0...v2.91.0
[2.90.0]: https://github.com/barto95100/arenet/compare/v2.89.0...v2.90.0
[2.89.0]: https://github.com/barto95100/arenet/compare/v2.88.1...v2.89.0
[2.88.1]: https://github.com/barto95100/arenet/compare/v2.88.0...v2.88.1
[2.88.0]: https://github.com/barto95100/arenet/compare/v2.87.4...v2.88.0
[2.87.4]: https://github.com/barto95100/arenet/compare/v2.87.3...v2.87.4
[2.87.3]: https://github.com/barto95100/arenet/compare/v2.87.2...v2.87.3
[2.87.2]: https://github.com/barto95100/arenet/compare/v2.87.1...v2.87.2
[2.87.1]: https://github.com/barto95100/arenet/compare/v2.87.0...v2.87.1
[2.87.0]: https://github.com/barto95100/arenet/compare/v2.86.1...v2.87.0
[2.86.1]: https://github.com/barto95100/arenet/compare/v2.86.0...v2.86.1
[2.86.0]: https://github.com/barto95100/arenet/compare/v2.85.0...v2.86.0
[2.85.0]: https://github.com/barto95100/arenet/compare/v2.84.5...v2.85.0
[2.84.5]: https://github.com/barto95100/arenet/compare/v2.84.4...v2.84.5
[2.84.4]: https://github.com/barto95100/arenet/compare/v2.84.3...v2.84.4
[2.84.3]: https://github.com/barto95100/arenet/compare/v2.84.2...v2.84.3
[2.84.2]: https://github.com/barto95100/arenet/compare/v2.84.1...v2.84.2
[2.84.1]: https://github.com/barto95100/arenet/compare/v2.84.0...v2.84.1
[2.84.0]: https://github.com/barto95100/arenet/compare/v2.83.1...v2.84.0
[2.83.1]: https://github.com/barto95100/arenet/compare/v2.83.0...v2.83.1
