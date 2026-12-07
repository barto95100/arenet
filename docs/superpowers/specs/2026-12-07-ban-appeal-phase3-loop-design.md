<!-- Arenet spec — #363 Ban Appeal, Phase 3 (operator loop). -->

# #363 Ban Appeal — Phase 3: operator loop (notify · resolve · history)

**Issue:** #363. **Target:** v2.88.0 (tag after P3). **Phase:** 3 of 3.
**Status:** spec → GO → guards → impl → PR(s) → review → merge → tag.
Builds on P1 (store + signer, merged) and P2 (public intake, merged).

## Goal

Close the loop: notify the operator a new appeal landed, let them approve
(→ unban) or reject it, and give them a history view. Approve re-resolves the
ban dynamically from LAPI by IP (Q6: covers scope=range too; the mirror may lag).

## Proposed sub-split (recommended: 3 PRs for incremental GO + review)

- **P3a — alert source + store count.** `source_ban_appeal` count-over-window +
  a `CountSince` store method + frontend RuleModal mirror + i18n + wire test.
  Small, additive, no security surface.
- **P3b — signed resolve action (security-sensitive).** The HMAC 1-click
  approve/reject: a public data-plane action route + the LAPI unban-by-IP. This
  is the privileged surface — its own focused review (like P2).
- **P3c — History UI.** SvelteKit page under Security → Ban Appeals + its admin
  API (list + resolve-from-UI).

If you prefer one PR, say so; I recommend three. No merge without GO between each.

## P3a — alert source (count-over-window)

The alerting pipeline is poll-only (30s); the idiomatic fit is persist-then-count
(like `waf_event_rate`). No push event.

- New store method `(*banappeal.Store) CountSince(ctx, t time.Time) (int, error)`
  — rows with `created_at >= t`. Also `CountPendingSince` if useful for the rule.
- `internal/alerting/source_ban_appeal.go`: `Name()="ban_appeal"`,
  `ValidateParams` (a `window` duration param, default 10m), `Read` returns a
  `FloatValue(count)` over the window, with `Labels`/`Context` carrying the most
  recent appeal's `client_ip`, `scenario`, `appeal_uuid` and submitted count.
  Degraded-mode nil-tolerant (nil store → boot-degraded error, not panic),
  registered in `cmd/arenet/main.go` only when `banAppealStore != nil`.
- **Threshold/window (D3 cadré):** the WINDOW is a source param (default 10m);
  the THRESHOLD is the operator's rule field (suggested default 1 — "tell me
  about any appeal"; or 5 for "a burst"). No new env var — consistent with the
  other count sources, which carry no env default. The operator routes the
  event to an existing channel (webhook/email/discord); the alert payload
  includes the appeal `client_ip`/`scenario`/`appeal_uuid` and, once P3b exists,
  the signed approve/reject links.
- Frontend friction (hand-mirrored): add `ban_appeal` to the hardcoded
  `SOURCES` list + `SourceName` union in `RuleModal.svelte`, its param sub-form,
  i18n keys in BOTH `en.json`/`fr.json`, and the `wire_coverage_test` set.
- **NB (Ludo decision):** this is the *appeal-submitted* notification (low
  volume, actionable) — NOT a per-ban notification, which stays out.

## P3b — signed 1-click resolve (security-sensitive)

The operator receives (in the alert) a signed link per appeal. Clicking it lets
them approve (→ unban) or reject WITHOUT an admin session — the HMAC signature is
the capability. It must be reachable from the operator's email on their own
machine, so it lives on the **data plane** (the admin API is loopback:8001,
unreachable externally), as a second dedicated exact-path route, same no-gate
treatment as the appeal form.

- **Token:** `store.Sign({appeal_uuid, action}, 7d)` (P1 signer) — one token per
  (appeal, action), minted when the alert fires. `action ∈ {approve, reject}`.
- **Routes (two exact paths, both no-gate, Terminal, MatchExact):**
  `/_arenet/ban-appeal/approve` and `/_arenet/ban-appeal/reject` (or one
  `/_arenet/ban-appeal/resolve` reading action from the verified token — leaning
  one path, action from token, so the URL carries no mutable action field).
- **GET shows a confirmation page; only POST mutates.** Critical: email clients
  and security scanners prefetch GET links — a GET must NEVER unban. GET renders
  "Approve / Reject appeal from <ip>? [Confirm]"; the Confirm POST (carrying the
  token) performs the action. Signed-link → GET confirm → POST act.
- **Action:** verify token (constant-time, expiry) → `store.Resolve(uuid,
  status, "signed-link")` (single-use: a replayed/already-resolved link →
  `ErrNotPending` → neutral "already handled" page). On **approve**: resolve the
  ban dynamically — `GET /v1/decisions?ip=<appeal.client_ip>` via the watcher JWT
  (reuse `lapiWithJWT`, `crowdsec_scenarios.go:449`), then `DELETE
  /v1/decisions/:id` for each returned id (reuse `deleteDecisionOnLAPI`,
  `crowdsec_decision_delete.go:197`). **Never** an id from the link — only the
  server-stored `client_ip` (anti-IDOR, Q6: LAPI's ip filter covers range bans).
  Audit each delete (`audit.ActionCrowdSecDecisionDelete`).
- **Hardening:** rate-limit per IP (reuse the P2 limiter pattern), the uint-id
  parse guard (`crowdsec_decision_delete.go:64`) on every LAPI id, no reflection
  of any request value into the LAPI path, no-store, neutral pages. This is a
  privileged public endpoint → **focused security review**, like P2.

## P3c — History UI

- Admin API (chi, authenticated, OpenAPI-documented, `x-arenet-role: admin`):
  `GET /api/v1/security/ban-appeals` (list, paginated) and `POST
  /api/v1/security/ban-appeals/{uuid}/resolve` {action} (resolve from the UI,
  same unban-by-IP logic as P3b, but session-authenticated). Also the admin
  rotate endpoint for the signing seed (`POST .../ban-appeals/rotate-key`,
  deferred from P1).
- SvelteKit page **Security → Ban Appeals** (mirror the Allowlist UI #364):
  list with status (pending/approved/rejected), appellant IP, scenario, message
  (HTML-escaped), timestamps; approve/reject actions; empty/loading/error states.
  i18n FR/EN.

## Guards (RED-first, per sub-phase)

- P3a: `CountSince` window correctness; source `Read` returns the count +
  Labels/Context; degraded nil-store; frontend source-list mirror + i18n parity.
- P3b: **`G_get_does_not_mutate`** (a GET on the action path never resolves/
  unbans — the prefetch guard); signed-token verify/expiry/single-use at the
  handler; approve calls unban-by-IP with the STORED ip only (forged link id
  ignored); reject resolves without touching LAPI; rate-limit; no-store; neutral
  pages. caddy.Validate on the new route; `G_action_routes_omit_crowdsec`.
- P3c: wire-the-JSON test on both admin endpoints (test the wire, not the
  struct); OpenAPI entry present (openapi_test); resolve-from-UI unban-by-IP;
  frontend component states.

## Q6 recadré (from P2 review)

Approve resolves active decisions from **LAPI by IP** (`?ip=`), NOT from the
mirror — so a `scope=range` ban covering the appellant's IP is lifted even
though the mirror's `scope='ip'` lookup never showed its scenario. IPv6 capture
verified in the P2 dogfood.

## Locked review directives (operator GO)

**P3a (email/payload safety):**
- The alert source MUST NOT emit the free-text appeal **message** in
  Labels/Context — it is user-controlled (XSS if mis-escaped in a template,
  PII leak if pushed to Slack/Discord/webhook). The source emits only
  `client_ip`, `scenario`, `appeal_uuid`, and the count. Any email template
  shows a "view history" link to the P3c UI, never the message body.
- In P3b the alert carries **two distinct buttons** (approve / reject), each a
  different signed token, even though both hit the single `/resolve` path.
- Ordering reality: P3a's payload is minimal (count + ip/scenario/uuid); the
  signed action links arrive with P3b and the history link with P3c.

**P3b additional guards (GO'd):**
- `G_confirmation_page_shows_action_and_target_ip` — GET renders "about to
  [approve|reject] the appeal from <ip>".
- `G_post_second_time_returns_error` — single-use via `store.Resolve`
  (store-enforced since P1).
- `G_resolve_route_same_rate_limit` — same no-gate + rate-limit treatment as
  `/_arenet/ban-appeal`.
- `G_expired_token_rejected_before_store_resolve` — short-circuit BEFORE
  touching the store (no timing/state leak).
- `G_token_action_not_from_url` — action comes from the verified token, never
  the URL or body.
- `G_token_target_ip_bound` — the target IP is bound IN the token, immutable;
  the unban uses that stored/token IP, never a request value.

**P3c directives:**
- Rotate-seed is a button behind a confirmation modal: "This invalidates ALL
  pending appeal links (N pending)." No accidental click.
- CSRF protection on admin mutations: list = GET, resolve = POST with the CSRF
  guard (`internal/api/csrf.go`).

## Non-goals (P3)
Prometheus metrics (future), SVG/image CAPTCHA (future), the hard `/_arenet/*`
path-reservation validation gate (separate chore), appeal variants for
WAF/country/throttle (CrowdSec bans only, #362 scope).

## After P3 merged
Tag v2.88.0 → release (binaries + checksums + Docker + curated notes, same
CHANGELOG-cut procedure) → close #363 + milestone → dogfood → GO → single prod
bascule srv2009298 v2.86.1 → v2.88.0 + HACF smoke. No tag/bascule without GO.
