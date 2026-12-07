<!-- Arenet spec — #363 Ban Appeal, Phase 2 (public intake). -->

# #363 Ban Appeal — Phase 2: public intake (form + bouncer exception)

**Issue:** #363. **Target:** v2.88.0. **Phase:** 2 of 3 (security-critical).
**Status:** spec → GO → guards (RED) → impl → PR → **deep security review**.
Builds on Phase 1 (`internal/banappeal` store + signer, merged).

## Goal

Serve a public form at **`/_arenet/ban-appeal`** that a **CrowdSec-banned IP can
reach**, lets the appellant solve an internal CAPTCHA and submit a short message,
and persists a `pending` appeal row (Phase 1 store). This is the single path a
banned IP can reach, so it is the whole attack surface — hardened accordingly.

Out of P2 (→ P3): the alert source, the signed unban/reject action, the History
UI, the admin rotate endpoint, and wiring `{arenet.contact.form_url}` default to
this path.

## Architecture

- **Dedicated data-plane route**, emitted **before** the main route (precedent:
  `buildAuthPassthroughRoute`, manager.go:4145), `Terminal: true`, matched on
  Host + **exact path** `/_arenet/ban-appeal` (`matcherSet.Path` with MatchExact,
  manager.go:1385). Its handler chain **OMITS the `crowdsec` gate** (and the
  other perimeter gates) — that omission IS the bouncer exception. Chain =
  `[metrics, rate_limit(per-path zone), arenet_ban_appeal]`.
- **New Caddy handler `arenet_ban_appeal`** (`internal/banappeal/handler.go`,
  module `http.handlers.arenet_ban_appeal`), same recipe as
  accessdenied/errorvars (value-receiver CaddyModule, init RegisterModule,
  process-wide atomic.Pointer seams installed by cmd/arenet). Seams it needs,
  all installed at boot: the Phase 1 `*banappeal.Store` (Create + Sign/Verify),
  the existing active-ban lookup (`observability.ActiveBanForIP` via the
  accessdenied `ActiveBanLookup` seam), the client-IP seam, and an in-process
  rate limiter.
- **Feature toggle:** the route is emitted only when CrowdSec is enabled AND the
  feature flag is on (`ARENET_BAN_APPEAL_ENABLED`, default off in P2 so nothing
  changes until the operator opts in; a settings toggle can follow in P3). When
  off: byte-identical config (non-regression golden).

### Request flow
- **GET** `/_arenet/ban-appeal`: resolve the client IP's active ban
  (`ActiveBanForIP`) for display context (scenario, remaining); render a
  server-side HTML form (no JS required) embedding a **fresh signed CAPTCHA
  challenge token**. `Cache-Control: no-store` (see below). No active ban → a
  neutral "no active restriction found" page, still no stack/info leak.
- **POST**: enforce body cap → parse form → verify CAPTCHA → rate-limit →
  **re-resolve the ban server-side from the client IP** (never trust a
  client-supplied decision_id) → `Store.Create` with the server-resolved
  `decision_id`/`scenario` + the sanitized message → confirmation page. All
  failures return a neutral page, no detail leak.

## The 4 annex points (cadré)

- **(1) Message format → plain text only, ≤ 500 chars (user-facing).** The POST
  handler rejects control characters (except newline/tab), does not interpret
  HTML, and caps at 500 chars before the Phase 1 store's 1000-rune backstop. The
  message is **never** reflected to any client; P3 renders it HTML-escaped in the
  admin UI only. 500 chars keeps the whole body comfortably under the 2 KiB cap
  even multibyte.
- **(2) Anti-replay → ONE mechanism (confirmed), via the generic signer, no
  session.** The signed CAPTCHA challenge token `{answer, salt, exp}` (Phase 1
  `Sign`) is the single freshness/anti-automation proof — no cookie, no session
  store (a public form reachable by banned IPs should carry no session infra).
  Replay within the token's short TTL is bounded by the rate limits, not a
  stateful consumed-token table. Short TTL = **10 min**. (If stronger single-use
  is ever wanted, a consumed-nonce table can be added later — deferred, not P2.)
- **(3) Form-page cache → `Cache-Control: no-store` + `Pragma: no-cache`.** Each
  GET embeds a fresh, expiring challenge, so the page must never be cached by the
  browser or an intermediary. Applied to both the GET form and the POST response.
- **(4) Rate-limit → BOTH per-IP and per-decision_id (confirmed).** In-process
  sliding-window limiter inside the handler: per client IP (bounds total
  submissions from one source) AND per resolved decision_id (bounds how many
  times one ban can be appealed). Plus the route's own Caddy per-path `rate_limit`
  zone as outer defense-in-depth. Defaults: a few submissions / 10 min per key
  (exact numbers in impl, named consts). The CAPTCHA GET is cheaper-limited than
  the POST.

## Decision for the operator (deep-review item) — D-P2 perimeter

The appeal route deliberately drops the CrowdSec gate (the whole point). **Reco:
also drop the other perimeter gates (country-block, IP-filter, WAF) on this one
exact path**, because (a) the appellant is already fenced and the page must be
reachable, (b) WAF/CRS would false-positive on free-text appeal messages, and
(c) the handler does its own strict validation (exact-path, body cap, plain-text,
CAPTCHA, rate-limit, no input reflected into any LAPI path — reuse the uint-id
parse guard discipline, crowdsec_decision_delete.go:64, in P3). The route stays
`Terminal` + MatchExact so it cannot tunnel to any other path. Flag for your
review; I will not widen the exception beyond this exact path.

## Guards (TDD, RED-first) — security-weighted

Emission (`internal/caddymgr`, on `buildConfigJSON`):
- `G_appeal_route_omits_crowdsec` — with the feature on, the `/_arenet/ban-appeal`
  route's handler chain contains NO `crowdsec` handler, while the main route
  still does. **The bouncer-exception guard.**
- `G_appeal_route_exact_path_terminal` — matched exactly (not prefix), Terminal,
  emitted before the main route.
- `G_disabled_is_byte_identical` — feature off → config byte-identical golden
  (non-regression).
- `caddy.Validate` on the config with the appeal route present.

Handler (`internal/banappeal`, httptest):
- `G_get_renders_form_fresh_challenge` — GET → 200 HTML, a signed challenge
  present; two GETs → different salts.
- `G_get_sets_no_store` — response carries `Cache-Control: no-store`.
- `G_post_valid_persists` — valid CAPTCHA+message → one pending appeal row.
- `G_post_decision_id_server_resolved` — a POST with a forged `decision_id` field
  is ignored; stored decision_id = the server-side `ActiveBanForIP` result.
- `G_post_rejects_bad_captcha` — wrong answer → no row, neutral error.
- `G_post_rejects_expired_or_tampered_challenge` — stale/forged token → no row.
- `G_post_body_cap` — body > 2 KiB → rejected, no row.
- `G_message_plain_text_capped` — control chars rejected / HTML not interpreted,
  message capped at 500.
- `G_rate_limit_per_ip` — over-limit submissions from one IP → 429, no row.
- `G_rate_limit_per_decision` — over-limit appeals against one decision_id → 429.
- `G_no_ban_neutral_page` — no active ban → neutral page, no info leak, no panic.

Each reinjection restored via `cp`. Goldens captured BEFORE code (feature-off
byte-identity first).

## Locked attention points (operator review, GO'd)

1. **`decision_id` is NEVER accepted from the client — anti-IDOR.** The handler
   ignores any `decision_id` arriving via body, query string, cookie or header;
   it resolves the decision solely from the client IP via `ActiveBanForIP` at
   both GET (display) and POST (persist). Guard `G_decision_id_never_from_client`
   asserts a POST carrying a forged `decision_id` on **every** channel (form
   field, query, cookie, header) is ignored and the stored value equals the
   server-resolved lookup.
2. **No-active-ban response = HTTP 200 + a neutral generic page.** Not 404 (would
   leak "this IP is not banned"), not a redirect (same leak). The same neutral
   200 page shape is returned whether or not a ban exists, so response status/
   shape is not an oracle. Guard `G_no_ban_neutral_200`.
3. **Fresh challenge per GET is rate-limited per IP.** The per-IP limiter covers
   the GET (challenge-minting) path too — not only POST — so fresh-challenge
   farming is bounded. The GET budget is separate from (and more generous than)
   the POST budget, but both are per-IP. Guard `G_rate_limit_get_per_ip`.
4. **`/_arenet/` is a reserved AreNET namespace (decision).** No current code
   uses it (verified) and the leading-underscore prefix is the conventional
   "internal, do not use for business paths" marker. The ban-appeal route is its
   first consumer, emitted ONLY for the single **exact** path
   `/_arenet/ban-appeal` and ONLY when the feature is enabled, so by default
   nothing is shadowed. Because the route is Terminal + MatchExact + emitted
   before the main route, it shadows exactly that one path on feature-active
   hosts — acceptable and documented. A hard validation gate rejecting operator
   path-rules under `/_arenet/*` is a recommended **follow-up** (small; P3 or a
   separate chore), not P2. Documented so the reservation is explicit.
5. **Strict exact path, no subroutes.** The matcher is EXACTLY
   `/_arenet/ban-appeal` (MatchExact → bare pattern, not `/_arenet/ban-appeal/*`).
   Both GET and POST are served on that one path by the single handler; there are
   no subpaths. Guard `G_appeal_route_exact_path_terminal` asserts the emitted
   matcher is the bare exact string, never a wildcard.

## Refined identity model (empirical, GO'd) — supersedes client-decision_id

The `decision_event` mirror does NOT carry the integer LAPI decision id that
`DELETE /v1/decisions/:id` needs (columns: uuid, ts, scope, value, type,
scenario, expires_at, duration_seconds); `ActiveBanForIP` returns scenario/ts/
expiresAt only. So the appeal's authoritative key is the **server-captured
client IP** (never from the form), plus a server-resolved `scenario`.
`decision_id` stays **0** in P2.

- Guard renamed: **`G_no_client_supplied_identifier`** — a POST carrying a
  forged `decision_id`/`scenario`/`ip` on any channel (form, query, cookie,
  header) is ignored; stored `client_ip`/`scenario` are server-derived,
  `decision_id` = 0.
- **Scenario when multiple active bans for the IP:** store the FIRST returned by
  the mirror lookup at submit time (deliberate; it is display context only). The
  operator sees "a" scenario in the history, but the P3 approve/unban lifts
  **all** active LAPI decisions for that IP.
- **P3 note:** the unban re-resolves active decisions from **LAPI** (`GET
  /v1/decisions?ip=X` → delete each id), NOT from the mirror (the mirror can lag
  and miss fresh bans).
- **Code comment (verbatim, in the handler):** "decision_id stays 0 in P2 by
  anti-IDOR design. The P3 unban resolves active decisions dynamically against
  LAPI at approval time. NEVER populate decision_id from a client-supplied
  identifier, even 'for consistency'."

## Non-goals (P2)
Alert source, unban/reject action + signed link, History UI, admin rotate
endpoint, access-denied form_url default wiring — all P3. No new external dep
(CAPTCHA is internal, stdlib + Phase 1 signer).

## Validation
`gofmt -s`, `go vet`, `go test -race -count=1 ./...`, `caddy.Validate` on emitted
JSON, frontend untouched. PR dédiée P2 → CI → ping review approfondie sécurité.
No merge without GO. No P3 before P2 merged.
