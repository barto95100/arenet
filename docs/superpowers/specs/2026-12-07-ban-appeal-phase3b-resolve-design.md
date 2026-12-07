<!-- Arenet spec — #363 Ban Appeal, Phase 3b (signed resolve action). -->

# #363 Ban Appeal — Phase 3b: signed 1-click resolve (security-critical)

**Issue:** #363. **Target:** v2.88.0. **Phase:** 3b of 3 (after P3a, merged).
**Status:** spec → GO → guards (RED) → impl → PR → **deep security review**.

## Goal

Let the operator approve (→ unban) or reject an appeal via a signed 1-click
link, WITHOUT an admin session — the HMAC signature is the capability. Public
data-plane endpoint (the admin API is loopback, unreachable from the operator's
email). Approve re-resolves the ban dynamically from LAPI **by IP** (covers
scope=range; mirror may lag).

## Locked design (from prior GOs + the token annex)

- **One exact path** `/_arenet/ban-appeal/resolve` (MatchExact, Terminal,
  no-gate — same bouncer-exception treatment as the form route), served by a
  SEPARATE Caddy module `http.handlers.arenet_ban_appeal_resolve`
  (`internal/banappeal/resolve_handler.go`) so the privileged surface is a clean
  review boundary. Shares the P1 store seam + client-IP seam; adds an `Unbanner`
  seam.
- **Token** (P1 signer, `base64url(json(claims)).base64url(hmac)`): claims
  `{appeal_uuid, action: "approve"|"reject", target_ip, iat}` + the signer's
  `exp`. **Validity 7 days** (D2). Two distinct tokens per appeal (one per
  action) → the email shows two buttons, both POSTing to the single path.
- **GET shows a confirmation page; only POST mutates** (email/scanner prefetch
  must never unban). GET verifies the token and renders a neutral, no-JS,
  no-store page: "You are about to [approve|reject] the appeal from
  <target_ip>" + a single POST form carrying the token + a Confirm button.
- **POST**: verify token (constant-time; **expiry checked BEFORE touching the
  store** — no state/timing leak) → read `appeal_uuid`+`action`+`target_ip` from
  the VERIFIED token only (never URL/body) → load the appeal, cross-check
  `token.target_ip == appeal.client_ip` (else reject) → `store.Resolve(uuid,
  status, "signed-link")` (single-use: replay → `ErrNotPending` → neutral
  "already handled") → on **approve**, `Unbanner.UnbanIP(appeal.client_ip)`.
  Rate-limited per IP (reuse the P2 limiter). no-store. Neutral pages throughout.
- **Unban-by-IP** (`Unbanner` seam → `api.Handler.UnbanIP`, new): `GET
  /v1/decisions?ip=<ip>&contains=true` via the **bouncer key** (read) → for each
  returned decision, `DELETE /v1/decisions/:id` via the **watcher JWT** (reuse
  `deleteDecisionOnLAPI`/`lapiWithJWT`). `contains=true` makes LAPI return the
  range decisions covering the IP too (Q6). The uint-id parse guard
  (`crowdsec_decision_delete.go:64`) applies to every id; **no request value is
  ever reflected into the LAPI path** — only `appeal.client_ip`. Each delete is
  audited.

## OPEN DECISION (needs your GO) — public base URL for the signed links

The resolve endpoint needs no base URL (it verifies whatever token arrives). But
to put an **absolute** approve/reject link in an **email** we must know Arenet's
public origin, which it does not know today (`UIOrigin` is dev-only;
`ContactFormURL` is optional). Options:

- **(A, recommended) New `ARENET_PUBLIC_URL`** (e.g. `https://ha.example.fr`) —
  explicit, unambiguous; the resolve + form links are built from it. When unset,
  email links are omitted and the alert carries only the "view history" link;
  the P3c History UI still offers the actions (relative URLs, browser already on
  an Arenet origin).
- **(B) Derive origin from `ContactFormURL`** (#362) — reuses an existing knob,
  but it is optional and may point at a custom external form, so the origin is
  not reliably Arenet's.
- **(C) Defer email links entirely** — P3b ships the endpoint + token; the links
  surface ONLY in the P3c History UI (relative). No email 1-click until a base
  URL knob lands later.

I recommend **A**: a clean explicit knob, email links when set, graceful
degrade to history-only when unset. This keeps P3b's email 2-buttons working for
operators who set it, without guessing an origin.

## DECISION: ARENET_PUBLIC_URL (Option A, GO'd) — cadrage

A new general-purpose knob `ARENET_PUBLIC_URL` (env + TOML `public-url`),
reusable beyond appeals (future webhook callbacks, cert/update links).

- **Format:** `https://admin.example.fr`. Scheme **https MANDATORY**, valid
  host, **no trailing slash** (normalized at boot if supplied).
- **Boot validation (never crash):** `config.NormalizePublicURL(raw)` is a pure
  function returning `(normalized, ok)`. If set but malformed (not https /
  invalid host) → `ok=false`; main.go logs WARN and proceeds with an EMPTY
  public URL (graceful fallback to Option-C behaviour: no absolute email links,
  the P3c UI still offers the actions via relative URLs). A bad knob never aborts
  boot.
- **Concatenation contract:** the knob is the ORIGIN only and carries no path
  opinion. The link builder concatenates `<public_url> +
  /_arenet/ban-appeal/resolve?token=<token>`. The knob provides the base; the
  builder owns the path.
- **Added guards:** `G_public_url_rejected_if_malformed` (not https / bad host →
  ok=false), `G_email_links_absolute_when_public_url_set` (links are
  `<base>/_arenet/ban-appeal/resolve?token=…`), `G_email_links_omitted_when_public_url_empty`
  (no absolute links in the alert Context; history hint only).
- **Link delivery:** when set, the ban_appeal alert Context carries, per recent
  pending appeal, two absolute signed links (approve/reject) — NEVER the message
  (PII). The source gains an optional `AppealLinker` seam + a pending-appeal
  lister (store `ListFilter.CreatedSince`), both nil/empty-safe.

## Guards (RED-first) — security-weighted (your 6 + emission)

- `G_get_does_not_mutate` — a GET on `/resolve` with a valid token NEVER calls
  Resolve/UnbanIP (the prefetch guard). The headline security guard.
- `G_confirmation_page_shows_action_and_target_ip` — GET renders the action +
  target IP from the verified token.
- `G_post_second_time_returns_error` — single-use via `store.Resolve`
  (store-enforced since P1); replay → neutral "already handled", no second unban.
- `G_resolve_route_same_rate_limit` — emitted no-gate + rate-limited like the
  form route; `G_resolve_route_omits_crowdsec` + exact-path/Terminal on
  `buildConfigJSON`.
- `G_expired_token_rejected_before_store_resolve` — an expired/invalid token is
  refused before any store call (assert Resolve not reached).
- `G_token_action_not_from_url` — action comes from the verified token; a URL/
  body `action=approve` on a reject token is ignored (acts as reject / rejects).
- `G_token_target_ip_bound` — the unban uses the token/stored IP, immutable; a
  forged `ip`/`decision_id` anywhere is ignored. UnbanIP is called with
  `appeal.client_ip` only.
- Plus: approve → UnbanIP called with the stored IP (fake Unbanner records it);
  reject → Resolve to rejected, UnbanIP NOT called; nil store/unbanner → neutral
  503; no-store on all responses; `caddy.Validate` on the new route.

Each reinjection via `cp`. The LAPI calls are seams (fake Unbanner in tests); the
real LAPI path is a smoke/dogfood item (CrowdSec is kept out of caddy.Validate).

## Non-goals (P3b)
History UI + admin resolve endpoint + rotate-key endpoint (P3c); Prometheus;
the message is still never shown in any alert. If decision A is chosen, the
`ARENET_PUBLIC_URL` plumbing + injecting the two links into the ban_appeal alert
Context land here; otherwise links are P3c-only.

## Validation
`gofmt`, `go vet`, `go test -race ./...`, `caddy.Validate` on the route. PR
dédiée → CI → deep security review. No merge without GO.
