<!-- Arenet investigation report — #363 Ban Appeal form (pre-spec). -->

# Investigation report — #363 Ban Appeal self-serve form

**Date:** 2026-12-07. **Target release:** v2.88.0 (dedicated major).
**Status:** investigation only — no spec, no code until GO on the Phase 1 spec.
Read-only mapping of 4 subsystems (file:line verified).

## 1. What already exists vs what is missing

| Capability | State | Evidence |
|---|---|---|
| **Unban via LAPI** (the hard part) | **EXISTS, shipped v2.72** | `internal/api/crowdsec_decision_delete.go:197` `deleteDecisionOnLAPI` → `DELETE /v1/decisions/:id` via watcher JWT; route `routes.go:666` (admin-gated) |
| Manual ban / push alert | EXISTS | `internal/automation/watcher_client.go:369` PushAlert; `crowdsec_manual_ban.go:174` |
| Dedicated SQLite store (security.db) | EXISTS (template) | `internal/allowlist/store.go` — Open/CRUD/ReplaceAll, idempotent DDL |
| Custom data-plane Caddy handler | EXISTS (recipe) | `internal/accessdenied/module.go`, `internal/errorvars/module.go` |
| Per-path Caddy rate-limit zone | EXISTS | `manager.go:3650` `buildPathRateLimitHandler`, `path_rules_emit.go:144` |
| In-process IP throttle | EXISTS (reusable) | `internal/auth/ratelimit.go` (tiered, LRU, per-IP gate) |
| Alerting channels (webhook/email/discord) + UI history | EXISTS | `internal/alerting/dispatcher.go:335`; `storage/alerting_channel.go:134` |
| **HMAC / signed-URL-with-expiry** | **MISSING** (zero hmac in repo) | grep hmac → 0 non-test hits |
| **Bouncer path exception** (serve a path to a banned IP) | **MISSING** | crowdsec handler is global-per-route host-scoped; `manager.go:1923`, no skip-matcher |
| **Anti-replay / single-use token** | **MISSING** | `csrf.go:60` is stateless + anonymous-pass-through; no nonce store |
| **CAPTCHA** | **MISSING** | grep captcha → only CrowdSec decision-type strings |
| Push/event alerting | **MISSING** (poll-only) | `watcher.go:188` 30s poll; "event" rule kind is a documented V2 idea `rule.go:57` |

**Net:** the two scariest pieces — the LAPI unban and the SQLite/store/handler/
rate-limit scaffolding — already exist as proven patterns. The genuinely new
primitives are: (a) a bouncer **path exception**, (b) an **HMAC signer** with
expiry, (c) **anti-replay**, (d) a **CAPTCHA**, (e) a **count-over-window alert
source** (the poll-only pipeline forbids a push "new appeal" event — it must be
persist-then-count).

## 2. Subsystem findings (condensed)

### 2.1 Serving the public form to a banned IP (bouncer exception)
- Admin API = **loopback `127.0.0.1:8001`** (`main.go:2193`) — unreachable by a
  banned external IP. The form MUST live on the **data-plane Caddy** (:80/:443).
- The `crowdsec` handler is appended per-route with **no matcher**
  (`manager.go:1923-1925`), inside a host-only subroute → fires on every path.
  **No path can be excluded today.**
- Structural hooks that make an exception feasible: `matcherSet.Path`
  (`manager.go:1385`), the **Terminal pre-route precedent** `buildAuthPassthroughRoute`
  (`manager.go:4145`, emitted before the main route), and the custom-handler recipe
  (`accessdenied`/`errorvars`). → a dedicated **exact-path Terminal route whose
  chain omits the crowdsec gate**, carrying a new `arenet_ban_appeal` handler.
- Dispatch into Go: in-process custom handler (no network hop, reachable
  regardless of IP) is the clean option; reverse_proxy to loopback would be
  403'd by the gate before reaching Arenet.

### 2.2 Store + unban + signing
- New table: extend `allowlist/store.go` `schemaSQL` (idempotent `CREATE IF NOT
  EXISTS`; **no migration framework** — `schema_version` is declared but never
  read, `store.go:97`) or open a sibling store on the same `security.db` path
  (`main.go:819`). Mirror Open/CRUD/ReplaceAll.
- Backup: optional, via a `BanAppealsSource/Sink` mirroring `backup/allowlist.go:29`
  wired at `main.go:2081` — or deliberately out of scope (appeals are forensic
  runtime state, not operator config).
- Unban: reuse `deleteDecisionOnLAPI` (`crowdsec_decision_delete.go:197`). A
  signed **public** link needs a NEW route that verifies signature+expiry instead
  of the admin session.
- Signing: **built from scratch.** crypto/rand + sha256 conventions exist
  (`tokenstore.go:180`, `sessionstore.go:568`); a boot-generated signing seed
  would live in `security.db` (survives restart; backup-carried if desired).

### 2.3 Anti-abuse
- `csrfGuard` (`csrf.go:60`) is stateless and lets anonymous requests through →
  no anti-replay. Token primitives exist but no single-use ticket store.
- Reusable IP throttle: `internal/auth/ratelimit.go` (tiered, LRU-capped,
  per-IP gate) — but its middleware counts a "failure" only on 401/403
  (`ratelimit.go:535`), so an appeal POST returning 200/400 needs the general
  `Hit/Allow` API, not the login middleware verbatim.
- CAPTCHA: none. External (hCaptcha/Turnstile) = outbound call + visitor data to
  a third party + external JS origin, against CLAUDE.md:173/182 (stdlib-first,
  AGPL-compatible, conservative deps). Internal = self-contained, weaker vs
  determined bots.

### 2.4 Alert source
- Pipeline is **poll-only** (30s). A new source = `source_ban_appeal.go`
  implementing `Name/ValidateParams/Read` (`source.go:103`), registered at
  `main.go:1892`, **threshold kind** `> 0` over a window counting appeal rows.
- Labels/Context are free-form and travel to channel payloads + history
  (`watcher.go:390`, `types.go:183`) → attach appellant IP, scenario, appeal id,
  and the signed action links, with no schema change.
- Friction (hand-mirrored): frontend source list is **hardcoded**
  (`RuleModal.svelte:62`), i18n FR/EN parity (`locales/{en,fr}.json:1488`),
  `wire_coverage_test`.

## 3. Proposed phase breakdown (each = its own spec + PR + review)

- **Phase 1 — Foundation (backend-only, no public surface).** `ban_appeals`
  table in security.db + CRUD store + backup decision; the **HMAC signer** +
  boot-generated seed + signed-token-with-expiry verify. Guards. Small–medium,
  low risk. Unblocks everything.
- **Phase 2 — Public intake (security-critical).** Dedicated exact-path Terminal
  data-plane route **without** the crowdsec gate + `arenet_ban_appeal` handler
  (GET renders form, POST validates→rate-limit→anti-replay→CAPTCHA→persists an
  appeal row). This is the attack surface — warrants a focused security review.
  Large.
- **Phase 3 — Operator loop.** `source_ban_appeal.go` count-over-window (+
  frontend RuleModal mirror + i18n); the **signed public unban/reject route** →
  existing `deleteDecisionOnLAPI`; the **History UI**. Medium–large; can sub-split
  (3a source/notify, 3b unban action, 3c history UI) if you want finer GOs.

Dependencies: P2 needs P1's signer (CAPTCHA token + form anti-replay). P3's
unban link needs P1's signer. P3's history needs P1's store.

## 4. Decisions to lock (D1–D5) — recommendations

- **D1 CAPTCHA → INTERNAL, self-contained (recommended).** No external dep/JS
  origin/outbound call/visitor-data-sharing (CLAUDE.md:173/182; self-hosted
  ethos). Make it **stateless** by signing the challenge answer with the Phase 1
  HMAC seed + short expiry embedded in the form — no server session. Weaker vs
  determined bots, but stacked with the per-IP throttle + anti-replay on a
  low-value niche endpoint it is sufficient. (Alt: external = stronger bots,
  worse privacy/deps.)
- **D2 unban-link auth → HMAC-SHA256(appeal_id, action, decision_id, exp) with a
  boot-seed in security.db; validity 7 days; single-use** enforced by the appeal
  row's status (consumed → rejected on reuse), not a separate ticket store. 7d
  because operators act asynchronously and ban windows vary.
- **D3 alert source scope → source only; reuse the existing channels.** The
  source raises a count-over-window event carrying the appellant IP/scenario/
  appeal-id and the signed action links in Labels/Context; the operator routes it
  to whatever webhook/email/discord channel they already run. No new channel
  type. 30s poll latency is fine. **NB:** this is the *appeal-submitted*
  notification (low volume, actionable) — distinct from the per-ban notification
  Ludo rejected; that one stays out.
- **D4 bouncer exception → dedicated exact-path Terminal route (recommended), not
  a handler flag.** The crowdsec handler is an upstream library with no
  skip-matcher, so a flag is not available; a dedicated route emitted before the
  main route (buildAuthPassthroughRoute precedent) whose chain omits the gate is
  the clean, auditable carve-out. Must be **MatchExact** so it cannot tunnel to
  other paths, and carry its own rate-limit + body-size cap.
- **D5 History UI → dedicated SvelteKit page under Security (recommended).**
  Appeals have a workflow (pending/approved/rejected) + actions (unban/reject) +
  their own fields; the Alerts history is event-log shaped. Mirror the Allowlist
  UI (#364) under Security → Ban Appeals. (Alt: fold into Alerts = less work,
  worse fit.)

## 5. Risks / non-goals
- **Attack surface:** the one path a banned IP can reach. Harden hard (exact-path,
  rate-limit, body cap, CAPTCHA, no reflection of attacker input into the LAPI
  path — reuse the uint-id parse guard `crowdsec_decision_delete.go:64`). Phase 2
  gets a dedicated security review.
- **No push alerting** (poll-only) — accepted; count-over-window is the fit.
- **No migration framework** — idempotent DDL only; fine for an additive table.
- Non-goals: WAF/country/throttle appeal variants (CrowdSec bans only, per #362
  scope); multi-tenant appeal moderation; email *sending* of the link if no SMTP
  channel configured (the link also shows in the UI history).
