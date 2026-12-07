<!-- Arenet spec — #363 Ban Appeal, Phase 1 (foundation). -->

# #363 Ban Appeal — Phase 1: foundation (store + HMAC signer)

**Issue:** #363. **Target:** v2.88.0. **Phase:** 1 of 3.
**Status:** spec → GO → guards (RED) → impl → PR → review. No merge w/o GO.
Investigation: `docs/superpowers/specs/2026-12-07-ban-appeal-investigation.md`.

## Scope (strict) — backend only, ZERO public surface

Phase 1 ships two backend primitives and nothing a client can reach:
1. A `ban_appeals` table + CRUD store (its own package, on `security.db`).
2. An HMAC signed-token primitive (Sign/Verify with expiry) + a
   boot-generated signing seed with a rotation path.

**Explicitly NOT in Phase 1** (confirmed): no Caddy handler, no data-plane
route, no HTTP endpoint, no CAPTCHA, no alert source, no UI. Nothing is wired
into the request path. The package is reachable only from Go tests until P2/P3
install the seams.

## Decisions carried / locked here

- **Store location → reuse `security.db`** (the existing dedicated,
  non-retention-pruned file, `main.go:819`), in a NEW package
  `internal/banappeal` with its own `*sql.DB` handle and its own idempotent
  `CREATE TABLE IF NOT EXISTS` (mirrors `internal/allowlist/store.go`; WAL +
  `busy_timeout=5000` already handle a second handle on the same file). No
  migration framework exists — additive DDL only.
- **Backup → OUT of scope (not backed up).** Ban appeals are forensic/runtime
  state (like `decision_event`, never exported), not operator config. No
  `SnapshotExtras` wiring. Revisit only if P3 proves a need; documented so the
  omission is deliberate.
- **(a) D2 seed rotation** — seed is 32 bytes `crypto/rand`, auto-created on
  first `Open` if absent, persisted in `security.db`. **Rotation = an
  admin-triggered regeneration** (`Store.RotateSigningSeed`) that overwrites the
  seed row; **all pending signed tokens become invalid — accepted.** Rationale
  for admin-action over an ENV var: the seed is machine-generated (never
  operator-typed), so an ENV reset has nothing to supply; a delete-and-regenerate
  is the honest mechanism. P1 implements + tests `RotateSigningSeed`; the admin
  endpoint/UI that *invokes* it lands in P3 (no public surface in P1).
- **(b) D1 CAPTCHA type (confirmed, implemented in P2)** — **simple arithmetic**
  (`3 + 7 = ?`), server-rendered, works with **no JavaScript** (plain HTML +
  form POST). Anti-memorisation via a **salted, HMAC-signed challenge token**:
  the rendered challenge carries an opaque signed token binding the expected
  answer + a per-challenge salt + short expiry; the P1 signer is built generic
  precisely so P2 can sign `{answer, salt, exp}` with no server session. P1 only
  needs the signer to support arbitrary string claims + expiry (it does).
- **(d) D4 body cap (noted, enforced in P2)** — 2 KiB max POST body. Not a P1
  concern; recorded so P2's handler spec carries it.

## Data model — `ban_appeals` (security.db)

Columns (all needed by the P2 intake + P3 action/history, created now):

| col | type | note |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | internal row id |
| `appeal_uuid` | TEXT UNIQUE NOT NULL | public opaque id (crypto/rand base64url); used in signed links, never the rowid |
| `created_at` | INTEGER NOT NULL | unix seconds UTC |
| `client_ip` | TEXT NOT NULL | appellant IP (as resolved by the trusted-proxy seam in P2) |
| `decision_id` | INTEGER NOT NULL DEFAULT 0 | CrowdSec decision id to expire on approve; 0 = unresolved |
| `scenario` | TEXT NOT NULL DEFAULT '' | ban scenario, for operator context |
| `message` | TEXT NOT NULL DEFAULT '' | appellant message (capped at write) |
| `status` | TEXT NOT NULL DEFAULT 'pending' | `pending` \| `approved` \| `rejected` |
| `resolved_at` | INTEGER | nullable; set on transition |
| `resolved_by` | TEXT | nullable; `signed-link` \| admin username |

Plus a singleton secret table `ban_appeal_signing(id INTEGER PK CHECK(id=1),
seed BLOB NOT NULL, created_at INTEGER NOT NULL)` — one row, the signing seed.

Status enum lives as Go consts (`StatusPending/Approved/Rejected`) with a
validator, mirroring `allowlist`/`alerting` enum discipline.

## Store API (package `internal/banappeal`)

- `Open(ctx, path) (*Store, error)` — `sql.Open("sqlite", dsn)`, WAL,
  busy_timeout, `MaxOpenConns(1)`, exec idempotent schema, load-or-create seed.
- `Create(ctx, NewAppeal) (Appeal, error)` — generates `appeal_uuid`, inserts
  `pending`, returns the stored row. Caps `message` to a constant length.
- `GetByUUID(ctx, uuid) (Appeal, bool, error)` / `GetByID`.
- `List(ctx, filter) ([]Appeal, error)` — most-recent first, limit-capped.
- `Resolve(ctx, uuid, status, by) (Appeal, error)` — **single-use**: transitions
  only from `pending`; a second call (already approved/rejected) returns a
  typed `ErrNotPending` and changes nothing. This is the P3 anti-replay for the
  signed unban/reject link, enforced in the store (D2 single-use).
- Signing (seed-backed, generic): `Sign(claims map[string]string, ttl) (token
  string, err)` and `Verify(token) (claims map[string]string, ok bool)` —
  HMAC-SHA256 over a canonical encoding, `exp` embedded, constant-time compare
  (`hmac.Equal`). `RotateSigningSeed(ctx) error` — regenerate + persist; old
  tokens stop verifying.
- `Close()`.

Token format (stdlib only, no JWT dep per CLAUDE.md:173): `base64url(json(claims
∪ {exp}))` + `.` + `base64url(HMAC-SHA256(seed, firstPart))`. Verify splits,
recomputes the MAC with `hmac.Equal`, then checks `exp`.

## Guards (TDD, RED-first, `internal/banappeal`)

Store:
- `G_open_creates_schema` — table + signing singleton exist after Open.
- `G_create_roundtrip` — Create → GetByUUID returns identical fields; uuid unique.
- `G_message_capped` — an over-long message is truncated to the cap on write.
- `G_resolve_single_use` — pending→approved once; a second Resolve returns
  `ErrNotPending`, status unchanged (the anti-replay invariant).
- `G_list_recent_first` — ordering + limit cap.

Signer:
- `G_sign_verify_roundtrip` — valid token verifies, claims returned intact.
- `G_verify_rejects_tampered` — flip one MAC byte → `ok=false`.
- `G_verify_rejects_expired` — `exp` in the past → `ok=false` (clock seam).
- `G_seed_persists` — second `Open` on the same file reuses the same seed (a
  token signed before reopen still verifies).
- `G_rotate_invalidates` — a token signed pre-rotate fails post-`RotateSigningSeed`.

Each reinjection restored via `cp` backup (never `git checkout`). No golden, no
Caddy emission, no OpenAPI (no route). Non-regression: `allowlist` store on the
same `security.db` is untouched — a guard opens both stores on one file and
asserts allowlist CRUD still works alongside `ban_appeals`.

## Non-goals (Phase 1)
Any public surface, CAPTCHA impl, alert source, unban route, UI, backup wiring,
admin rotate endpoint. All deferred to P2/P3 per the phase plan.

## Validation
`gofmt -s`, `go vet ./internal/banappeal/`, `go test -race -count=1 ./...`.
PR dédiée Phase 1 → CI verte → ping review. Pas de P2 avant merge P1.
