<!-- Arenet spec — access-denied scope-case fix (#362 follow-up). -->

# Access-Denied not served for real bans — `decision_event.scope` case mismatch

**Issue:** #362 critical follow-up (dogfood v2.87.3). **Target:** v2.87.4 (patch).
**Status:** spec → guards (RED) → impl → PR → review.

## Symptom

A CrowdSec-banned client is served the generic built-in 403
("Forbidden…") instead of the branded "Accès restreint" page (#362),
even though the ban is active in the mirror.

## Root cause (confirmed from source, not inferred)

CrowdSec LAPI returns a decision's `scope` **capitalized** (`Ip`,
`Range`, `Country`, `AS`) while `type` stays lowercase (`ban`). Operator
probe on prod-test: `decision_event` row = `92.184.144.212|Ip|ban|…`.

- `internal/crowdsec/live_source.go:250` stores `Scope: *d.Scope` — the
  raw LAPI value, verbatim (`Ip`).
- `internal/observability/storage.go:1491` (`activeBanForIPSQL`) matches
  `scope = 'ip'` (lowercase literal). `'ip' != 'Ip'` → `found=false` →
  the `arenet_access_denied` handler passes through → generic 403.

**Second, silent manifestation of the same root cause:** the decisions
list filter (`storage.go:1425`, `filter.Scope`) is fed by
`internal/api/security_handlers.go:901` (`?scope=`), whose documented
contract is lowercase `ip|range|country|as`. Stored `Ip` never matches
the lowercase filter → filtering the decisions table by scope returns
nothing. Not separately reported, but the same defect.

The data-plane bouncer (caddy-crowdsec-bouncer) enforcement is a
**separate** path (its own LAPI query) and is unaffected. Only the
local `decision_event` mirror's consumers are hit.

## Decision: normalize at the storage write boundary (Option B2)

Every `decision_event` write funnels through the single choke point
`Store.InsertDecisionEventBatch`. Lowercasing `scope` there establishes
one invariant — **`decision_event.scope` is always canonical lowercase**
— which fixes the ban lookup *and* the list filter together, because
both already compare against lowercase (the API contract is lowercase).

Rejected alternatives:
- **A (`COLLATE NOCASE` on the one lookup):** leaves the list filter
  broken and scatters case-tolerance across every present/future reader.
- **C (case-insensitive compare in Go):** the lookup is SQL, not Go.

`type` is **not** normalized: it is lowercase in the LAPI contract and in
the probe; touching it is out of scope (no creep). Documented here so the
omission is deliberate, not an oversight.

### Change set

1. `storage.go InsertDecisionEventBatch`: bind
   `strings.ToLower(strings.TrimSpace(e.Scope))` instead of `e.Scope`.
2. `storage.go` insert `ON CONFLICT(uuid)`: add `scope = excluded.scope`
   so a re-fetched decision (every boot does a full LAPI fetch) heals a
   legacy capitalized row — the prod bascule restart self-corrects the
   active bans present at upgrade time; expired rows age out via prune.
3. Add `strings` to the import set.

No change to lookups, the handler, the API contract, Caddy emission, or
OpenAPI. No golden touched.

## Guards (RED-first, `internal/observability`)

- **G1 `TestInsertDecisionEventBatch_NormalizesScopeToLower`** — insert
  rows with scope `Ip`/`Range`/`AS`; read back → `ip`/`range`/`as`. Pins
  the invariant. Reinject (drop `ToLower`) → RED.
- **G2 `TestActiveBanForIP_FindsLapiNativeCapitalizedScope`** — insert an
  active ban with the LAPI-native scope `Ip` via `InsertDecisionEventBatch`;
  `ActiveBanForIP` returns `found=true` + the scenario. The user-facing
  effect (ban detected). Reinject (drop `ToLower`) → RED.
- **G3 `TestInsertDecisionEventBatch_ConflictHealsScope`** — insert a row
  with scope `Ip` through a direct path that bypasses normalization (raw
  SQL), then re-insert the same UUID via `InsertDecisionEventBatch` → row
  scope is now `ip` (conflict heals). Reinject (drop `scope = excluded.scope`)
  → RED. Covers the bascule self-heal.

Each guard's reinjection is restored via `cp` backup, never `git checkout`.
Existing `active_ban_lookup_test.go` seeds lowercase `ip` → stays green
(`ToLower("ip") == "ip"`), proving non-regression.

## Non-goals

- The bonus finding (`cscli decisions add` not pushed to the LAPI stream
  delta, only seen via the boot full-fetch) — parked as a separate issue
  + memory gotcha; likely a CrowdSec LAPI behaviour, not an Arenet bug.
- Normalizing `type` (lowercase by contract; not the reported defect).
- The data-plane bouncer (separate, correct path).
