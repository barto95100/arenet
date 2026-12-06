<!-- Arenet spec — CrowdSec stream-consumer liveness (#382) — 2026-12-06 -->

# #382 — CrowdSec stream-consumer liveness

**Target**: v2.87.3 (grouped — re-milestoned from v2.88.0 per D0, operator GO).
**Scope**: mini. Expose that the StreamBouncer mirror consumer is alive. No
Prometheus, no persistence, no consumer behaviour change, no `/healthz` change.

## Reframe (locked in the issue body, overrides the original title)

The original ask `decision_event_last_tombstone_received_at` is **rejected**:
tombstones arrive only on decision deletion (rare) → a large value means "no
recent deletion", NOT "stream broken". Wrong liveness signal. The right signal is
the **last successful LAPI poll**, which advances every ~60s when the stream is
healthy.

## Empirical gate (verified — CLAUDE.md §Empirical verification)

go-cs-bouncer **v0.0.21** `stream_bouncer.go`:
- L213-217: on every **successful** poll, `b.Stream <- data` is pushed — even
  when `new[]`/`deleted[]` are empty. → our `translateLoop` receives one
  `StreamDelta` per successful poll (empty or not).
- L194-210: a **failed** poll (post-startup) does `continue` with no push. → no
  delta on failure.

∴ "delta received by the Consumer" ≡ "last successful poll". `last_stream_poll_at`
advances ~60s at idle and **freezes** when the stream breaks. Exact semantic match.

## Decisions

| # | Decision |
|---|----------|
| D0 | **Milestone**: re-milestoned v2.88.0 → **v2.87.3** (operator GO — grouped backlog release). |
| D1 | Two liveness fields live on `crowdsec.Consumer` (stream.go) as `atomic.Int64` UnixNano (0 = never). Updated in `Consumer.Run`'s receive loop — NOT in dispatch (dispatch is nil-sink-skipped). |
| D2 | `lastStreamPollAt` = set on **every** delta received (liveness). `lastDecisionDeltaAt` = set only when `len(New)>0 || len(Deleted)>0` (activity). |
| D3 | Existing counters `TotalDeltas / TotalEmits / TotalTombstones` (already on Consumer) are surfaced at the same endpoint — no new counters. |
| D4 | Exposure = **new admin endpoint** `GET /api/v1/security/crowdsec/mirror-status`. NOT `/healthz` (pinned byte-identical `{status,uptime_seconds}` contract, consumed by Zabbix — `TestHealthz_ByteIdentical`). Auth: same group as the other `/security/crowdsec/*` GETs. |
| D5 | Wiring seam = nil-tolerant `StreamLivenessReader` interface on `api.Handler` (mirror of `decisions`/`throttleEvents`), backed by a `cmd/arenet` adapter over the Consumer. nil → `{enabled:false}` degraded response, never 500 (AC #13/#14 convention). |
| D6 | Consumer reachable from main.go via a package global `atomic.Pointer[Consumer]` + `SetGlobalConsumer`/accessor (mirror of `globalSink` in global.go) — the consumer is currently created locally at main.go:1285 and not retained. |
| D7 | Wire shape (JSON): `{ "enabled": bool, "lastStreamPollAt": RFC3339\|null, "lastDecisionDeltaAt": RFC3339\|null, "secondsSinceLastPoll": int\|null, "totalDeltas": int, "totalEmits": int, "totalTombstones": int }`. `secondsSinceLastPoll` is server-derived convenience; null when never polled. |
| D8 | Timestamps are UTC, serialised RFC3339 (matches `formatTime` elsewhere). `0`/never → `null`, not epoch. |

## Non-goals (locked)

- No Prometheus / `/metrics`. No persistence (resets at restart). No change to
  the consumer's polling/dispatch behaviour. No `/healthz` change. No UI (backend
  expose only — a small status badge on the Security page is a **separate**
  follow-up if the operator wants it).
## Bonus fix folded in (operator GO — same file, same subject, found during this investigation)

`live_source.go:143-148`: (a) correct the stale version comment (v0.0.15 →
v0.0.21); (b) log the error now returned by `s.bouncer.Run(ctx)` at **WARN**
instead of discarding it. **Control flow unchanged** — Run already runs in its own
goroutine and the returned error does not stop anything in the current code; we
only surface it. Guard: `G_run_error_logged_not_ignored`.

## Guards (TDD, RED-first)

1. `G_poll_advances_on_empty_delta` — Consumer.Run receives an empty StreamDelta → `lastStreamPollAt` advances, `lastDecisionDeltaAt` unchanged.
2. `G_delta_advances_on_nonempty` — a delta with `New` (or `Deleted`) → both timestamps advance.
3. `G_never_polled_is_zero` — fresh Consumer → both are zero/`null` at the wire.
4. `G_mirror_status_wire` — literal-JSON round-trip of the endpoint (keys + types + null-when-never), per "test the wire not the struct".
5. `G_mirror_status_degraded` — nil reader → `{enabled:false}` + HTTP 200, not 500.
6. `G_seconds_since_derived` — `secondsSinceLastPoll` computed from a fixed clock.
7. `G_healthz_unchanged` — `/healthz` still exactly `{status,uptime_seconds}` (reuse existing byte-identical assertion as a non-regression tripwire).
8. `G_run_error_logged_not_ignored` — `LiveSource.Start`'s bouncer-Run goroutine logs the Run error at WARN rather than discarding it (bonus fix).

## Verification

`go test -race ./internal/crowdsec/... ./internal/api/... ./cmd/arenet/...`,
`go build`/`vet`. No golden (no Caddy emission touched). OpenAPI: new `/security/
crowdsec/mirror-status` needs an `openapi/*.yaml` entry + `x-arenet-role`
(openapi_test enforces it).
