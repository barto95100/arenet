<!-- Arenet spec — tracked CHANGELOG.md (Keep a Changelog) (#379) — 2026-12-06 -->

# #379 — tracked CHANGELOG.md (Keep a Changelog)

**Target**: v2.87.3 (grouped — re-milestoned from v2.88.0). Low-risk docs chantier.
Today the per-release history lives only in git tags + GitHub release notes +
`docs/wiki-seed/Updates.md` (an upgrade guide, not per-release notes).

## Investigation findings

- **No `CHANGELOG.md`**, no `CONTRIBUTING.md`, no PR template in the repo.
- Authoritative per-release source = **GitHub releases** (`gh release view <tag>`),
  pulled for v2.83.1 → v2.87.2 (13 releases). `Updates.md` is an upgrade HOWTO, not
  a changelog — out of scope (non-goal: no wiki change).
- Release dates (from `gh release list`): v2.83.1/v2.84.0 2026-11-20, v2.84.1-3
  2026-11-21, v2.84.5/v2.85.0/v2.86.0 2026-11-23, v2.86.1/v2.87.0/v2.87.1 2026-11-24,
  v2.87.2 2026-12-06.

## Decisions

| # | Decision |
|---|----------|
| D0 | Milestone v2.88.0 → **v2.87.3** (grouped). |
| D1 | `CHANGELOG.md` at repo root, [Keep a Changelog 1.1.0] + SemVer. Sections per release: Added / Changed / Fixed / Security / Docs as applicable. |
| D2 | **`[Unreleased]`** section holds the upcoming **v2.87.3** grouped content (#362 Access-Denied, #382 mirror-status, #385 placeholder audit + forensic headers, #379 this changelog). Renamed to `[2.87.3] - <date>` when tagged. This PR itself demonstrates the "every PR adds a line" rule by adding the #379 entry. |
| D3 | **Backfill v2.83.1 → v2.87.2** (13 releases) from the GitHub release notes, normalised into Keep-a-Changelog sections. `[x.y.z]` compare links at the bottom. |
| D4 | **"Every PR adds a CHANGELOG line"** documented in a new **`CONTRIBUTING.md`** (not a CI gate): lightest-touch + most discoverable for a solo maintainer; a hard CI gate that fails PRs lacking a changelog edit is noted as a future option, not imposed now. |
| D5 | **Include** the optional helper `scripts/extract-release-notes.sh` (`gh release view <tag>` → a Keep-a-Changelog stub) to semi-automate future backfills. Small, no deps beyond `gh`. |

## Guard (TDD, RED-first — "if relevant", operator example)

`TestChangelog_CitesEveryBackfilledRelease` (Go, deterministic, CI-safe — reads
`CHANGELOG.md`, no `git` dependency so it survives a shallow CI checkout):
- every version in the pinned backfill set (v2.83.1 … v2.87.2) has a `## [x.y.z] - YYYY-MM-DD` heading;
- each such heading has a compare/link reference at the bottom;
- an `## [Unreleased]` section exists.
The pinned set is updated when a new release is tagged — the same discipline the
CONTRIBUTING rule documents, now enforced by a failing test if a release is dropped.

## Non-goals

- No `docs/roadmap.md` rewrite (stays the high-level view). No wiki change
  (`Updates.md` keeps the upgrade HOWTO). No hard CI gate on changelog edits (D4).

## Verification

`go test ./internal/changelog/...`; `gofmt`/`vet` clean; the helper script is
`bash -n` syntax-checked. No Caddy/API surface touched → no golden, no OpenAPI.
