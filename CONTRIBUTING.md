<!-- Arenet contribution guide -->

# Contributing to Arenet

Arenet is a single-developer project (AGPL-3.0). These are the conventions the
codebase already follows — see `CLAUDE.md` for the full architecture and coding
standards.

## The CHANGELOG rule

**Every PR that changes observable behaviour adds a line to `CHANGELOG.md`, under
`## [Unreleased]`.**

- Put it in the right section: **Added / Changed / Fixed / Security** (Keep a
  Changelog). Use **Docs** or **Notes** for documentation-only or context entries.
- Write it for an operator reading release notes, not for a reviewer reading the
  diff. Reference the issue or PR: `([#123](…/issues/123))`.
- Docs-only, CI-only, or pure-refactor PRs with no operator-visible effect may skip
  it — say so in the PR description.

This is a documented discipline, not a CI gate: there is no check that fails a PR
for a missing changelog line. (A hard gate is a possible future addition; it is
deliberately not imposed on a solo maintainer today.) The release process renames
`[Unreleased]` to `[x.y.z] - <date>` at tag time and adds the compare link at the
bottom of the file.

### Backfilling / release helper

`scripts/extract-release-notes.sh <tag>` prints a Keep-a-Changelog stub from a
tag's GitHub release notes (`gh release view <tag>`), to seed an entry when
reconstructing history or drafting a release.

## Commits & branches

- Branches: `feat/<short>`, `fix/<short>`, `docs/<short>`.
- Conventional commit subjects, imperative, ≤ 72 chars:
  `feat(topology): …`, `fix(ip-filter): …`, `docs(changelog): …`.
- Versioning: SemVer tags `vX.Y.Z` on `main` **after** the PR merges (minor =
  feature, patch = fix).

## Before you open a PR

```bash
make build                                   # frontend + backend
go test -race -count=1 ./...                 # the CI gate (race detector mandatory)
cd web/frontend && npm run check && npm test # frontend
```

- Every Go and TypeScript source file carries the AGPL-3.0 header (see `CLAUDE.md`).
- New `storage.Route` fields must be handled on both axes (storage + API/UI) — see
  `docs/ENGINEERING-PRACTICES.md`, Lesson 8.
- A change to shared Caddy emission / a payload builder needs a golden and a guard
  that fails first — see `.claude/skills/guard`.
