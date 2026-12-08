#!/usr/bin/env bash
# Arenet - require-main-green.sh (#407)
#
# Release gate. Exits 0 only when the CI workflow for the given commit SHA has
# a COMPLETED run whose conclusion is "success". Blocks a release that would
# otherwise be built and published from a commit whose main CI is red,
# cancelled, or never ran.
#
# Why: release.yml builds artefacts (go build / npm run build) but runs NO
# tests of its own, and fires on a plain `v*` tag push. v2.88.0 was therefore
# tagged from a red main (a frontend test had been broken since the ban-appeal
# phase 3c) and shipped anyway. This script is the preflight that closes that
# gap — a release needs POSITIVE proof of green, not merely the absence of a
# failure, so a `cancelled` run (superseded by concurrency) blocks too.
#
# Usage:
#   scripts/require-main-green.sh <commit-sha>
#
# Behaviour by state (each with a distinct, clickable message):
#   success                 -> exit 0
#   failure / cancelled / … -> exit 1 (names the conclusion + run URL)
#   run in progress         -> poll until it completes, then decide; exit 1 on timeout
#   no run for the SHA       -> poll during a short grace, then exit 1
#
# On workflow_dispatch (GITHUB_EVENT_NAME set and != "push") the gate is a
# no-op: a dispatch run is a dry-run that publishes nothing. When
# GITHUB_EVENT_NAME is unset (local invocation / tests) the gate runs.
#
# Env (all optional; defaults shown):
#   REQUIRE_MAIN_GREEN_REPO          $GITHUB_REPOSITORY, else `gh repo view`
#   REQUIRE_MAIN_GREEN_WORKFLOW      ci.yml
#   REQUIRE_MAIN_GREEN_TIMEOUT       1080   # 18 min > ci backend 15-min cap
#   REQUIRE_MAIN_GREEN_INTERVAL      20     # poll seconds
#   REQUIRE_MAIN_GREEN_NO_RUN_GRACE  120    # seconds to wait for a run to appear
#
# Idempotent: read-only (gh api GET), safe to retry.
#
# Requires: gh (authenticated — GH_TOKEN in CI), jq.
set -euo pipefail

sha="${1:-}"
if [[ -z "$sha" ]]; then
	echo "usage: $0 <commit-sha>" >&2
	exit 2
fi

event="${GITHUB_EVENT_NAME:-}"
if [[ -n "$event" && "$event" != "push" ]]; then
	echo "require-main-green: event '$event' is not a tag push — CI gate skipped (dry-run publishes nothing)."
	exit 0
fi

repo="${REQUIRE_MAIN_GREEN_REPO:-${GITHUB_REPOSITORY:-}}"
if [[ -z "$repo" ]]; then
	repo="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
fi
workflow="${REQUIRE_MAIN_GREEN_WORKFLOW:-ci.yml}"
timeout="${REQUIRE_MAIN_GREEN_TIMEOUT:-1080}"
interval="${REQUIRE_MAIN_GREEN_INTERVAL:-20}"
no_run_grace="${REQUIRE_MAIN_GREEN_NO_RUN_GRACE:-120}"

echo "require-main-green: gating release on '$workflow' = success for $repo @ $sha"
start="$(date +%s)"

while :; do
	runs="$(gh api "repos/$repo/actions/workflows/$workflow/runs?head_sha=$sha&per_page=20" 2>/dev/null || echo '{}')"
	count="$(printf '%s' "$runs" | jq -r '(.workflow_runs // []) | length')"
	latest="$(printf '%s' "$runs" | jq -c '[(.workflow_runs // [])[] | select(.status=="completed")] | sort_by(.created_at) | last // empty')"
	elapsed=$(( $(date +%s) - start ))

	if [[ -n "$latest" ]]; then
		concl="$(printf '%s' "$latest" | jq -r '.conclusion')"
		url="$(printf '%s' "$latest" | jq -r '.html_url')"
		if [[ "$concl" == "success" ]]; then
			echo "require-main-green: CI green ✓ — $url"
			exit 0
		fi
		echo "require-main-green: BLOCKED — CI run $url concluded '$concl', not 'success'. Release blocked; re-run CI for $sha, or tag a commit whose CI run is green." >&2
		exit 1
	fi

	if [[ "$count" -eq 0 ]]; then
		if (( elapsed >= no_run_grace )); then
			echo "require-main-green: BLOCKED — no '$workflow' run found for $sha after ${no_run_grace}s. Push the commit to main and let CI complete before tagging." >&2
			exit 1
		fi
		echo "require-main-green: no '$workflow' run for $sha yet (${elapsed}s/${no_run_grace}s grace); waiting…"
	else
		running_url="$(printf '%s' "$runs" | jq -r '[(.workflow_runs // [])[] | select(.status!="completed")] | sort_by(.created_at) | last | .html_url // "?"')"
		echo "require-main-green: CI in progress for $sha ($running_url); waiting… (${elapsed}s/${timeout}s)"
	fi

	if (( elapsed >= timeout )); then
		echo "require-main-green: BLOCKED — timed out after ${timeout}s waiting for '$workflow' to complete for $sha. Release blocked." >&2
		exit 1
	fi
	sleep "$interval"
done
