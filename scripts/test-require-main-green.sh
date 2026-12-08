#!/usr/bin/env bash
# Arenet - test-require-main-green.sh (#407)
#
# Non-regression replay for require-main-green.sh. Exercises the four gate
# states against real, stable commit SHAs so the exit code + message of each
# path stays pinned. Read-only (gh api GET); requires gh (authenticated) + jq.
#
# Usage: scripts/test-require-main-green.sh
#
# SHAs used (chosen because their CI history is immutable):
#   c850ea4… v2.88.1 CHANGELOG cut — ci run concluded SUCCESS   -> expect exit 0
#   a6be162… #409 merge commit     — ci run concluded CANCELLED -> expect exit 1
#   0000000…0 (bogus)              — no ci run at all           -> expect exit 1
# The timeout path is driven from the bogus SHA with grace > timeout so the
# loop falls through to the timeout branch deterministically.
set -euo pipefail

cd "$(dirname "$0")/.."
GATE="scripts/require-main-green.sh"

SHA_SUCCESS="c850ea480dcdbcb980fc9bb49a74ce5e34ed8967"
SHA_CANCELLED="a6be1627fdd93f3ee6af1c581d81ad85cbe7837c"
SHA_NONE="0000000000000000000000000000000000000000"

fails=0

# run_case <name> <expected-exit> <expected-message-substring> <sha> [ENV=val ...]
run_case() {
	local name="$1" want_exit="$2" want_msg="$3" sha="$4"
	shift 4
	local out rc
	out="$(env "$@" bash "$GATE" "$sha" 2>&1)" && rc=0 || rc=$?
	if [[ "$rc" -ne "$want_exit" ]]; then
		echo "FAIL [$name]: exit $rc, want $want_exit"
		printf '  output: %s\n' "$out"
		fails=$((fails + 1))
		return
	fi
	if [[ -n "$want_msg" && "$out" != *"$want_msg"* ]]; then
		echo "FAIL [$name]: message missing '$want_msg'"
		printf '  output: %s\n' "$out"
		fails=$((fails + 1))
		return
	fi
	echo "PASS [$name]: exit $rc${want_msg:+, matched '$want_msg'}"
}

echo "== require-main-green.sh replay =="

# G_success_proceeds
run_case "success_proceeds" 0 "CI green" "$SHA_SUCCESS"

# G_cancelled_blocks
run_case "cancelled_blocks" 1 "concluded 'cancelled'" "$SHA_CANCELLED"

# G_no_run_fails (grace 0 -> immediate no-run block)
run_case "no_run_fails" 1 "no 'ci.yml' run found" "$SHA_NONE" \
	REQUIRE_MAIN_GREEN_NO_RUN_GRACE=0

# G_in_progress_polls_then_timeout (grace > timeout -> timeout branch, fast)
run_case "polls_then_timeout" 1 "timed out after" "$SHA_NONE" \
	REQUIRE_MAIN_GREEN_NO_RUN_GRACE=999 REQUIRE_MAIN_GREEN_TIMEOUT=1 REQUIRE_MAIN_GREEN_INTERVAL=1

echo "== done =="
if [[ "$fails" -ne 0 ]]; then
	echo "$fails case(s) FAILED" >&2
	exit 1
fi
echo "all cases passed"
