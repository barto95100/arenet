#!/usr/bin/env bash
# Arenet - extract-release-notes.sh (#379)
#
# Print a Keep-a-Changelog stub for a release tag, derived from its GitHub
# release notes. Seeds a CHANGELOG.md entry when reconstructing history or
# drafting a release — review and edit the output; it is a starting point,
# not a finished entry.
#
# Usage:
#   scripts/extract-release-notes.sh v2.87.2
#
# Requires: gh (authenticated), git.
set -euo pipefail

if [[ $# -ne 1 ]]; then
	echo "usage: $0 <tag>   (e.g. $0 v2.87.2)" >&2
	exit 2
fi

tag="$1"
repo="barto95100/arenet"

if ! command -v gh >/dev/null 2>&1; then
	echo "error: gh (GitHub CLI) is required and not on PATH" >&2
	exit 1
fi

# Release date (YYYY-MM-DD) from the published timestamp; empty if unknown.
date="$(gh release view "$tag" --repo "$repo" --json publishedAt \
	--jq '.publishedAt | split("T")[0]' 2>/dev/null || true)"

# Version without the leading v, for the Keep-a-Changelog heading.
version="${tag#v}"

echo "## [${version}] - ${date:-YYYY-MM-DD}"
echo
echo "<!-- review: sort the lines below into Added / Changed / Fixed / Security -->"
echo

# The raw release body; the maintainer re-sorts it into sections.
gh release view "$tag" --repo "$repo" --json body --jq '.body' 2>/dev/null \
	|| echo "<!-- no GitHub release found for ${tag} -->"

echo
echo "[${version}]: https://github.com/${repo}/compare/<previous-tag>...${tag}"
