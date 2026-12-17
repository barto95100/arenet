// Arenet - Homelab-friendly reverse proxy with integrated security
// Copyright (C) 2026  The Arenet Authors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see https://www.gnu.org/licenses/.

// Package changelog holds the regression guard for the repo-root
// CHANGELOG.md (#379). Test-only package: it owns no production code, only
// the invariant that the changelog keeps citing every backfilled release.
package changelog

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// changelogPath is relative to this test's directory (internal/changelog).
const changelogPath = "../../CHANGELOG.md"

// backfilledReleases is the pinned set of versions #379 committed to
// documenting. When a new release is tagged, add its version here and the
// matching heading + link to CHANGELOG.md — the same discipline CONTRIBUTING.md
// documents, now enforced: dropping a release fails this test.
var backfilledReleases = []string{
	"2.96.0",
	"2.95.1",
	"2.95.0",
	"2.94.0",
	"2.93.1",
	"2.93.0",
	"2.92.0",
	"2.91.0",
	"2.90.0",
	"2.89.0",
	"2.88.1",
	"2.88.0",
	"2.87.4",
	"2.87.3",
	"2.87.2", "2.87.1", "2.87.0",
	"2.86.1", "2.86.0",
	"2.85.0",
	"2.84.5", "2.84.4", "2.84.3", "2.84.2", "2.84.1", "2.84.0",
	"2.83.1",
}

func readChangelog(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(changelogPath)
	if err != nil {
		t.Fatalf("read %s: %v", changelogPath, err)
	}
	return string(raw)
}

// TestChangelog_HasUnreleasedSection pins that an [Unreleased] section exists
// (Keep a Changelog convention; where every PR's line lands first).
func TestChangelog_HasUnreleasedSection(t *testing.T) {
	src := readChangelog(t)
	if !strings.Contains(src, "## [Unreleased]") {
		t.Error("CHANGELOG.md has no '## [Unreleased]' section (Keep a Changelog convention)")
	}
	if !strings.Contains(src, "[Unreleased]: https://github.com/barto95100/arenet/compare/") {
		t.Error("CHANGELOG.md has no [Unreleased] compare link")
	}
}

// TestChangelog_CitesEveryBackfilledRelease is the #379 guard: every pinned
// release has a dated Keep-a-Changelog heading AND a compare-link reference.
// A backfill that drops a release — or a future release never added — fails
// here, naming the missing version.
func TestChangelog_CitesEveryBackfilledRelease(t *testing.T) {
	src := readChangelog(t)

	for _, v := range backfilledReleases {
		// Dated heading: "## [2.87.2] - 2026-12-06".
		headingRe := regexp.MustCompile(
			`(?m)^## \[` + regexp.QuoteMeta(v) + `\] - \d{4}-\d{2}-\d{2}\s*$`)
		if !headingRe.MatchString(src) {
			t.Errorf("CHANGELOG.md is missing a dated heading '## [%s] - YYYY-MM-DD'", v)
		}

		// Link reference: "[2.87.2]: https://github.com/.../compare/...".
		linkRef := fmt.Sprintf("[%s]: https://github.com/barto95100/arenet/compare/", v)
		if !strings.Contains(src, linkRef) {
			t.Errorf("CHANGELOG.md is missing the compare link '[%s]: …/compare/…'", v)
		}
	}
}
