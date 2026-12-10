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

package banappeal

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// These goldens pin the exact byte output of the built-in pages that the form
// golden (template_golden_test.go) does not cover: the confirmation page, the
// neutral error page, and the two operator resolve pages. All four share
// pageShell, so a restyle of the shell changes every one of them — without
// these, a P4 redesign would alter them silently. Captured on unmodified code
// (base main 7b1ca6a, before P4/#422). A deliberate redesign updates these
// constants in the same commit, with the diff reviewed; never bless one to turn
// a red test green.
const (
	builtinConfirmGoldenSHA256        = "8506e26d535203e0cbcae046cf34ea1582fdabbc84b048d436df594755e7d3f7"
	builtinNeutralGoldenSHA256        = "40c757f7be96cdd2e966c58aab072ccc441571ee73c7d5db132c35a3e79fd877"
	resolveConfirmApproveGoldenSHA256 = "ddd122f67a859ca34590d8080259a2f774ad57fe7064ed3b2f0ac12a73b6ffe9"
	resolveConfirmRejectGoldenSHA256  = "72047e217a48dcfe9d937fcc1deaecc39981203aee6995478353c4e3a583bd08"
	resolveResultApprovedGoldenSHA256 = "cd2c9d7230dc17e124e7c8fb8b0c8e51e24f69d5a3c0d174074330f775bda543"
	resolveResultRejectedGoldenSHA256 = "ca8862e6cf3e51aaf7abf417525155e52c92241c193e21711d82809e0401518c"
)

// neutralGoldenSample is a fixed message so the golden pins the shell + wrapping
// structure, not a moving string.
const neutralGoldenSample = "Too many requests. Please wait a few minutes and try again."

func assertGolden(t *testing.T, name, body, want string) {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	got := hex.EncodeToString(sum[:])
	if got != want {
		t.Fatalf("%s output changed.\n got sha256 = %s\nwant sha256 = %s\nIf this change is intentional (P4 redesign), update the constant in the same commit with the diff reviewed.", name, got, want)
	}
}

func TestG_builtin_confirm_golden(t *testing.T) {
	assertGolden(t, "confirmPage(\"\")", confirmPage("en", ""), builtinConfirmGoldenSHA256)
}

func TestG_builtin_neutral_golden(t *testing.T) {
	assertGolden(t, "neutralPage", neutralPage("en", neutralGoldenSample), builtinNeutralGoldenSHA256)
}

func TestG_resolve_confirm_golden(t *testing.T) {
	assertGolden(t, "resolveConfirmPage(approve)", resolveConfirmPage("en", ActionApprove, "203.0.113.5", "TESTTOKEN"), resolveConfirmApproveGoldenSHA256)
	assertGolden(t, "resolveConfirmPage(reject)", resolveConfirmPage("en", ActionReject, "203.0.113.5", "TESTTOKEN"), resolveConfirmRejectGoldenSHA256)
}

func TestG_resolve_result_golden(t *testing.T) {
	assertGolden(t, "resolveResultPage(approved)", resolveResultPage("en", true, "203.0.113.5", 2, ""), resolveResultApprovedGoldenSHA256)
	assertGolden(t, "resolveResultPage(rejected)", resolveResultPage("en", false, "203.0.113.5", 0, ""), resolveResultRejectedGoldenSHA256)
}
