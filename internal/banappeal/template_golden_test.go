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

// builtinFormGoldenSHA256 pins the exact byte output of the built-in form page
// for fixed inputs. Captured on unmodified code (#403 P1, before the
// custom-template render path existed). It is the non-regression instrument for
// D3 "fallback = current built-in, byte-identical": the fallback render path
// (empty FormHTML) MUST reproduce this exact output, and the built-in itself
// must not drift silently. A deliberate redesign of the built-in (P4) updates
// this constant in the same commit; never bless it to turn a red test green.
const builtinFormGoldenSHA256 = "bcb1c39c7d1a94ae45fff8754b843a46ec32fc825dda3f38eaed242253dfda91"

func builtinFormGolden() string {
	return formPage("en", 3, 4, "TESTTOKEN", "", "")
}

func TestG_builtin_form_golden(t *testing.T) {
	sum := sha256.Sum256([]byte(builtinFormGolden()))
	got := hex.EncodeToString(sum[:])
	if got != builtinFormGoldenSHA256 {
		t.Fatalf("built-in form page output changed.\n got sha256 = %s\nwant sha256 = %s\nIf this change is intentional, update builtinFormGoldenSHA256 in the same commit.", got, builtinFormGoldenSHA256)
	}
}
