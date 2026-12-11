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
	"net/url"
	"strings"
	"testing"
)

// controlCharsNote is the inline note shown when the message carries a
// disallowed control rune (#429). Must match enStrings.messageControlChars.
const controlCharsNote = "Your message contained characters that are not allowed. Please use plain text."

// TestG_control_chars_reject_via_rejectform — a message with a disallowed
// control rune now re-renders the form through rejectForm (#429): status 200,
// a FRESH challenge, the control-chars note, the echo with the control rune
// stripped, and nothing persisted. Before #429 it was a dead-end 400 neutral
// page (no form, no retry), so the fresh-challenge + 200 assertions fail-first
// against the old writeNeutral path.
func TestG_control_chars_reject_via_rejectform(t *testing.T) {
	// Banned stub so persistence is gated only by the message check, not the
	// #404 ban gate.
	h, store := setupHandler(t, stubResolver{found: true})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"bad\x00nul"}})

	if rec.Code != 200 {
		t.Fatalf("status = %d; want 200 (rejectForm, not a dead-end 400)", rec.Code)
	}
	body := rec.Body.String()

	// A fresh challenge is the discriminator vs the old neutral page: the form
	// is re-rendered with a new, verifiable token (the neutral page has none).
	m := reChallenge.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no challenge token in the re-rendered form (not a rejectForm path):\n%s", body)
	}
	if _, ok := store.Verify(m[1]); !ok {
		t.Errorf("re-rendered challenge token does not verify")
	}

	if !strings.Contains(body, controlCharsNote) {
		t.Errorf("control-chars reject must show the note %q; body:\n%s", controlCharsNote, body)
	}

	// The echo must never reinject the control rune; the rest of the text is
	// kept (prefillMessage strips only disallowed control runes).
	if got := textareaContent(t, body); got != "badnul" {
		t.Errorf("textarea content = %q; want %q (control rune stripped, rest kept)", got, "badnul")
	}
	if strings.ContainsRune(body, '\x00') {
		t.Errorf("NUL byte survived into the re-rendered page")
	}

	if n := countAppeals(t, store); n != 0 {
		t.Errorf("appeals = %d; want 0 (control-chars reject persists nothing)", n)
	}
}

// TestG_control_chars_only_reject — edge case: a message that is ONLY control
// runes. It is reported as a control-chars reject (checked before the empty
// check), with an empty echo after stripping, status 200, nothing persisted.
func TestG_control_chars_only_reject(t *testing.T) {
	h, store := setupHandler(t, stubResolver{found: true})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"\x00\x01\x02"}})

	if rec.Code != 200 {
		t.Fatalf("status = %d; want 200", rec.Code)
	}
	body := rec.Body.String()

	if !strings.Contains(body, controlCharsNote) {
		t.Errorf("a control-chars-only message must show the control-chars note, not the empty note; body:\n%s", body)
	}
	if strings.Contains(body, emptyMessageNote) {
		t.Errorf("a control-chars-only message must NOT fall through to the empty-message note")
	}
	if got := textareaContent(t, body); got != "" {
		t.Errorf("textarea content = %q; want empty (all runes stripped)", got)
	}
	if n := countAppeals(t, store); n != 0 {
		t.Errorf("appeals = %d; want 0", n)
	}
}
