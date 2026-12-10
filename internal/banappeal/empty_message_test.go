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
	"regexp"
	"strings"
	"testing"
)

// emptyMessageNote is the inline note shown when the message is empty (#421).
const emptyMessageNote = "Please enter a message."

// mintToken signs a valid CAPTCHA token directly (no GET), so a test can reach
// the message validation with a custom template installed without depending on
// how that template renders the challenge field.
func mintToken(t *testing.T, store *Store) (token, answer string) {
	t.Helper()
	tok, err := store.Sign(map[string]string{"a": "3", "b": "4", "salt": "zz"}, captchaTTL)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return tok, "7"
}

// TestG_empty_message_rejected — a VALID CAPTCHA with an empty message is
// rejected: neutral 200 re-render of the form (fresh challenge + the inline
// note), and NOTHING is persisted. Banned stub so persistence is gated only by
// the message check, not the #404 ban gate.
func TestG_empty_message_rejected(t *testing.T) {
	h, store := setupHandler(t, stubResolver{found: true})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {""}})

	if rec.Code != 200 {
		t.Fatalf("status = %d; want neutral 200 (non-oracular re-render)", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, emptyMessageNote) {
		t.Errorf("re-render missing the empty-message note %q; body:\n%s", emptyMessageNote, body)
	}
	if !strings.Contains(body, `name="challenge"`) || !strings.Contains(body, "Submit appeal") {
		t.Errorf("empty-message reject must re-render the full form; body:\n%s", body)
	}
	if n := countAppeals(t, store); n != 0 {
		t.Errorf("appeals = %d; want 0 (empty message must not persist)", n)
	}
}

// TestG_whitespace_message_rejected — a message that is only spaces/tabs/newlines
// is empty after trim and must be rejected exactly like a blank one.
func TestG_whitespace_message_rejected(t *testing.T) {
	h, store := setupHandler(t, stubResolver{found: true})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"  \t \n  "}})

	if rec.Code != 200 {
		t.Fatalf("status = %d; want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), emptyMessageNote) {
		t.Errorf("whitespace-only message must be rejected with the empty-message note")
	}
	if n := countAppeals(t, store); n != 0 {
		t.Errorf("appeals = %d; want 0 (whitespace-only message must not persist)", n)
	}
}

// TestG_empty_reject_regenerates_challenge — the re-rendered form carries a
// FRESH challenge token, not the spent one (mirror of the CAPTCHA-miss path).
func TestG_empty_reject_regenerates_challenge(t *testing.T) {
	h, store := setupHandler(t, stubResolver{found: true})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {""}})
	m := reChallenge.FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatalf("no challenge token in the re-rendered form:\n%s", rec.Body.String())
	}
	if m[1] == token {
		t.Errorf("re-render reused the spent challenge token; want a fresh one")
	}
}

// TestG_captcha_checked_before_empty_message — a bad CAPTCHA with an empty
// message is rejected on the CAPTCHA (its note), never on the message. Proves
// the empty-message check sits AFTER the CAPTCHA, so the message is not an
// oracle probed without solving the challenge.
func TestG_captcha_checked_before_empty_message(t *testing.T) {
	h, store := setupHandler(t, stubResolver{found: true})
	token, answer := solve(t, h, store)
	wrong := answer + "9"
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {wrong}, "message": {""}})
	body := rec.Body.String()
	if !strings.Contains(body, "verification answer was incorrect") {
		t.Errorf("bad CAPTCHA + empty message must show the CAPTCHA note; body:\n%s", body)
	}
	if strings.Contains(body, emptyMessageNote) {
		t.Errorf("message note leaked before the CAPTCHA was proven (ordering oracle)")
	}
	if n := countAppeals(t, store); n != 0 {
		t.Errorf("appeals = %d; want 0", n)
	}
}

// TestG_empty_reject_parity_custom_template — the empty-message reject fires the
// same way with a custom template, re-rendering the CUSTOM form (not the
// built-in) and nothing persisted. Validation lives in serveSubmit and is
// template-agnostic, so built-in and custom stay in parity.
func TestG_empty_reject_parity_custom_template(t *testing.T) {
	h, store := setupHandler(t, stubResolver{found: true})
	const custom = `<!doctype html><html><body>
<p>CUSTOM-FORM-MARKER</p>
<p>{arenet.ban-appeal.error_message}</p>
<form method="post" action="{arenet.ban-appeal.action_url}">
<span>{arenet.ban-appeal.captcha_question}</span>
<textarea name="message"></textarea>
<input name="answer">
<input type="hidden" name="challenge" value="{arenet.ban-appeal.captcha_token}">
<button type="submit">Go</button>
</form></body></html>`
	SetGlobalTemplateProvider(func() BanAppealTemplate { return BanAppealTemplate{FormHTML: custom} })

	token, answer := mintToken(t, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"   "}})

	if rec.Code != 200 {
		t.Fatalf("status = %d; want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "CUSTOM-FORM-MARKER") {
		t.Errorf("empty reject must re-render the CUSTOM form; body:\n%s", body)
	}
	if !strings.Contains(body, emptyMessageNote) {
		t.Errorf("empty reject must resolve the error_message note into the custom form")
	}
	if n := countAppeals(t, store); n != 0 {
		t.Errorf("appeals = %d; want 0 (custom-template empty message must not persist)", n)
	}
}

var reTextareaRequired = regexp.MustCompile(`(?s)<textarea[^>]*\brequired\b`)

// TestG_builtin_textarea_required — the built-in form's message <textarea>
// carries a client-side required attribute (arbitrage d). Server validation
// stays authoritative; this is a convenience for JS-enabled browsers.
func TestG_builtin_textarea_required(t *testing.T) {
	h, _ := setupHandler(t, stubResolver{})
	body := doGET(t, h).Body.String()
	if !reTextareaRequired.MatchString(body) {
		t.Errorf("built-in <textarea> must carry required; body:\n%s", body)
	}
}
