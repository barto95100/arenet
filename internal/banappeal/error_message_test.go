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
	"strings"
	"testing"
)

// errorTokenTemplate is a VALID custom form (3 required placeholders + method
// post + the 3 field names) that ALSO carries the optional error_message token
// in text position, so the #413 guards can observe how it resolves.
const errorTokenTemplate = `<!doctype html>
<html lang="en"><head><title>Appeal</title></head><body>
<p class="err">{arenet.ban-appeal.error_message}</p>
<form method="post" action="{arenet.ban-appeal.action_url}" accept-charset="utf-8">
  <textarea name="message" maxlength="{arenet.ban-appeal.message_maxlen}"></textarea>
  <label for="answer">What is {arenet.ban-appeal.captcha_question}?</label>
  <input id="answer" name="answer" type="text" required>
  <input type="hidden" name="challenge" value="{arenet.ban-appeal.captcha_token}">
  <button type="submit">Submit appeal</button>
</form></body></html>`

// TestG_error_message_pinned pins the token literal: the Go constant and the
// TS BAN_APPEAL_PLACEHOLDERS entry are the two halves of one wire contract and
// neither can see the other. A rename on one side rings a bell here.
func TestG_error_message_pinned(t *testing.T) {
	if PlaceholderErrorMessage != "{arenet.ban-appeal.error_message}" {
		t.Fatalf("PlaceholderErrorMessage drifted: %q", PlaceholderErrorMessage)
	}
}

// TestG_error_message_resolves_on_retry — a non-empty note (the CAPTCHA-retry
// case) lands at the token position in a custom template, and the token itself
// is gone.
func TestG_error_message_resolves_on_retry(t *testing.T) {
	out := renderForm(BanAppealTemplate{FormHTML: errorTokenTemplate}, 1, 2, "T",
		"The verification answer was incorrect. Please try again.", "", "h", "/p")
	if strings.Contains(out, "{arenet.ban-appeal.error_message}") {
		t.Fatalf("error_message token left unresolved:\n%s", out)
	}
	if !strings.Contains(out, "The verification answer was incorrect. Please try again.") {
		t.Fatalf("retry note did not land in the rendered form:\n%s", out)
	}
}

// TestG_error_message_empty_on_first_render — the first GET passes an empty
// note (serveForm). The token must resolve to the empty string, leaving the
// surrounding markup byte-identical to the same template with the token deleted.
// This is the "byte-identical first render to v2.90.0" guarantee for a template
// that adopts the new token.
func TestG_error_message_empty_on_first_render(t *testing.T) {
	withToken := renderForm(BanAppealTemplate{FormHTML: errorTokenTemplate}, 1, 2, "T", "", "", "h", "/p")
	withoutToken := renderForm(
		BanAppealTemplate{FormHTML: strings.Replace(errorTokenTemplate, PlaceholderErrorMessage, "", 1)},
		1, 2, "T", "", "", "h", "/p")
	if withToken != withoutToken {
		t.Fatalf("first render (empty note) is not byte-identical to the token-less template\nwith=%q\nwithout=%q", withToken, withoutToken)
	}
	if strings.Contains(withToken, "{arenet.ban-appeal.error_message}") {
		t.Fatalf("token survived the empty-note first render:\n%s", withToken)
	}
}

// TestG_error_message_escaped — a note carrying HTML metacharacters is escaped
// at substitution (resolve-before-sanitize), so no live markup can be injected
// through the error channel even if the handler note ever carried any.
func TestG_error_message_escaped(t *testing.T) {
	out := renderForm(BanAppealTemplate{FormHTML: errorTokenTemplate}, 1, 2, "T",
		`<img src=x onerror=alert(1)>&"`, "", "h", "/p")
	if strings.Contains(out, "<img") {
		t.Fatalf("error note HTML was not escaped (raw <img survived):\n%s", out)
	}
	if !strings.Contains(out, "&lt;img") {
		t.Fatalf("error note was not HTML-escaped as expected:\n%s", out)
	}
}

// TestG_error_message_not_required — the token is OPTIONAL. A template WITHOUT
// it still validates (it carries the required set), and a template with ONLY
// error_message (missing the required captcha/action tokens) is still rejected
// — proving error_message never joined requiredPlaceholders.
func TestG_error_message_not_required(t *testing.T) {
	if err := ValidateTemplateHTML(customTemplate); err != nil {
		t.Fatalf("template without error_message must validate, got: %v", err)
	}
	onlyError := `<form method="post"><p>{arenet.ban-appeal.error_message}</p>` +
		`<input name="challenge"><input name="answer"><textarea name="message"></textarea></form>`
	if err := ValidateTemplateHTML(onlyError); err == nil {
		t.Fatal("a template carrying only error_message (no required placeholders) must be rejected")
	}
}
