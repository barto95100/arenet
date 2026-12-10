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

// previewEchoTemplate echoes every resolvable placeholder as text so a
// test can assert the sample values landed. Required placeholders +
// method=post keep it a legal template too.
const previewEchoTemplate = `<form method="post" action="{arenet.ban-appeal.action_url}">` +
	`<p>host={arenet.request.host} path={arenet.request.path} ` +
	`q={arenet.ban-appeal.captcha_question} max={arenet.ban-appeal.message_maxlen}</p>` +
	`<p>err={arenet.ban-appeal.error_message}</p>` +
	`<textarea name="message">{arenet.ban-appeal.message_value}</textarea>` +
	`<input type="hidden" name="challenge" value="{arenet.ban-appeal.captcha_token}">` +
	`<button type="submit">Send</button></form>`

// TestG_preview_empty_is_builtin — RenderPreview of an empty template is
// byte-identical to the built-in form rendered with the sample values.
// Proves the preview of "no custom template" shows the real built-in.
func TestG_preview_empty_is_builtin(t *testing.T) {
	got := RenderPreview(BanAppealTemplate{})
	want := formPage("en", previewCaptchaA, previewCaptchaB, previewCaptchaToken, "", "")
	if got != want {
		t.Errorf("RenderPreview(empty) != built-in formPage with sample values\n got=%q\nwant=%q", got, want)
	}
}

// TestG_preview_sample_values_invariant pins the fixed sample values as
// invariants. A dev who changes previewRequestHost / previewCaptchaToken
// / etc. must motivate it: this test turns the change red.
func TestG_preview_sample_values_invariant(t *testing.T) {
	out := RenderPreview(BanAppealTemplate{FormHTML: previewEchoTemplate})

	for _, want := range []string{
		"host=example.com",             // previewRequestHost
		"path=/",                       // previewRequestPath
		"q=3 + 4",                      // previewCaptchaA + previewCaptchaB
		"max=500",                      // maxMessageChars (single source)
		`value="PREVIEW"`,              // previewCaptchaToken
		`action="/_arenet/ban-appeal"`, // MountPath
		// previewErrorMessage — a custom template previews a non-empty sample
		// error so the operator sees where error_message lands (#413).
		"err=The verification answer was incorrect. Please try again.",
		// previewMessageValue — a custom template previews a non-empty sample
		// echoed message so the operator sees where message_value lands (#420).
		"I believe this block was a mistake — I only visit to read the forum.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("preview missing sample value %q\nfull output:\n%s", want, out)
		}
	}
}

// TestG_preview_parity_strips_script — the preview runs the SAME
// sanitizer as the live form, so a <script> in a candidate template is
// stripped. This is the load-bearing property: the editor can never show
// something the visitor would not actually receive.
func TestG_preview_parity_strips_script(t *testing.T) {
	tpl := BanAppealTemplate{FormHTML: previewEchoTemplate +
		`<script>alert(document.cookie)</script>`}
	out := RenderPreview(tpl)
	if strings.Contains(strings.ToLower(out), "<script") {
		t.Errorf("preview did NOT strip <script>:\n%s", out)
	}
}
