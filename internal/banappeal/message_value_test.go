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

var reTextareaBody = regexp.MustCompile(`(?s)<textarea[^>]*>(.*?)</textarea>`)

// textareaContent returns the message <textarea>'s inner text from a rendered
// form (built-in or custom). Fails the test if there is no textarea.
func textareaContent(t *testing.T, body string) string {
	t.Helper()
	m := reTextareaBody.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no <textarea> in body:\n%s", body)
	}
	return m[1]
}

// postBadCaptcha solves a GET then submits a wrong answer with the given
// message, so the CAPTCHA reject path re-renders the form with the echo.
func postBadCaptcha(t *testing.T, h *Handler, store *Store, message string) string {
	t.Helper()
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer + "9"}, "message": {message}})
	if rec.Code != 200 {
		t.Fatalf("reject status = %d; want 200", rec.Code)
	}
	return rec.Body.String()
}

// TestG_prefill_after_captcha_reject — the built-in form echoes the submitted
// message back into the <textarea> after a CAPTCHA miss, so the visitor's text
// is not lost (#420).
func TestG_prefill_after_captcha_reject(t *testing.T) {
	h, store := setupHandler(t, stubResolver{})
	body := postBadCaptcha(t, h, store, "please reconsider my case")
	if got := textareaContent(t, body); got != "please reconsider my case" {
		t.Errorf("textarea content = %q; want the submitted message echoed back", got)
	}
}

// TestG_prefill_after_empty_reject — after an empty-message reject (#421) the
// echo is empty: a whitespace-only message is trimmed away, nothing leaks into
// the re-rendered <textarea>, and the empty-message note is shown.
func TestG_prefill_after_empty_reject(t *testing.T) {
	h, store := setupHandler(t, stubResolver{found: true})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer}, "message": {"   \t  "}})
	body := rec.Body.String()
	if !strings.Contains(body, emptyMessageNote) {
		t.Errorf("empty reject must show the note")
	}
	if got := textareaContent(t, body); got != "" {
		t.Errorf("textarea content = %q; want empty (whitespace trimmed, no leak)", got)
	}
}

// TestG_prefill_escaped_builtin — a message with HTML metacharacters, a
// </textarea> break-out and quotes is HTML-escaped in the (unsanitized) built-in
// form, so it cannot inject live markup nor close the textarea early.
func TestG_prefill_escaped_builtin(t *testing.T) {
	h, store := setupHandler(t, stubResolver{})
	body := postBadCaptcha(t, h, store, `x</textarea><script>alert(1)</script>"q"`)
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatalf("raw <script> survived the echo:\n%s", body)
	}
	if !strings.Contains(body, "&lt;script&gt;") || !strings.Contains(body, "&lt;/textarea&gt;") {
		t.Fatalf("echo was not HTML-escaped (script/textarea break-out not neutralised):\n%s", body)
	}
}

// TestG_prefill_custom_template — a custom template resolves the optional
// message_value token in its <textarea> with the escaped echo on a reject.
func TestG_prefill_custom_template(t *testing.T) {
	h, store := setupHandler(t, stubResolver{})
	const custom = `<!doctype html><html><body>
<form method="post" action="{arenet.ban-appeal.action_url}">
<span>{arenet.ban-appeal.captcha_question}</span>
<textarea name="message">{arenet.ban-appeal.message_value}</textarea>
<input name="answer">
<input type="hidden" name="challenge" value="{arenet.ban-appeal.captcha_token}">
<button type="submit">Go</button>
</form></body></html>`
	SetGlobalTemplateProvider(func() BanAppealTemplate { return BanAppealTemplate{FormHTML: custom} })
	body := postBadCaptcha(t, h, store, "keepmytext")
	if got := textareaContent(t, body); !strings.Contains(got, "keepmytext") {
		t.Errorf("custom textarea = %q; want the echoed message", got)
	}
	if strings.Contains(body, PlaceholderMessageValue) {
		t.Errorf("message_value token left unresolved:\n%s", body)
	}
}

// TestG_message_value_optional — a custom template that does NOT use the
// message_value token saves and re-renders exactly as before (the token is not
// required, and nothing about it leaks into the output).
func TestG_message_value_optional(t *testing.T) {
	const custom = `<!doctype html><html><body>
<form method="post" action="{arenet.ban-appeal.action_url}">
<span>{arenet.ban-appeal.captcha_question}</span>
<textarea name="message"></textarea>
<input name="answer">
<input type="hidden" name="challenge" value="{arenet.ban-appeal.captcha_token}">
<button type="submit">Go</button>
</form></body></html>`
	if err := ValidateTemplateHTML(custom); err != nil {
		t.Fatalf("template without message_value must validate (token is optional): %v", err)
	}
	h, store := setupHandler(t, stubResolver{})
	SetGlobalTemplateProvider(func() BanAppealTemplate { return BanAppealTemplate{FormHTML: custom} })
	body := postBadCaptcha(t, h, store, "whatever")
	if strings.Contains(body, PlaceholderMessageValue) {
		t.Errorf("message_value token must not appear when the template omits it:\n%s", body)
	}
	if got := textareaContent(t, body); got != "" {
		t.Errorf("textarea = %q; want empty (template omits the echo token)", got)
	}
}

// TestG_prefill_truncated — the echo is capped at maxMessageChars runes, the
// same bound as persistence.
func TestG_prefill_truncated(t *testing.T) {
	h, store := setupHandler(t, stubResolver{})
	long := strings.Repeat("a", maxMessageChars+200)
	body := postBadCaptcha(t, h, store, long)
	if n := len([]rune(textareaContent(t, body))); n != maxMessageChars {
		t.Errorf("echoed message = %d runes; want capped at %d", n, maxMessageChars)
	}
}

// TestG_prefill_no_field_leak — the echo carries ONLY the message. The CAPTCHA
// answer the visitor typed is never reflected into the form, and the message is
// not placed into the answer input.
func TestG_prefill_no_field_leak(t *testing.T) {
	h, store := setupHandler(t, stubResolver{})
	token, answer := solve(t, h, store)
	rec := doPOST(t, h, url.Values{"challenge": {token}, "answer": {answer + "9"}, "message": {"MSGTEXT"}})
	body := rec.Body.String()
	// The answer input must not be pre-filled at all (no value= on #answer).
	if regexp.MustCompile(`(?s)<input[^>]*\bid="answer"[^>]*\bvalue=`).MatchString(body) {
		t.Errorf("answer input was pre-filled; the echo must not touch the CAPTCHA field:\n%s", body)
	}
	// The message must appear ONLY inside the textarea, not reflected elsewhere.
	outside := body[:strings.Index(body, "<textarea")] + body[strings.Index(body, "</textarea>"):]
	if strings.Contains(outside, "MSGTEXT") {
		t.Errorf("message leaked outside the <textarea>:\n%s", body)
	}
}

// TestG_prefill_control_chars_filtered — arbitrage (c): disallowed control runes
// are stripped from the echo, while newline and tab are preserved so a
// multi-line message survives the round-trip.
func TestG_prefill_control_chars_filtered(t *testing.T) {
	h, store := setupHandler(t, stubResolver{})
	// NUL and a vertical-tab are disallowed; \n and \t must survive.
	body := postBadCaptcha(t, h, store, "line1\x00\nline2\tx\x0b")
	got := textareaContent(t, body)
	if strings.ContainsRune(got, '\x00') || strings.ContainsRune(got, '\x0b') {
		t.Errorf("disallowed control rune survived the echo: %q", got)
	}
	if !strings.Contains(got, "line1\nline2\tx") {
		t.Errorf("newline/tab were not preserved in the echo: %q", got)
	}
}

// TestG_message_value_empty_on_first_render — with an empty messageValue the
// token resolves to the empty string, leaving a template that adopts it
// byte-identical to the same template with the token removed (the
// "byte-identical first render to v2.91.0" guarantee).
func TestG_message_value_empty_on_first_render(t *testing.T) {
	const tpl = `<!doctype html><html><body>
<form method="post" action="{arenet.ban-appeal.action_url}">
<span>{arenet.ban-appeal.captcha_question}</span>
<textarea name="message">{arenet.ban-appeal.message_value}</textarea>
<input name="answer">
<input type="hidden" name="challenge" value="{arenet.ban-appeal.captcha_token}">
</form></body></html>`
	withToken := renderForm(BanAppealTemplate{FormHTML: tpl}, 1, 2, "T", "", "", "h", "/p")
	withoutToken := renderForm(
		BanAppealTemplate{FormHTML: strings.Replace(tpl, PlaceholderMessageValue, "", 1)},
		1, 2, "T", "", "", "h", "/p")
	if withToken != withoutToken {
		t.Fatalf("first render (empty echo) is not byte-identical to the token-less template\nwith=%q\nwithout=%q", withToken, withoutToken)
	}
	if strings.Contains(withToken, PlaceholderMessageValue) {
		t.Fatalf("token survived the empty-echo first render:\n%s", withToken)
	}
}
