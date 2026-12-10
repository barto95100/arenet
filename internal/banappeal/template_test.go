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
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// customTemplate is a minimal VALID custom form (carries the 3 required
// placeholders + method="post"), with placeholders in attribute position so the
// resolve-before-sanitize path is exercised.
const customTemplate = `<!doctype html>
<html lang="en"><head><title>Appeal</title></head><body>
<h1>Custom appeal</h1>
<p>Host: {arenet.request.host} Path: {arenet.request.path}</p>
<p>Note: {arenet.ban-appeal.success_message}</p>
<form method="post" action="{arenet.ban-appeal.action_url}" accept-charset="utf-8">
  <textarea name="message" maxlength="{arenet.ban-appeal.message_maxlen}"></textarea>
  <label for="answer">What is {arenet.ban-appeal.captcha_question}?</label>
  <input id="answer" name="answer" type="text" inputmode="numeric" autocomplete="off" required>
  <input type="hidden" name="challenge" value="{arenet.ban-appeal.captcha_token}">
  <button type="submit">Submit appeal</button>
</form></body></html>`

func installTemplate(t *testing.T, tpl BanAppealTemplate) {
	t.Helper()
	SetGlobalTemplateProvider(func() BanAppealTemplate { return tpl })
	t.Cleanup(func() { SetGlobalTemplateProvider(nil) })
}

// --- D3 fallback byte-identity ---------------------------------------------

func TestG_fallback_byte_identical_when_unset(t *testing.T) {
	// The empty-template render path must reproduce the built-in formPage
	// output exactly, and match the pinned golden for fixed inputs.
	got := renderForm(BanAppealTemplate{}, 3, 4, "TESTTOKEN", "", "", "host.example", "/p")
	want := formPage("en", 3, 4, "TESTTOKEN", "", "")
	if got != want {
		t.Fatalf("empty-template render diverged from built-in formPage")
	}
	sum := sha256.Sum256([]byte(got))
	if h := hex.EncodeToString(sum[:]); h != builtinFormGoldenSHA256 {
		t.Fatalf("fallback sha256 = %s, want golden %s", h, builtinFormGoldenSHA256)
	}
}

// --- the key fix: attribute placeholders survive sanitize ------------------

func TestG_attr_placeholder_survives_sanitize(t *testing.T) {
	out := renderForm(BanAppealTemplate{FormHTML: customTemplate}, 2, 6, "TOK123abc", "", "", "h", "/p")
	if strings.Contains(out, "%7B") || strings.Contains(out, "{arenet.") {
		t.Fatalf("placeholder was mangled or left unresolved:\n%s", out)
	}
	for _, want := range []string{
		`action="/_arenet/ban-appeal"`,
		`value="TOK123abc"`,
		`maxlength="500"`,
		`2 + 6`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("resolved output missing %q:\n%s", want, out)
		}
	}
}

// --- captcha freshness survives templating ---------------------------------

func TestG_captcha_token_always_fresh_per_GET(t *testing.T) {
	h, _ := setupHandler(t, stubResolver{found: true})
	installTemplate(t, BanAppealTemplate{FormHTML: customTemplate})
	tok1 := extractChallenge(t, doGET(t, h).Body.String())
	tok2 := extractChallenge(t, doGET(t, h).Body.String())
	if tok1 == "" || tok2 == "" {
		t.Fatalf("missing challenge token in custom-template render")
	}
	if tok1 == tok2 {
		t.Fatalf("challenge token not fresh across GETs: %q == %q", tok1, tok2)
	}
}

// --- sanitizer strips dangerous constructs ---------------------------------

func TestG_sanitize_strips_script_tag(t *testing.T) {
	tpl := BanAppealTemplate{FormHTML: customTemplate + "<script>alert(1)</script>"}
	out := renderForm(tpl, 1, 1, "T", "", "", "h", "/p")
	if strings.Contains(strings.ToLower(out), "<script") {
		t.Fatalf("script tag survived sanitize:\n%s", out)
	}
}

func TestG_sanitize_strips_handler_attrs(t *testing.T) {
	tpl := BanAppealTemplate{FormHTML: strings.Replace(customTemplate,
		`<h1>Custom appeal</h1>`, `<h1 onclick="steal()" onload="x()">Custom appeal</h1>`, 1)}
	out := renderForm(tpl, 1, 1, "T", "", "", "h", "/p")
	if strings.Contains(strings.ToLower(out), "onclick") || strings.Contains(strings.ToLower(out), "onload") {
		t.Fatalf("event-handler attribute survived sanitize:\n%s", out)
	}
}

func TestG_sanitize_restricts_input_type_whitelist(t *testing.T) {
	tpl := BanAppealTemplate{FormHTML: strings.NewReplacer(
		`<button type="submit">Submit appeal</button>`,
		`<button type="reset">Reset</button><input type="file" name="x"><input type="password" name="p">`,
		`method="post"`, `method="dialog"`, // also widen the form method to a disallowed value
	).Replace(customTemplate)}
	out := renderForm(tpl, 1, 1, "T", "", "", "h", "/p")
	for _, bad := range []string{`type="file"`, `type="password"`, `type="reset"`, `method="dialog"`} {
		if strings.Contains(out, bad) {
			t.Fatalf("disallowed value %q survived sanitize:\n%s", bad, out)
		}
	}
}

// --- reflected request values are escaped ----------------------------------

func TestG_placeholder_values_escaped(t *testing.T) {
	out := renderForm(BanAppealTemplate{FormHTML: customTemplate}, 1, 1, "T", "", "",
		`evil"><script>alert(1)</script>`, "/p")
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Fatalf("reflected Host was not escaped:\n%s", out)
	}
}

// --- success_message resolution + escaping ---------------------------------

func TestG_success_message_resolves_in_form_placeholder(t *testing.T) {
	out := renderForm(BanAppealTemplate{FormHTML: customTemplate, SuccessMessage: "Mail us at help"}, 1, 1, "T", "", "", "h", "/p")
	if !strings.Contains(out, "Mail us at help") {
		t.Fatalf("success_message placeholder did not resolve:\n%s", out)
	}
}

func TestG_success_message_escaped_in_confirm_page(t *testing.T) {
	out := confirmPage("en", `<script>alert(1)</script>`)
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Fatalf("success message not escaped on confirm page:\n%s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Fatalf("expected escaped success message on confirm page:\n%s", out)
	}
}

// --- save-time validation (D2) ---------------------------------------------

func TestG_no_captcha_placeholder_breaks_save(t *testing.T) {
	// Missing the required captcha_token placeholder.
	noCaptcha := strings.ReplaceAll(customTemplate, PlaceholderCaptchaToken, "")
	err := ValidateTemplateHTML(noCaptcha)
	if err == nil || !strings.Contains(err.Error(), PlaceholderCaptchaToken) {
		t.Fatalf("expected actionable error naming %s, got %v", PlaceholderCaptchaToken, err)
	}
	// Missing method="post".
	noPost := strings.ReplaceAll(customTemplate, `method="post"`, `method="get"`)
	err = ValidateTemplateHTML(noPost)
	if err == nil || !strings.Contains(err.Error(), `method="post"`) {
		t.Fatalf(`expected actionable error naming method="post", got %v`, err)
	}
	// A complete template validates; an empty one is valid (built-in).
	if err := ValidateTemplateHTML(customTemplate); err != nil {
		t.Fatalf("valid template rejected: %v", err)
	}
	if err := ValidateTemplateHTML(""); err != nil {
		t.Fatalf("empty template (built-in) rejected: %v", err)
	}
}

// --- form field-name validation (separate ticket) -------------------------

// TestG_missing_field_name_breaks_save — a template carrying the required
// placeholders + method=post but a wrong/absent input name is rejected with an
// actionable error naming the missing field. The placeholders supply values,
// not field names; without name="challenge"/"answer"/"message" the handler
// reads nothing and every appeal silently breaks.
func TestG_missing_field_name_breaks_save(t *testing.T) {
	cases := map[string]string{
		FieldAnswer:    strings.Replace(customTemplate, `name="answer"`, `name="reponse"`, 1),
		FieldChallenge: strings.Replace(customTemplate, `name="challenge"`, `name="jeton"`, 1),
		FieldMessage:   strings.Replace(customTemplate, `name="message"`, `name="msg"`, 1),
	}
	for field, tpl := range cases {
		err := ValidateTemplateHTML(tpl)
		if err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("missing name=%q: expected actionable error naming it, got %v", field, err)
		}
	}
	// The canonical template (correct names) still validates.
	if err := ValidateTemplateHTML(customTemplate); err != nil {
		t.Fatalf("canonical template rejected by name validation: %v", err)
	}
}

// TestG_required_field_names_pinned — cross-boundary pin: the field-name
// constants the validator enforces MUST equal the exact wire strings the POST
// handler reads (r.PostForm.Get) and the handler tests submit
// (url.Values{"challenge","answer","message"}). A rename on one side without
// the other silently breaks every appeal; this reddens on any drift.
func TestG_required_field_names_pinned(t *testing.T) {
	if FieldChallenge != "challenge" || FieldAnswer != "answer" || FieldMessage != "message" {
		t.Fatalf("field-name constants drifted from the wire contract: challenge=%q answer=%q message=%q",
			FieldChallenge, FieldAnswer, FieldMessage)
	}
}

// --- security invariants preserved with a custom template ------------------

func TestG_not_banned_response_still_indistinguishable(t *testing.T) {
	// Real persist (banned).
	hBanned, sBanned := setupHandler(t, stubResolver{found: true})
	installTemplate(t, BanAppealTemplate{FormHTML: customTemplate, SuccessMessage: "Thanks"})
	tok, ans := solve(t, hBanned, sBanned)
	banned := doPOST(t, hBanned, url.Values{"challenge": {tok}, "answer": {ans}, "message": {"please"}}).Body.String()

	// Not banned (drop).
	hNot, sNot := setupHandler(t, stubResolver{found: false})
	installTemplate(t, BanAppealTemplate{FormHTML: customTemplate, SuccessMessage: "Thanks"})
	tok2, ans2 := solve(t, hNot, sNot)
	notBanned := doPOST(t, hNot, url.Values{"challenge": {tok2}, "answer": {ans2}, "message": {"please"}}).Body.String()

	if banned != notBanned {
		t.Fatalf("not-banned drop is distinguishable from real success:\n--- banned ---\n%s\n--- not ---\n%s", banned, notBanned)
	}
}

func TestG_rate_limit_still_enforced(t *testing.T) {
	h, store := setupHandler(t, stubResolver{found: true})
	installTemplate(t, BanAppealTemplate{FormHTML: customTemplate})
	var last int
	for i := 0; i < postMaxPerWindow+2; i++ {
		tok, ans := solve(t, h, store)
		last = doPOST(t, h, url.Values{"challenge": {tok}, "answer": {ans}, "message": {"x"}}).Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("rate limit not enforced with custom template: last code = %d", last)
	}
	_ = store
}

func TestG_body_cap_still_2kib(t *testing.T) {
	h, store := setupHandler(t, stubResolver{found: true})
	installTemplate(t, BanAppealTemplate{FormHTML: customTemplate})
	tok, ans := solve(t, h, store)
	big := strings.Repeat("a", maxBodyBytes+1)
	rec := doPOST(t, h, url.Values{"challenge": {tok}, "answer": {ans}, "message": {big}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("body cap not enforced with custom template: code = %d", rec.Code)
	}
	if n := countAppeals(t, store); n != 0 {
		t.Fatalf("oversized body persisted an appeal: %d rows", n)
	}
}

// extractChallenge pulls the hidden challenge token value out of a rendered
// form (sanitized output).
func extractChallenge(t *testing.T, body string) string {
	t.Helper()
	m := reChallenge.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}
