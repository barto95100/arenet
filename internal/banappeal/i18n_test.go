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
	"reflect"
	"strings"
	"testing"
)

// G_catalog_parity — every catalogue field is populated in BOTH languages. A
// struct makes a missing field a compile error; this guard makes a left-EMPTY
// field a test failure, so a new string added to one language but not the other
// turns the suite red. It also asserts the two languages actually differ (a FR
// field accidentally left as its English text is caught).
func TestG_catalog_parity(t *testing.T) {
	en := reflect.ValueOf(enStrings)
	fr := reflect.ValueOf(frStrings)
	tp := en.Type()
	for i := 0; i < tp.NumField(); i++ {
		name := tp.Field(i).Name
		ev := en.Field(i).String()
		fv := fr.Field(i).String()
		if strings.TrimSpace(ev) == "" {
			t.Errorf("enStrings.%s is empty", name)
		}
		if strings.TrimSpace(fv) == "" {
			t.Errorf("frStrings.%s is empty", name)
		}
		// htmlLang legitimately differs; every visible string should too (a FR
		// field left as the English text is almost always a mistake).
		if name != "htmlLang" && ev == fv {
			t.Errorf("frStrings.%s is identical to English (%q) — untranslated?", name, ev)
		}
	}
}

// G_normalize_lang — unknown/empty codes fall back to English.
func TestG_normalize_lang(t *testing.T) {
	for _, in := range []string{"", "en", "EN", "de", "fr-FR", "xx"} {
		got := normalizeLang(in)
		if in == "fr" {
			continue
		}
		if got != "en" {
			t.Errorf("normalizeLang(%q) = %q; want en", in, got)
		}
	}
	if normalizeLang("fr") != "fr" {
		t.Error("normalizeLang(fr) != fr")
	}
}

// G_builtin_fallback_fr — an empty FormHTML/ConfirmHTML with Language=fr renders
// the French built-in (not English), via the exact handler render path.
func TestG_builtin_fallback_fr(t *testing.T) {
	form := renderForm(BanAppealTemplate{Language: "fr"}, 3, 4, "TOK", "", "", "example.com", "/")
	for _, w := range []string{`<html lang="fr">`, frStrings.formTitle, frStrings.formButton} {
		if !strings.Contains(form, w) {
			t.Errorf("fr built-in form missing %q", w)
		}
	}
	if strings.Contains(form, enStrings.formButton) {
		t.Errorf("fr built-in form leaked the English button %q", enStrings.formButton)
	}
	confirm := renderConfirm(BanAppealTemplate{Language: "fr"}, "example.com", "/")
	if !strings.Contains(confirm, frStrings.confirmTitle) || !strings.Contains(confirm, `<html lang="fr">`) {
		t.Errorf("fr built-in confirmation wrong:\n%s", confirm)
	}
}

// G_builtin_en_matches_formPage — the empty-template render in English is still
// byte-identical to the built-in formPage/confirmPage (defence against the
// language plumbing changing the default). Complements the SHA goldens.
func TestG_builtin_en_matches_formPage(t *testing.T) {
	for _, lang := range []string{"", "en"} {
		gotForm := renderForm(BanAppealTemplate{Language: lang}, 3, 4, "TOK", "", "", "h", "/p")
		wantForm := formPage("en", 3, 4, "TOK", "", "")
		if gotForm != wantForm {
			t.Errorf("renderForm(lang=%q) != formPage(en)", lang)
		}
		gotConfirm := renderConfirm(BanAppealTemplate{Language: lang}, "h", "/p")
		if gotConfirm != confirmPage("en", "") {
			t.Errorf("renderConfirm(lang=%q) != confirmPage(en)", lang)
		}
	}
}

// G_error_message_localized — the inline reject note is in the selected
// language, both in the built-in form and injected into a custom template via
// {error_message}.
func TestG_error_message_localized(t *testing.T) {
	builtinFR := renderForm(BanAppealTemplate{Language: "fr"}, 3, 4, "TOK", frStrings.captchaWrong, "", "h", "/p")
	if !strings.Contains(builtinFR, frStrings.captchaWrong) {
		t.Errorf("fr built-in reject note missing the French text")
	}
	custom := BanAppealTemplate{
		Language: "fr",
		FormHTML: `<form method="post" action="{arenet.ban-appeal.action_url}">` +
			`<p>{arenet.ban-appeal.error_message}</p>` +
			`<input name="challenge" value="{arenet.ban-appeal.captcha_token}"><input name="answer">` +
			`<textarea name="message"></textarea><button type="submit">x</button></form>`,
	}
	out := renderForm(custom, 3, 4, "TOK", frStrings.captchaWrong, "", "h", "/p")
	if !strings.Contains(out, frStrings.captchaWrong) {
		t.Errorf("custom template did not receive the French error_message")
	}
}

// G_custom_template_language_invariant_first_render — a custom template's FIRST
// render (empty note) is byte-identical regardless of Language: the catalogue
// only feeds the built-in and the error_message value, never the custom HTML.
func TestG_custom_template_language_invariant_first_render(t *testing.T) {
	const form = `<form method="post" action="{arenet.ban-appeal.action_url}">` +
		`<input name="challenge" value="{arenet.ban-appeal.captcha_token}"><input name="answer">` +
		`<textarea name="message">{arenet.ban-appeal.message_value}</textarea><button type="submit">x</button></form>`
	en := renderForm(BanAppealTemplate{FormHTML: form, Language: "en"}, 3, 4, "TOK", "", "", "h", "/p")
	fr := renderForm(BanAppealTemplate{FormHTML: form, Language: "fr"}, 3, 4, "TOK", "", "", "h", "/p")
	if en != fr {
		t.Errorf("custom template first render differs by language:\n en=%q\n fr=%q", en, fr)
	}
}

// G_escaping_preserved_fr — in the French built-in, the echoed visitor message
// and the token stay HTML-escaped (user/dynamic values), while trusted
// catalogue text keeps its raw apostrophes (not &#39;).
func TestG_escaping_preserved_fr(t *testing.T) {
	form := renderForm(BanAppealTemplate{Language: "fr"}, 3, 4, `a"<b>`, "", `<script>x`, "h", "/p")
	if strings.Contains(form, "<script>x") {
		t.Error("echoed message was not HTML-escaped in the fr built-in")
	}
	if !strings.Contains(form, "&lt;script&gt;x") {
		t.Error("echoed message escaping missing in the fr built-in")
	}
	if strings.Contains(form, "&#39;") {
		t.Errorf("fr catalogue apostrophe was escaped to &#39; in trusted text")
	}
}

// G_neutral_and_resolve_both_languages — neutral and resolve pages render in
// both languages with the right lang attribute and no cross-language leak.
func TestG_neutral_and_resolve_both_languages(t *testing.T) {
	cases := []struct {
		lang string
		cat  builtinStrings
	}{{"en", enStrings}, {"fr", frStrings}}
	for _, c := range cases {
		n := neutralPage(c.lang, c.cat.tooManyRequests)
		if !strings.Contains(n, `<html lang="`+c.cat.htmlLang+`">`) || !strings.Contains(n, c.cat.tooManyRequests) {
			t.Errorf("neutralPage(%s) wrong:\n%s", c.lang, n)
		}
		rc := resolveConfirmPage(c.lang, ActionApprove, "203.0.113.5", "TOK")
		if !strings.Contains(rc, c.cat.resolveConfirmTitle) || !strings.Contains(rc, c.cat.verbApprove) {
			t.Errorf("resolveConfirmPage(%s) wrong:\n%s", c.lang, rc)
		}
		rr := resolveResultPage(c.lang, false, "203.0.113.5", 0, "")
		if !strings.Contains(rr, c.cat.resolveResultTitleRejected) {
			t.Errorf("resolveResultPage(%s) wrong:\n%s", c.lang, rr)
		}
	}
}

// G_preview_fr_sample_note — a custom-template preview in French shows the
// French sample error note (the editor preview follows the language, #422/#413).
func TestG_preview_fr_sample_note(t *testing.T) {
	out := RenderPreview(BanAppealTemplate{FormHTML: previewEchoTemplate, Language: "fr"})
	if !strings.Contains(out, "err="+frStrings.captchaWrong) {
		t.Errorf("fr preview missing the French sample error note; got:\n%s", out)
	}
}

// G_builtin_csp_compliant — the built-in pages (both languages) carry no
// resource the v2.91.0 CSP would block: exactly one <style> block, no inline
// style= attribute, no <script>, no embedded subresource (<img>/<link>/src=),
// and no external stylesheet fetch (@import / url(http…)). A plain <a href>
// navigation is NOT a subresource and is deliberately not forbidden here.
func TestG_builtin_csp_compliant(t *testing.T) {
	for _, lang := range []string{"en", "fr"} {
		pages := map[string]string{
			"form":             formPage(lang, 3, 4, "TOK", catalog(lang).captchaWrong, "msg"),
			"confirm":          confirmPage(lang, ""),
			"neutral":          neutralPage(lang, catalog(lang).svcUnavailable),
			"resolve-confirm":  resolveConfirmPage(lang, ActionApprove, "203.0.113.5", "TOK"),
			"resolve-approved": resolveResultPage(lang, true, "203.0.113.5", 1, ""),
			"resolve-rejected": resolveResultPage(lang, false, "203.0.113.5", 0, ""),
		}
		for name, h := range pages {
			lower := strings.ToLower(h)
			if n := strings.Count(lower, "<style>"); n != 1 {
				t.Errorf("%s/%s: expected exactly one <style> block, got %d", lang, name, n)
			}
			for _, banned := range []string{"style=", "<script", "<img", "<link", " src=", "@import", "url(http"} {
				if strings.Contains(lower, banned) {
					t.Errorf("%s/%s: contains CSP-incompatible %q", lang, name, banned)
				}
			}
		}
	}
}
