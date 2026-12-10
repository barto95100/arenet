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

// TestG_confirm_empty_is_builtin — an empty ConfirmHTML renders the built-in
// confirmPage byte-identically (D-C2, zero regression vs v2.89.0), for both an
// empty and a custom success message.
func TestG_confirm_empty_is_builtin(t *testing.T) {
	for _, msg := range []string{"", "Thanks, we will review it."} {
		got := renderConfirm(BanAppealTemplate{SuccessMessage: msg}, "example.com", "/")
		want := confirmPage("en", msg)
		if got != want {
			t.Errorf("renderConfirm(empty confirmHTML, msg=%q) != confirmPage(msg)\n got=%q\nwant=%q", msg, got, want)
		}
	}
}

// TestG_confirm_custom_substitutes_escaped — a custom confirmation template
// substitutes the three confirmation placeholders, each HTML-escaped (D-C4).
func TestG_confirm_custom_substitutes_escaped(t *testing.T) {
	tpl := BanAppealTemplate{
		ConfirmHTML: `<html><body><h1>Merci</h1>` +
			`<p>msg={arenet.ban-appeal.success_message} host={arenet.request.host} path={arenet.request.path}</p>` +
			`</body></html>`,
		SuccessMessage: "<b>hi</b>",
	}
	out := renderConfirm(tpl, "evil\"<host>", "/p<ath")
	if !strings.Contains(out, "msg=&lt;b&gt;hi&lt;/b&gt;") {
		t.Errorf("success_message not HTML-escaped:\n%s", out)
	}
	if strings.Contains(out, "<b>hi</b>") {
		t.Errorf("raw success_message leaked unescaped:\n%s", out)
	}
	if !strings.Contains(out, "host=evil") || strings.Contains(out, `evil"<host>`) {
		t.Errorf("request.host not escaped:\n%s", out)
	}
}

// TestG_confirm_preview_empty_is_builtin — the confirmation preview of an empty
// template shows the built-in confirmPage with the sample values (the operator
// sees the real fallback).
func TestG_confirm_preview_empty_is_builtin(t *testing.T) {
	got := RenderConfirmPreview(BanAppealTemplate{SuccessMessage: "Thanks"})
	want := confirmPage("en", "Thanks")
	if got != want {
		t.Errorf("RenderConfirmPreview(empty) != confirmPage(sample)\n got=%q\nwant=%q", got, want)
	}
}

// TestG_confirm_strips_script — the confirmation runs the SAME sanitizer as the
// form, so a <script> in the template is stripped (public-surface defense).
func TestG_confirm_strips_script(t *testing.T) {
	tpl := BanAppealTemplate{ConfirmHTML: `<html><body><h1>Merci</h1><script>alert(1)</script></body></html>`}
	out := renderConfirm(tpl, "example.com", "/")
	if strings.Contains(strings.ToLower(out), "<script") {
		t.Errorf("confirmation did NOT strip <script>:\n%s", out)
	}
}

// TestG_confirm_svg_stripped_style_effects_survive — the empirical sanitizer
// contract the embedded example must obey (adjustment #1, probe 2026-12-09):
// inline <svg> is stripped (not allow-listed), but a <style> block carrying
// @keyframes / backdrop-filter survives verbatim. This is why the example uses
// a pure-CSS checkmark and puts effects in <style>, never inline.
func TestG_confirm_svg_stripped_style_effects_survive(t *testing.T) {
	tpl := BanAppealTemplate{ConfirmHTML: `<html><head><style>` +
		`@keyframes pop { from { transform: scale(.8) } to { transform: scale(1) } }` +
		`.card { backdrop-filter: blur(8px); animation: pop .3s ease both }` +
		`</style></head><body>` +
		`<svg viewBox="0 0 24 24"><path d="M20 6L9 17l-5-5"/></svg>` +
		`<div class="card">Merci</div></body></html>`}
	out := renderConfirm(tpl, "example.com", "/")
	if strings.Contains(strings.ToLower(out), "<svg") || strings.Contains(strings.ToLower(out), "<path") {
		t.Errorf("inline <svg>/<path> survived the sanitizer (expected stripped):\n%s", out)
	}
	for _, want := range []string{"@keyframes pop", "backdrop-filter: blur(8px)", "animation: pop"} {
		if !strings.Contains(out, want) {
			t.Errorf("<style> effect %q did NOT survive the sanitizer:\n%s", want, out)
		}
	}
}
