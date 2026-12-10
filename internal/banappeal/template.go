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
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
)

// Placeholder tokens the operator may use in a custom form template: 7 core
// tokens (#403 D4) plus two OPTIONAL feedback tokens, error_message (#413) and
// message_value (#420). Any other `{…}` is passed through as literal text by
// the substitution and then sanitized. Values are HTML-escaped at substitution
// time; the whole document is then run through banAppealSanitizer, so a token
// sitting in an attribute (action_url, captcha_token, message_maxlen) is a real
// escaped value by the time bluemonday sees it — never a `{…}` it would URL-
// encode (the resolve-before-sanitize rule).
const (
	PlaceholderRequestHost     = "{arenet.request.host}"
	PlaceholderRequestPath     = "{arenet.request.path}"
	PlaceholderMessageMaxlen   = "{arenet.ban-appeal.message_maxlen}"
	PlaceholderCaptchaQuestion = "{arenet.ban-appeal.captcha_question}"
	PlaceholderCaptchaToken    = "{arenet.ban-appeal.captcha_token}"
	PlaceholderActionURL       = "{arenet.ban-appeal.action_url}"
	PlaceholderSuccessMessage  = "{arenet.ban-appeal.success_message}"
	// PlaceholderErrorMessage is the OPTIONAL inline-error token (#413). It is
	// never required (absent from requiredPlaceholders): it resolves to the
	// handler's short, generic failure note (HTML-escaped) when a CAPTCHA retry
	// re-renders the form, and to the empty string on the first display — so a
	// template carrying it is byte-identical to v2.90.0 on first render. The
	// built-in form already shows the note via formPage; this token gives a
	// CUSTOM template the same inline feedback (which renderForm otherwise drops).
	PlaceholderErrorMessage = "{arenet.ban-appeal.error_message}"
	// PlaceholderMessageValue is the OPTIONAL message-echo token (#420). It is
	// never required (absent from requiredPlaceholders). It resolves to the
	// visitor's own submitted message (HTML-escaped) when a reject re-renders the
	// form, so the text is not lost, and to the empty string on the first display
	// — so a template carrying it is byte-identical to v2.91.0 on first render.
	// Intended for the <textarea> content; the built-in form pre-fills it there
	// automatically. The echoed value is control-stripped, trimmed and capped at
	// message_maxlen, and never carries any field other than the message.
	PlaceholderMessageValue = "{arenet.ban-appeal.message_value}"
)

// requiredPlaceholders must appear in a non-empty custom template, else the
// form cannot function (no CAPTCHA field → every appellant is rejected).
var requiredPlaceholders = []string{
	PlaceholderCaptchaToken,
	PlaceholderCaptchaQuestion,
	PlaceholderActionURL,
}

// Form field names the POST handler reads from the submitted form
// (serveSubmit: r.PostForm.Get). A custom template supplies VALUES via
// placeholders, not these names, so it MUST name its inputs with exactly these
// strings or every appeal silently breaks (bad captcha / lost message). The
// handler and the save-time validator both reference these constants, and
// TestG_required_field_names_pinned pins them to the wire contract.
const (
	FieldChallenge = "challenge"
	FieldAnswer    = "answer"
	FieldMessage   = "message"
)

// requiredFieldNames is the set a non-empty custom template must carry as input
// name= attributes (mirror of requiredPlaceholders, for the field-name check).
var requiredFieldNames = []string{FieldChallenge, FieldAnswer, FieldMessage}

// fieldNameRE builds a quote-flexible matcher for name="<field>" (single, double
// or unquoted), case-insensitive, used by ValidateTemplateHTML.
func fieldNameRE(field string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)\bname\s*=\s*["']?` + regexp.QuoteMeta(field) + `\b`)
}

// formMethodPostRE matches a <form ... method="post" ...> opening tag
// (case-insensitive, quote-flexible). The custom template must POST.
var formMethodPostRE = regexp.MustCompile(`(?i)<form[^>]*\bmethod\s*=\s*["']?post\b`)

// ValidateTemplateHTML applies the save-time validation (#403 D2): a non-empty
// custom template must carry every required placeholder and a method="post"
// form. The message is actionable (names the missing token). An empty template
// is valid — it means "use the built-in form". This validator lives here (not
// in storage) because it owns the placeholder set; the P2 save endpoint calls
// it before persisting.
func ValidateTemplateHTML(formHTML string) error {
	if formHTML == "" {
		return nil
	}
	for _, ph := range requiredPlaceholders {
		if !strings.Contains(formHTML, ph) {
			return fmt.Errorf("ban-appeal template: missing required placeholder %s", ph)
		}
	}
	if !formMethodPostRE.MatchString(formHTML) {
		return fmt.Errorf(`ban-appeal template: requires a form with method="post"`)
	}
	// Field names: placeholders supply values, not names. Without the exact
	// input names the handler reads, the form passes validation but breaks
	// every appeal. The error names the missing field so the operator can fix
	// it (mirror of the placeholder message).
	for _, field := range requiredFieldNames {
		if !fieldNameRE(field).MatchString(formHTML) {
			return fmt.Errorf(`ban-appeal template: missing required form field name="%s"`, field)
		}
	}
	return nil
}

// BanAppealTemplate is the resolved template snapshot the handler renders from.
// It is the decoupled value the TemplateProvider seam returns, so the handler
// never imports the storage package.
type BanAppealTemplate struct {
	// FormHTML is the operator form-page template. Empty → built-in form.
	FormHTML string
	// ConfirmHTML is the operator confirmation-page template. Empty → built-in
	// confirmPage (#403 follow-up).
	ConfirmHTML string
	// SuccessMessage is the operator confirmation text (empty → built-in
	// wording). Rendered HTML-escaped.
	SuccessMessage string
	// Language selects the built-in pages' language and the localized inline
	// error note (#422): "" or "en" → English, "fr" → French. It has no effect
	// on a custom FormHTML/ConfirmHTML, whose wording the operator owns.
	Language string
}

// TemplateProvider returns the current template snapshot. It is a seam so the
// handler stays decoupled from storage (mirror of ClientIPFunc / BanResolver).
type TemplateProvider func() BanAppealTemplate

var globalTemplateProvider atomic.Pointer[TemplateProvider]

// SetGlobalTemplateProvider installs the template seam. nil clears it (the
// handler then always serves the built-in form).
func SetGlobalTemplateProvider(fn TemplateProvider) {
	if fn == nil {
		globalTemplateProvider.Store(nil)
		return
	}
	globalTemplateProvider.Store(&fn)
}

// GlobalTemplateProvider returns the installed provider, or nil.
func GlobalTemplateProvider() TemplateProvider {
	p := globalTemplateProvider.Load()
	if p == nil {
		return nil
	}
	return *p
}

// currentTemplate returns the live template snapshot, or a zero value (built-in)
// when no provider is installed.
func currentTemplate() BanAppealTemplate {
	if fn := GlobalTemplateProvider(); fn != nil {
		return fn()
	}
	return BanAppealTemplate{}
}

// renderForm renders the appeal form. Empty FormHTML → the built-in
// formPage(...) unchanged (byte-identical fallback, D3), which still shows the
// inline error note. A custom template substitutes the fixed placeholder set
// (each value HTML-escaped) and is sanitized. The optional error_message token
// (#413) resolves to the handler's short failure note — empty on the first
// display, non-empty on a CAPTCHA retry — giving a custom template the same
// inline feedback the built-in form has (which renderForm used to drop).
func renderForm(tpl BanAppealTemplate, a, b int, token, note, messageValue, host, path string) string {
	if tpl.FormHTML == "" {
		return formPage(normalizeLang(tpl.Language), a, b, token, note, messageValue)
	}
	repl := strings.NewReplacer(
		PlaceholderRequestHost, html.EscapeString(host),
		PlaceholderRequestPath, html.EscapeString(path),
		PlaceholderMessageMaxlen, strconv.Itoa(maxMessageChars),
		PlaceholderCaptchaQuestion, html.EscapeString(fmt.Sprintf("%d + %d", a, b)),
		PlaceholderCaptchaToken, html.EscapeString(token),
		PlaceholderActionURL, html.EscapeString(MountPath),
		PlaceholderSuccessMessage, html.EscapeString(tpl.SuccessMessage),
		PlaceholderErrorMessage, html.EscapeString(note),
		PlaceholderMessageValue, html.EscapeString(messageValue),
	)
	return sanitizeFormHTML(repl.Replace(tpl.FormHTML))
}

// renderConfirm renders the confirmation page shown after a successful
// submission (#403 follow-up). Empty ConfirmHTML → the built-in
// confirmPage(SuccessMessage) unchanged (byte-identical fallback, D-C2). A
// custom template substitutes the three confirmation placeholders (each value
// HTML-escaped) and is sanitized through the SAME banAppealSanitizer the form
// uses — so what the operator previews is byte-for-byte what a visitor gets,
// and a hostile template cannot smuggle a script onto the public surface.
//
// Allowed confirmation placeholders: success_message, request.host,
// request.path. The CAPTCHA/action tokens are not meaningful here (the appeal
// is already submitted) and are left as literal text if present.
func renderConfirm(tpl BanAppealTemplate, host, path string) string {
	if tpl.ConfirmHTML == "" {
		return confirmPage(normalizeLang(tpl.Language), tpl.SuccessMessage)
	}
	repl := strings.NewReplacer(
		PlaceholderSuccessMessage, html.EscapeString(tpl.SuccessMessage),
		PlaceholderRequestHost, html.EscapeString(host),
		PlaceholderRequestPath, html.EscapeString(path),
	)
	return sanitizeFormHTML(repl.Replace(tpl.ConfirmHTML))
}

// RenderConfirmPreview renders a candidate confirmation template through the
// EXACT same pipeline the live POST handler uses (renderConfirm), with the
// fixed sample host/path. An empty template previews the built-in confirmPage
// with the configured SuccessMessage. Mirror of RenderPreview.
func RenderConfirmPreview(tpl BanAppealTemplate) string {
	return renderConfirm(tpl, previewRequestHost, previewRequestPath)
}

// Preview sample values (#403 P2). These are INVARIANTS: RenderPreview
// resolves the placeholders with exactly these values so the editor
// preview is deterministic. A future change here must be motivated — a
// guard (G_preview_sample_values_invariant) pins them. message_maxlen is
// NOT listed: it is always derived from maxMessageChars (single source).
const (
	previewCaptchaA     = 3
	previewCaptchaB     = 4
	previewCaptchaToken = "PREVIEW"
	previewRequestHost  = "example.com"
	previewRequestPath  = "/"
	// previewMessageValue is the sample echoed message the editor preview shows so
	// an operator can see where {arenet.ban-appeal.message_value} lands and what a
	// reject re-render looks like with the visitor's text restored (#420).
	// Preview-only: the live first GET passes an empty value, so this never
	// affects the visitor-facing first render.
	previewMessageValue = "I believe this block was a mistake — I only visit to read the forum."
	// previewErrorMessage is the sample inline error the editor preview shows so
	// an operator can see where {arenet.ban-appeal.error_message} lands and what
	// a failed-CAPTCHA retry looks like (#413). Preview-only: the live first GET
	// passes an empty note, so this never affects the visitor-facing first render.
	previewErrorMessage = "The verification answer was incorrect. Please try again."
)

// RenderPreview renders a candidate template through the EXACT same
// pipeline the live GET handler uses (renderForm → sanitizeFormHTML),
// with the fixed sample placeholder values above. It is the server-side
// preview behind the P2 preview endpoint.
//
// Because it wraps the unmodified renderForm, the editor preview and the
// visitor-facing form cannot diverge in how they sanitize HTML or
// resolve placeholders — there is exactly one sanitize path. An empty
// template previews the built-in form (renderForm falls back to formPage
// with these sample values).
func RenderPreview(tpl BanAppealTemplate) string {
	// Sample feedback values ONLY for a custom template, so the operator can see
	// where {arenet.ban-appeal.error_message} (#413) and
	// {arenet.ban-appeal.message_value} (#420) land. An empty template previews
	// the built-in form with no note and no echo — byte-identical to the live
	// first render.
	note := ""
	messageValue := ""
	if tpl.FormHTML != "" {
		// The sample inline error follows the selected language (#422), so the
		// operator previews the note in the language visitors will see. For "en"
		// this is byte-identical to the previous fixed sample.
		note = catalog(normalizeLang(tpl.Language)).captchaWrong
		messageValue = previewMessageValue
	}
	return renderForm(tpl, previewCaptchaA, previewCaptchaB, previewCaptchaToken, note, messageValue, previewRequestHost, previewRequestPath)
}
