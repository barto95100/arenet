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
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"html"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const (
	// ModuleID is the Caddy module identifier emitted by caddymgr on the
	// dedicated ban-appeal route.
	ModuleID = "http.handlers.arenet_ban_appeal"
	// HandlerName is the short handler name in the emitted Caddy JSON.
	// Referenced from internal/caddymgr so this package is pulled in for
	// its init()-time RegisterModule (mirror of accessdenied/errorvars).
	HandlerName = "arenet_ban_appeal"

	// MountPath is the single exact path the handler is mounted on. The
	// "_arenet" prefix is a reserved AreNET namespace (#363 P2 D-P2).
	MountPath = "/_arenet/ban-appeal"

	// maxBodyBytes caps a POST body (D4). Ample for a short plain-text
	// appeal + the CAPTCHA fields; blocks bulk injection.
	maxBodyBytes = 2 << 10 // 2 KiB
	// maxMessageChars is the user-facing message cap; the store backstops
	// at MaxMessageLen (1000 runes).
	maxMessageChars = 500
	// captchaTTL bounds how long a rendered CAPTCHA challenge stays valid.
	captchaTTL = 10 * time.Minute

	// Per-IP sliding-window budgets (the client IP is the banned entity,
	// so a per-IP budget subsumes a per-decision_id one — decision_id is 0
	// in P2). GET mints challenges (cheaper) and is more generous than POST.
	getMaxPerWindow  = 30
	postMaxPerWindow = 6
	rateWindow       = 10 * time.Minute
)

// ClientIPFunc is the trusted-proxy-aware client-IP seam, identical in
// shape to accessdenied.ClientIPFunc so one cmd/arenet wiring covers both.
type ClientIPFunc func(r *http.Request) string

// BanResolver resolves the ban scenario for a client IP from the local
// decision_event mirror (NO LAPI call). It is used both to capture display
// context server-side at submit time AND to gate persistence (#404): an
// authoritative "not banned" answer means the submission is ignored. Never
// used to key identity (the client IP is the authoritative key).
//
// The three returns are distinct on purpose:
//   - banned=true  → an active ban exists; scenario is its (possibly empty) value.
//   - banned=false, err=nil → AUTHORITATIVELY not banned; the handler drops
//     the submission (neutral success, nothing persisted).
//   - err != nil → the lookup could not be performed (degraded DB); the
//     handler must fail OPEN and persist with an empty scenario, so a
//     transient error never swallows a genuinely-banned user's appeal.
type BanResolver interface {
	ResolveScenario(ctx context.Context, ip string) (scenario string, banned bool, err error)
}

func init() {
	caddy.RegisterModule(Handler{})
}

// Handler is the arenet_ban_appeal middleware serving the public appeal
// form. It carries no JSON config — its dependencies are process-wide
// seams installed by cmd/arenet (Caddy builds Handler from JSON and cannot
// inject Go pointers — the constraint countryblock/accessdenied solved).
type Handler struct{}

// CaddyModule returns the module info. Value receiver: Caddy calls this on
// a zero value to discover the type (mirror of accessdenied/errorvars).
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  ModuleID,
		New: func() caddy.Module { return new(Handler) },
	}
}

// ServeHTTP serves the appeal form (GET) and submission (POST) on the
// single mount path. Every response is marked no-store (each GET embeds a
// fresh expiring challenge). A missing store seam (degraded boot) yields a
// neutral 503 so nothing panics. This handler runs on a dedicated route
// whose chain deliberately OMITS the CrowdSec gate, so it is reachable by a
// banned IP — it is therefore the whole public attack surface and validates
// all input itself.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, _ caddyhttp.Handler) error {
	setNoStore(w)
	// Resolve the template ONCE per request: it carries the built-in language
	// (#422) and the custom template, and is read through the rate-limited seam.
	tpl := currentTemplate()
	lang := normalizeLang(tpl.Language)
	s := catalog(lang)
	store := GlobalStore()
	if store == nil {
		writeNeutral(w, http.StatusServiceUnavailable, lang, s.svcUnavailable)
		return nil
	}
	ip := resolveClientIP(r)

	switch r.Method {
	case http.MethodGet:
		return h.serveForm(w, r, ip, store, tpl, lang)
	case http.MethodPost:
		return h.serveSubmit(w, r, ip, store, tpl, lang)
	default:
		w.Header().Set("Allow", "GET, POST")
		writeNeutral(w, http.StatusMethodNotAllowed, lang, s.methodNotAllowed)
		return nil
	}
}

// serveForm renders the generic appeal form with a fresh signed CAPTCHA
// challenge. It performs NO ban lookup — the form is identical whether or
// not the IP is banned, so the page is not an oracle for ban status.
func (h *Handler) serveForm(w http.ResponseWriter, r *http.Request, ip string, store *Store, tpl BanAppealTemplate, lang string) error {
	s := catalog(lang)
	if !getLimiter.allow(ip) {
		slog.Warn("ban-appeal: rate limit triggered", slog.String("client_ip", ip), slog.String("phase", "get"))
		writeNeutral(w, http.StatusTooManyRequests, lang, s.tooManyRequests)
		return nil
	}
	a, err1 := randDigit()
	b, err2 := randDigit()
	salt, err3 := randSalt()
	if err1 != nil || err2 != nil || err3 != nil {
		writeNeutral(w, http.StatusServiceUnavailable, lang, s.svcUnavailable)
		return nil
	}
	token, err := store.Sign(map[string]string{
		"a":    strconv.Itoa(a),
		"b":    strconv.Itoa(b),
		"salt": salt,
	}, captchaTTL)
	if err != nil {
		writeNeutral(w, http.StatusServiceUnavailable, lang, s.svcUnavailable)
		return nil
	}
	writeHTML(w, http.StatusOK, renderForm(tpl, a, b, token, "", "", r.Host, r.URL.Path))
	return nil
}

// serveSubmit validates the body-capped submission (CAPTCHA + plain-text
// message), rate-limits by IP, resolves the scenario SERVER-SIDE from the
// client IP, and persists a pending appeal.
//
// decision_id stays 0 in P2 by anti-IDOR design. The P3 unban resolves
// active decisions dynamically against LAPI at approval time. NEVER populate
// decision_id from a client-supplied identifier, even "for consistency".
func (h *Handler) serveSubmit(w http.ResponseWriter, r *http.Request, ip string, store *Store, tpl BanAppealTemplate, lang string) error {
	s := catalog(lang)
	// Body cap FIRST (before parsing): a hostile client cannot make us buffer
	// megabytes. MaxBytesReader makes ParseForm fail once the cap is exceeded.
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		slog.Warn("ban-appeal: submission body too large or malformed", slog.String("client_ip", ip))
		writeNeutral(w, http.StatusBadRequest, lang, s.submissionUnprocessable)
		return nil
	}
	if !postLimiter.allow(ip) {
		slog.Warn("ban-appeal: rate limit triggered", slog.String("client_ip", ip), slog.String("phase", "post"))
		writeNeutral(w, http.StatusTooManyRequests, lang, s.tooManyRequests)
		return nil
	}

	// CAPTCHA: verify the signed challenge and the arithmetic answer.
	token := r.PostForm.Get(FieldChallenge)
	claims, ok := store.Verify(token)
	if !ok {
		h.rejectForm(w, r, store, ip, tpl, lang, "captcha_token", s.captchaExpired)
		return nil
	}
	want, err := captchaExpected(claims)
	if err != nil {
		h.rejectForm(w, r, store, ip, tpl, lang, "captcha_claims", s.captchaInvalid)
		return nil
	}
	got, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get(FieldAnswer)))
	if err != nil || got != want {
		h.rejectForm(w, r, store, ip, tpl, lang, "captcha_answer", s.captchaWrong)
		return nil
	}

	// Message: plain text only. Control chars (except newline/tab) are rejected
	// (#429) through the SAME non-oracular path as a CAPTCHA miss or an empty
	// message (rejectForm): status 200, a fresh challenge, an inline note, and
	// NOTHING persisted. The echo is cleaned (prefillMessage strips the control
	// runes) so the visitor keeps the rest of their text and can retry. The
	// reject is reached only AFTER a valid CAPTCHA (like the empty-message
	// reject), so the note reveals nothing new about CAPTCHA validity. The
	// length cap (maxMessageChars) is still a silent truncation (length, not
	// content).
	msg := r.PostForm.Get(FieldMessage)
	if hasDisallowedControl(msg) {
		h.rejectForm(w, r, store, ip, tpl, lang, "control_chars", s.messageControlChars)
		return nil
	}
	// Empty (or whitespace-only after trim) message is rejected AFTER the CAPTCHA
	// (#421). Checking it before the CAPTCHA would turn the message into an oracle
	// probed without solving the challenge. The reject uses the SAME non-oracular
	// path as a CAPTCHA miss (rejectForm): status 200, a fresh challenge, an inline
	// note, and NOTHING persisted.
	trimmed := strings.TrimSpace(msg)
	if trimmed == "" {
		h.rejectForm(w, r, store, ip, tpl, lang, "message_empty", s.messageEmpty)
		return nil
	}
	msg = truncateRunes(trimmed, maxMessageChars)

	// Identity is SERVER-DERIVED only. Any decision_id / scenario / ip fields
	// in the request are ignored (anti-IDOR, G_no_client_supplied_identifier).
	//
	// Persistence is gated on an AUTHORITATIVE ban verdict (#404): a valid
	// submission from an IP that is provably not banned is dropped with the
	// SAME neutral success as a real one (no status/body/header oracle —
	// G_not_banned_response_is_indistinguishable), so the admin history is not
	// polluted with empty-scenario appeals from non-banned IPs. A lookup that
	// cannot be performed fails OPEN (persist), so a degraded DB never swallows
	// a genuinely-banned user's appeal.
	scenario := ""
	if resolver := GlobalBanResolver(); resolver != nil {
		sc, banned, err := resolver.ResolveScenario(r.Context(), ip)
		switch {
		case err != nil:
			// Degraded lookup: fail open, persist with empty scenario.
			slog.Warn("ban-appeal: ban lookup failed, persisting fail-open",
				slog.String("actor", "ban-appeal-submit"),
				slog.String("client_ip", ip), slog.String("err", err.Error()))
		case !banned:
			// Authoritatively not banned: drop silently, same neutral success.
			// MUST be byte-identical to the real-persist confirmation below
			// (same successMessage), so not-banned is not an oracle (#404).
			slog.Info("ban-appeal: submission from non-banned IP ignored",
				slog.String("client_ip", ip))
			writeHTML(w, http.StatusOK, renderConfirm(tpl, r.Host, r.URL.Path))
			return nil
		default:
			scenario = sc
		}
	}
	if _, err := store.Create(r.Context(), NewAppeal{
		ClientIP:   ip,
		DecisionID: 0, // see the anti-IDOR note above.
		Scenario:   scenario,
		Message:    msg,
	}); err != nil {
		slog.Error("ban-appeal: failed to persist appeal", slog.String("client_ip", ip), slog.String("err", err.Error()))
		writeNeutral(w, http.StatusServiceUnavailable, lang, s.saveFailed)
		return nil
	}
	slog.Info("ban-appeal: appeal submitted", slog.String("client_ip", ip), slog.String("scenario", scenario))
	writeHTML(w, http.StatusOK, renderConfirm(tpl, r.Host, r.URL.Path))
	return nil
}

// rejectForm re-renders the form with a fresh challenge and an error note,
// so a failed CAPTCHA can be retried. Status 200 keeps the page
// non-oracular (no distinct status to probe for a CAPTCHA miss). It logs the
// reason at INFO for operator visibility (expected user error, not abuse).
func (h *Handler) rejectForm(w http.ResponseWriter, r *http.Request, store *Store, ip string, tpl BanAppealTemplate, lang, reason, note string) {
	slog.Info("ban-appeal: submission rejected", slog.String("client_ip", ip), slog.String("reason", reason))
	s := catalog(lang)
	a, err1 := randDigit()
	b, err2 := randDigit()
	salt, err3 := randSalt()
	if err1 != nil || err2 != nil || err3 != nil {
		writeNeutral(w, http.StatusServiceUnavailable, lang, s.svcUnavailable)
		return
	}
	token, err := store.Sign(map[string]string{"a": strconv.Itoa(a), "b": strconv.Itoa(b), "salt": salt}, captchaTTL)
	if err != nil {
		writeNeutral(w, http.StatusServiceUnavailable, lang, s.svcUnavailable)
		return
	}
	// Echo the visitor's own message back so a reject (CAPTCHA miss or empty
	// message) does not lose their text (#420). Only the message field is echoed,
	// never the CAPTCHA answer/token. It is HTML-escaped at render time.
	prefill := prefillMessage(r.PostForm.Get(FieldMessage))
	writeHTML(w, http.StatusOK, renderForm(tpl, a, b, token, note, prefill, r.Host, r.URL.Path))
}

// prefillMessage derives the value echoed back into the form after a reject,
// from the raw submitted message. Disallowed control runes are stripped (the
// same whitespace the persistence path permits — newline, carriage return, tab
// — is kept, so a multi-line message survives), then it is trimmed and capped
// at maxMessageChars. It carries only the message, never any other field.
func prefillMessage(raw string) string {
	return truncateRunes(strings.TrimSpace(stripDisallowedControl(raw)), maxMessageChars)
}

// stripDisallowedControl removes control runes other than the permitted
// whitespace (newline, carriage return, tab) — the mirror of
// hasDisallowedControl, used to make a re-rendered message safe to display.
func stripDisallowedControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return -1
		}
		return r
	}, s)
}

// captchaExpected returns a+b from verified claims.
func captchaExpected(claims map[string]string) (int, error) {
	a, err := strconv.Atoi(claims["a"])
	if err != nil {
		return 0, err
	}
	b, err := strconv.Atoi(claims["b"])
	if err != nil {
		return 0, err
	}
	return a + b, nil
}

// hasDisallowedControl reports whether s has a control rune other than the
// permitted whitespace (newline, carriage return, tab).
func hasDisallowedControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return true
		}
	}
	return false
}

// --- client IP ------------------------------------------------------------

func resolveClientIP(r *http.Request) string {
	if fn := GlobalClientIPFn(); fn != nil {
		return fn(r)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// --- randomness ------------------------------------------------------------

// randDigit returns a uniform int in [1,9].
func randDigit() (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(9))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()) + 1, nil
}

// randSalt returns 8 random bytes, base64url, binding each challenge so two
// GETs differ even for the same arithmetic.
func randSalt() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// --- limiters (package singletons; tests may replace) ----------------------

var (
	getLimiter  = newSlidingLimiter(getMaxPerWindow, rateWindow)
	postLimiter = newSlidingLimiter(postMaxPerWindow, rateWindow)
)

// --- seams (atomic.Pointer late-install, mirror of accessdenied) -----------

var (
	globalStore       atomic.Pointer[Store]
	globalBanResolver atomic.Pointer[BanResolver]
	globalClientIPFn  atomic.Pointer[ClientIPFunc]
)

// SetGlobalStore installs the process-wide appeal store the handler writes
// to and signs with. nil clears it (the handler then serves a neutral 503).
func SetGlobalStore(s *Store) { globalStore.Store(s) }

// GlobalStore returns the installed store, or nil.
func GlobalStore() *Store { return globalStore.Load() }

// SetGlobalBanResolver installs the scenario resolver seam. nil clears it
// (scenario is then stored empty).
func SetGlobalBanResolver(r BanResolver) {
	if r == nil {
		globalBanResolver.Store(nil)
		return
	}
	globalBanResolver.Store(&r)
}

// GlobalBanResolver returns the installed resolver, or nil.
func GlobalBanResolver() BanResolver {
	p := globalBanResolver.Load()
	if p == nil {
		return nil
	}
	return *p
}

// SetGlobalClientIPFn installs the trusted-proxy-aware client-IP seam.
func SetGlobalClientIPFn(fn ClientIPFunc) {
	if fn == nil {
		globalClientIPFn.Store(nil)
		return
	}
	globalClientIPFn.Store(&fn)
}

// GlobalClientIPFn returns the installed client-IP seam, or nil.
func GlobalClientIPFn() ClientIPFunc {
	p := globalClientIPFn.Load()
	if p == nil {
		return nil
	}
	return *p
}

// --- response helpers ------------------------------------------------------

// setNoStore forbids caching of the form (fresh expiring challenge per GET).
func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

// Security headers posted on EVERY HTML response of the appeal + resolve
// handlers (both route through writeHTML). The template is admin-authored but
// served on the PUBLIC surface reachable by a banned IP, so the sanitizer is
// the primary barrier; these headers are defence-in-depth behind it.
//
// The CSP is deliberately tight. No script-src: scripts stay forbidden (the
// sanitizer strips them, the CSP would block any that slipped through).
// style-src 'unsafe-inline' allows the <style> block operators use.
// img-src admits a same-origin / data: / https logo (the assumed compromise so
// a logo may be hosted elsewhere — NOT widened further; an operator who wants
// to avoid 'https:' can inline the logo as a data: URI). form-action 'self'
// matches the relative same-origin POST the form and resolve pages use, and
// holds behind Arenet-as-front-proxy (the page and its action share an origin).
// base-uri 'none' + frame-ancestors 'none' block <base> hijacking and framing.
//
// KNOWN LIMITATION: default-src 'none' sets no font-src and style-src carries
// only 'unsafe-inline', so a custom template that pulls an EXTERNAL web font
// (@font-face/@import from a URL) is blocked — operators must use system fonts
// or a data: URI font. The built-in pages and the documented example templates
// use system fonts only, so nothing shipped is affected.
const (
	banAppealCSP = "default-src 'none'; style-src 'unsafe-inline'; " +
		"img-src 'self' data: https:; form-action 'self'; " +
		"base-uri 'none'; frame-ancestors 'none'"
	banAppealFrameOptions  = "DENY"
	banAppealContentTypeNO = "nosniff"
	banAppealReferrer      = "no-referrer"
)

// setSecurityHeaders posts the defence-in-depth headers. Called from writeHTML
// so no response path (form, confirmation, neutral error, resolve pages) can
// forget them. Must run before WriteHeader.
func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", banAppealCSP)
	h.Set("X-Frame-Options", banAppealFrameOptions)
	h.Set("X-Content-Type-Options", banAppealContentTypeNO)
	h.Set("Referrer-Policy", banAppealReferrer)
}

func writeHTML(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	setSecurityHeaders(w)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func writeNeutral(w http.ResponseWriter, status int, lang, msg string) {
	writeHTML(w, status, neutralPage(lang, msg))
}

// Interface guard: Handler is a Caddy HTTP middleware.
var _ caddyhttp.MiddlewareHandler = (*Handler)(nil)

// --- pages (self-contained, no JS, no external assets) ---------------------

// formPage renders the built-in form in the given language (#422). Catalogue
// strings are trusted static content embedded as-is (so "en" stays byte-
// identical and "fr" reads cleanly); only the dynamic values (the echoed
// visitor message, the CAPTCHA token, the mount path) are HTML-escaped. The
// localized inline note is a catalogue string too, embedded directly.
func formPage(lang string, a, b int, token, note, messageValue string) string {
	s := catalog(lang)
	noteHTML := ""
	if note != "" {
		noteHTML = `<p class="note">` + note + `</p>`
	}
	verif := fmt.Sprintf(s.formLabelVerification, a, b)
	return pageShell(lang, s.formTitle, fmt.Sprintf(`
    <h1>%s</h1>
    <p>%s</p>
    %s
    <form method="post" action="%s" accept-charset="utf-8">
      <label for="message">%s</label>
      <textarea id="message" name="message" rows="5" maxlength="%d" required
                placeholder="%s">%s</textarea>
      <label for="answer">%s</label>
      <input id="answer" name="answer" type="text" inputmode="numeric"
             autocomplete="off" required>
      <input type="hidden" name="challenge" value="%s">
      <button type="submit">%s</button>
    </form>`,
		s.formTitle, s.formIntro, noteHTML, html.EscapeString(MountPath),
		s.formLabelMessage, maxMessageChars, s.formPlaceholder,
		html.EscapeString(messageValue), verif, html.EscapeString(token), s.formButton))
}

// confirmPage renders the post-submission confirmation in the given language.
// An empty successMessage reproduces the built-in wording; a non-empty one is
// HTML-escaped (operator text) and shown in its place. The same confirmPage
// output is returned for a real persist AND a #404 not-banned drop, so the two
// stay indistinguishable.
func confirmPage(lang, successMessage string) string {
	s := catalog(lang)
	msg := s.confirmDefaultMsg
	if successMessage != "" {
		msg = html.EscapeString(successMessage)
	}
	return pageShell(lang, s.confirmTitle, `
    <h1>`+s.confirmTitle+`</h1>
    <p>`+msg+`</p>`)
}

// neutralPage wraps a localized message in the shell. msg MUST be a trusted,
// localized catalogue string (never user input) — it is embedded as-is so a
// French apostrophe is not mangled; the built-in never routes user data here.
func neutralPage(lang, msg string) string {
	s := catalog(lang)
	return pageShell(lang, s.formTitle, `
    <h1>`+s.formTitle+`</h1>
    <p>`+msg+`</p>`)
}

func pageShell(lang, title, inner string) string {
	return `<!doctype html>
<html lang="` + catalog(lang).htmlLang + `"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>` + html.EscapeString(title) + `</title>
<style>
  body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#1a1a1a}
  h1{font-size:1.4rem} label{display:block;margin:1rem 0 .25rem;font-weight:600}
  textarea,input[type=text]{width:100%;padding:.5rem;border:1px solid #bbb;border-radius:6px;box-sizing:border-box}
  button{margin-top:1rem;padding:.6rem 1.2rem;border:0;border-radius:6px;background:#1a1a1a;color:#fff;font:inherit;cursor:pointer}
  .note{padding:.6rem .8rem;background:#fde8e8;border:1px solid #f5a6a6;border-radius:6px}
  @media(prefers-color-scheme:dark){body{background:#111;color:#eee}textarea,input[type=text]{background:#1b1b1b;color:#eee;border-color:#444}button{background:#eee;color:#111}.note{background:#3a1d1d;border-color:#7a2d2d}}
</style></head><body>` + inner + `
</body></html>`
}
