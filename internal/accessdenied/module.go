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

// Package accessdenied provides the arenet_access_denied Caddy
// middleware handler (#362). It sits on the per-route 403 error route,
// AFTER arenet_error_vars (#367) and BEFORE the static_response that
// renders the generic 403 body.
//
// On every 403 it asks the installed ActiveBanLookup whether the
// client IP has an ACTIVE CrowdSec ban (a local decision_event lookup,
// NEVER a synchronous LAPI round-trip — #362 D3). If so, it renders the
// operator's "Access Denied" template with the ban context under the
// {arenet.ban.*} / {arenet.contact.*} placeholders and finalises the
// response itself. If not, it is a transparent pass-through and the
// classic 403 page is served (#362 D9).
//
// Like errorvars (#367), every value set on the Replacer is
// html.EscapeString-escaped and this module runs NO template engine
// (no Caddy templates handler, no FuncMap) — the contact block is
// toggled by a literal-comment-marker strip, not by code execution.
package accessdenied

import (
	"context"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/barto95100/arenet/internal/securityheaders"
)

const (
	// ModuleID is the Caddy module identifier emitted by caddymgr
	// in the 403 error-route handler chain.
	ModuleID = "http.handlers.arenet_access_denied"

	// HandlerName is the short handler name used in the emitted
	// Caddy JSON ("handler": HandlerName). Referenced from
	// internal/caddymgr so this package is pulled in for its
	// init()-time RegisterModule (mirror of errorvars/countryblock).
	HandlerName = "arenet_access_denied"

	// Placeholder keys set on the Replacer when a ban is matched.
	// Operators reference them in the access-denied template.
	PlaceholderBanIP        = "arenet.ban.ip"
	PlaceholderBanScenario  = "arenet.ban.scenario"
	PlaceholderBanCreatedAt = "arenet.ban.created_at"
	PlaceholderBanExpiresAt = "arenet.ban.expires_at"
	PlaceholderBanRemaining = "arenet.ban.remaining"
	PlaceholderContactEmail = "arenet.contact.email"
	PlaceholderContactForm  = "arenet.contact.form_url"

	// ContactMarkerOpen / ContactMarkerClose delimit the optional
	// "contact us" block in a template. When BOTH contact fields are
	// empty the handler strips the region between them (inclusive) so
	// no dangling CTA renders (#362 D10). Literal comment strings — no
	// code execution, no FuncMap.
	ContactMarkerOpen  = "<!--arenet:contact-->"
	ContactMarkerClose = "<!--/arenet:contact-->"
)

// BanInfo is the operator-facing subset of an active CrowdSec ban
// decision, returned by the ActiveBanLookup. Ts is the decision's
// record time (decision_event.ts → {arenet.ban.created_at}).
type BanInfo struct {
	Scenario  string
	Ts        time.Time
	ExpiresAt time.Time
}

// ActiveBanLookup resolves whether an IP currently has an active ban.
// The production implementation is backed by the observability
// decision_event store (indexed on value,ts); it performs a local DB
// read and NO LAPI call. Wired via SetGlobalActiveBanLookup in
// cmd/arenet, mirroring the countryblock lookup seam.
type ActiveBanLookup interface {
	ActiveBanForIP(ctx context.Context, ip string) (BanInfo, bool)
}

// ClientIPFunc is the trusted-proxy-aware client-IP seam, identical in
// shape to countryblock.ClientIPFunc so one cmd/arenet wiring covers
// both. Unset → resolveSrcIP falls back to port-stripped RemoteAddr.
type ClientIPFunc func(r *http.Request) string

func init() {
	caddy.RegisterModule(Handler{})
}

// Handler is the arenet_access_denied middleware. Its only config is
// the fully-resolved, sanitized access-denied body (emitted by
// caddymgr: contact placeholders already substituted and the contact
// block already resolved at EMIT time — see ResolveContact and the
// #362 D5/D10 note below). The ban lookup and client-IP seams are
// process-wide globals (Caddy instantiates Handler from JSON and cannot
// inject Go pointers — same constraint countryblock solved).
//
// Contact resolves at EMIT, not here, because bluemonday (the error-page
// sanitizer) URL-encodes a {placeholder} sitting in an href attribute
// (`{` → `%7B`) and strips HTML comments — so a runtime ReplaceKnown of
// {arenet.contact.form_url} inside a CTA href could never match, and the
// comment markers would be gone. Substituting the static contact values
// BEFORE sanitize sidesteps both and lets bluemonday validate the href.
// Only the per-request {arenet.ban.*} values (text position) are set
// here at serve time.
type Handler struct {
	// Body is the sanitized, contact-resolved access-denied template.
	Body string `json:"body,omitempty"`

	// CSP is the Content-Security-Policy value to post on the ban 403 page
	// (#423). caddymgr emits securityheaders.CSPStrict for a built-in body and
	// CSPRelaxed for an operator-custom one, matching the value the sibling
	// static_response carries on the same 403 route. Empty falls back to the
	// strict policy so a hand-written or legacy config is never left unhardened.
	CSP string `json:"csp,omitempty"`
}

// CaddyModule returns the module info. Value receiver: Caddy calls this
// on a zero value to discover the type (mirror of errorvars).
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  ModuleID,
		New: func() caddy.Module { return new(Handler) },
	}
}

// nowFunc is the clock seam so {arenet.ban.remaining} is testable.
var nowFunc = time.Now

// ServeHTTP asks the installed ActiveBanLookup whether the client IP
// has an active ban. No lookup installed, or no active ban → transparent
// pass-through so the classic 403 static_response renders (#362 D9). An
// active ban → set the HTML-escaped {arenet.ban.*}/{arenet.contact.*}
// placeholders on the Replacer, strip the contact block if unconfigured
// (D10), render the template body and finalise the 403 here.
func (h *Handler) ServeHTTP(
	w http.ResponseWriter, r *http.Request, next caddyhttp.Handler,
) error {
	lookup := GlobalActiveBanLookup()
	if lookup == nil {
		return next.ServeHTTP(w, r)
	}

	ip := resolveSrcIP(r)
	ban, found := lookup.ActiveBanForIP(r.Context(), ip)
	if !found {
		return next.ServeHTTP(w, r)
	}

	repl, _ := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	setEscaped(repl, PlaceholderBanIP, ip)
	setEscaped(repl, PlaceholderBanScenario, ban.Scenario)
	setEscaped(repl, PlaceholderBanCreatedAt, formatTime(ban.Ts))
	setEscaped(repl, PlaceholderBanExpiresAt, formatTime(ban.ExpiresAt))
	setEscaped(repl, PlaceholderBanRemaining, humanizeRemaining(ban.ExpiresAt.Sub(nowFunc())))

	body := h.Body
	if repl != nil {
		body = repl.ReplaceKnown(body, "")
	}

	csp := h.CSP
	if csp == "" {
		csp = securityheaders.CSPStrict
	}
	securityheaders.Apply(w.Header(), csp)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, body)
	return nil
}

// resolveSrcIP mirrors countryblock.resolveSrcIP: trusted-proxy-aware
// via the installed seam, port-stripped RemoteAddr otherwise.
func resolveSrcIP(r *http.Request) string {
	if fn := GlobalClientIPFn(); fn != nil {
		return fn(r)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// humanizeRemaining renders a ban's remaining duration as "23h 45min"
// (or "45min" under an hour). Non-positive clamps to "0min".
func humanizeRemaining(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	totalMin := int(d.Minutes())
	h := totalMin / 60
	m := totalMin % 60
	if h > 0 {
		return fmt.Sprintf("%dh %02dmin", h, m)
	}
	return fmt.Sprintf("%dmin", m)
}

// formatTime renders a ban timestamp for display in UTC. The zero time
// renders empty (a decision with no recorded expiry/ts shows nothing
// rather than "0001-01-01").
func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// ResolveContact resolves the optional contact block of an access-denied
// body at EMIT time (see Handler doc for why not at runtime). Both values
// empty → the whole contact region (markers inclusive) is removed. Else
// the marker strings are removed (inner CTA kept) and the
// {arenet.contact.email} / {arenet.contact.form_url} placeholders are
// substituted with the raw operator values. The caller MUST sanitize the
// result (SanitizeErrorPageBody), which validates the resulting href and
// escapes any text context — so raw substitution here is safe.
func ResolveContact(body, email, formURL string) string {
	if email == "" && formURL == "" {
		return stripContactBlock(body)
	}
	body = strings.ReplaceAll(body, ContactMarkerOpen, "")
	body = strings.ReplaceAll(body, ContactMarkerClose, "")
	body = strings.ReplaceAll(body, "{"+PlaceholderContactEmail+"}", email)
	body = strings.ReplaceAll(body, "{"+PlaceholderContactForm+"}", formURL)
	return body
}

// stripContactBlock removes the region between ContactMarkerOpen and
// ContactMarkerClose (inclusive). When either marker is absent — or the
// close precedes the open — the body is returned unchanged.
func stripContactBlock(body string) string {
	start := strings.Index(body, ContactMarkerOpen)
	if start < 0 {
		return body
	}
	end := strings.Index(body, ContactMarkerClose)
	if end < 0 || end < start {
		return body
	}
	return body[:start] + body[end+len(ContactMarkerClose):]
}

// --- Globals (atomic.Pointer late-install, mirror of countryblock) --------

var (
	globalBanLookup  atomic.Pointer[ActiveBanLookup]
	globalClientIPFn atomic.Pointer[ClientIPFunc]
)

// SetGlobalActiveBanLookup installs the process-wide ban lookup seam.
// nil clears it (ServeHTTP then always passes through to the classic
// 403). Safe from any goroutine; re-callable.
func SetGlobalActiveBanLookup(l ActiveBanLookup) {
	if l == nil {
		globalBanLookup.Store(nil)
		return
	}
	globalBanLookup.Store(&l)
}

// GlobalActiveBanLookup returns the installed lookup seam, or nil.
func GlobalActiveBanLookup() ActiveBanLookup {
	p := globalBanLookup.Load()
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

// setEscaped sets an HTML-escaped value on the Replacer (nil-safe).
func setEscaped(repl *caddy.Replacer, key, val string) {
	if repl == nil {
		return
	}
	repl.Set(key, html.EscapeString(val))
}

// Interface guard: Handler is a Caddy HTTP middleware.
var _ caddyhttp.MiddlewareHandler = (*Handler)(nil)
