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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"sync/atomic"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const (
	// ResolveModuleID is the Caddy module id for the signed resolve action.
	ResolveModuleID = "http.handlers.arenet_ban_appeal_resolve"
	// ResolveHandlerName is the short handler name in the emitted Caddy JSON.
	ResolveHandlerName = "arenet_ban_appeal_resolve"
)

// Unbanner lifts a client IP's active CrowdSec bans by re-resolving them
// against LAPI by IP (GET /v1/decisions?ip=X&contains=true → DELETE each id).
// The implementation lives in internal/api (watcher JWT); it is installed as
// a process-wide seam by cmd/arenet. UnbanIP takes ONLY the server-stored IP.
type Unbanner interface {
	UnbanIP(ctx context.Context, ip string) (deleted int, err error)
}

func init() {
	caddy.RegisterModule(ResolveHandler{})
}

// ResolveHandler serves the signed 1-click approve/reject action on the
// single exact path MountPathResolve. It runs on a dedicated no-gate route
// (reachable from the operator's email) and the HMAC signature IS the
// capability — there is no admin session here. GET shows a confirmation
// page; only POST mutates (email/scanner prefetch must never unban).
type ResolveHandler struct{}

// CaddyModule returns the module info (value receiver, mirror of Handler).
func (ResolveHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  ResolveModuleID,
		New: func() caddy.Module { return new(ResolveHandler) },
	}
}

// ServeHTTP dispatches GET (confirm) / POST (act). Every response is
// no-store and neutral.
func (h *ResolveHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, _ caddyhttp.Handler) error {
	setNoStore(w)
	// The operator resolve pages follow the instance language too (#422).
	lang := normalizeLang(currentTemplate().Language)
	s := catalog(lang)
	store := GlobalStore()
	if store == nil {
		writeNeutral(w, http.StatusServiceUnavailable, lang, s.svcUnavailable)
		return nil
	}
	ip := resolveClientIP(r)
	if !resolveLimiter.allow(ip) {
		slog.Warn("ban-appeal: resolve rate limit triggered", slog.String("client_ip", ip))
		writeNeutral(w, http.StatusTooManyRequests, lang, s.tooManyRequests)
		return nil
	}

	switch r.Method {
	case http.MethodGet:
		return h.serveConfirm(w, r, store, lang)
	case http.MethodPost:
		return h.serveAct(w, r, store, lang)
	default:
		w.Header().Set("Allow", "GET, POST")
		writeNeutral(w, http.StatusMethodNotAllowed, lang, s.methodNotAllowed)
		return nil
	}
}

// serveConfirm (GET) verifies the token and renders a confirmation page. It
// NEVER mutates — this is what defuses email/scanner prefetching.
func (h *ResolveHandler) serveConfirm(w http.ResponseWriter, r *http.Request, store *Store, lang string) error {
	s := catalog(lang)
	claims, ok := store.Verify(r.URL.Query().Get("token"))
	if !ok {
		writeNeutral(w, http.StatusOK, lang, s.linkInvalidOrExpired)
		return nil
	}
	action := claims[claimAction]
	if action != ActionApprove && action != ActionReject {
		writeNeutral(w, http.StatusOK, lang, s.linkInvalid)
		return nil
	}
	writeHTML(w, http.StatusOK, resolveConfirmPage(lang, action, claims[claimTargetIP], r.URL.Query().Get("token")))
	return nil
}

// serveAct (POST) performs the signed action. Token expiry/signature are
// checked BEFORE any store access (no state/timing leak). The action, appeal
// id and target IP come ONLY from the verified token.
func (h *ResolveHandler) serveAct(w http.ResponseWriter, r *http.Request, store *Store, lang string) error {
	s := catalog(lang)
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeNeutral(w, http.StatusBadRequest, lang, s.requestUnprocessable)
		return nil
	}
	// Token is read from the POST form (the confirmation page submits it).
	rawToken := r.PostForm.Get("token")
	claims, ok := store.Verify(rawToken)
	if !ok {
		// Expired/forged: refused BEFORE touching the store.
		writeNeutral(w, http.StatusOK, lang, s.linkInvalidOrExpired)
		return nil
	}
	action := claims[claimAction]
	appealUUID := claims[claimAppealUUID]
	tokenIP := claims[claimTargetIP]
	var status Status
	switch action {
	case ActionApprove:
		status = StatusApproved
	case ActionReject:
		status = StatusRejected
	default:
		writeNeutral(w, http.StatusOK, lang, s.linkInvalid)
		return nil
	}

	appeal, found, err := store.GetByUUID(r.Context(), appealUUID)
	if err != nil {
		writeNeutral(w, http.StatusServiceUnavailable, lang, s.svcUnavailable)
		return nil
	}
	if !found {
		writeNeutral(w, http.StatusOK, lang, s.appealGone)
		return nil
	}
	// Cross-check: the token's bound IP must match the server-stored one.
	if tokenIP != appeal.ClientIP {
		slog.Warn("ban-appeal: resolve token IP mismatch", slog.String("appeal_uuid", appealUUID))
		writeNeutral(w, http.StatusOK, lang, s.linkInvalid)
		return nil
	}

	// Single-use: Resolve only transitions from pending (store-enforced).
	if _, err := store.Resolve(r.Context(), appealUUID, status, "signed-link"); err != nil {
		if err == ErrNotPending {
			writeNeutral(w, http.StatusOK, lang, s.appealAlreadyHandled)
			return nil
		}
		writeNeutral(w, http.StatusServiceUnavailable, lang, s.resolveUpdateFailed)
		return nil
	}

	fp := tokenFingerprint(rawToken)
	deleted := 0
	var unbanErr string
	if status == StatusApproved {
		// Unban by the SERVER-STORED IP only — never a request value.
		if ub := GlobalUnbanner(); ub != nil {
			n, uerr := ub.UnbanIP(r.Context(), appeal.ClientIP)
			if uerr != nil {
				// Q1 = option A: the appeal STAYS approved (the ban is still
				// active in LAPI, so the user keeps seeing Access-Denied — no
				// semantic leak); the operator retries from the admin UI (the
				// signed link is single-use and now consumed). Q3: surface the
				// LAPI failure clearly (503), no auto-retry.
				unbanErr = uerr.Error()
				slog.Error("ban-appeal: unban failed after approve (appeal stays approved; retry from admin UI)",
					slog.String("appeal_uuid", appealUUID), slog.String("err", unbanErr))
				h.auditResolve(r.Context(), ActionApprove, appealUUID, appeal.ClientIP, fp, 0, unbanErr)
				writeHTML(w, http.StatusServiceUnavailable, resolveResultPage(lang, true, appeal.ClientIP, 0, s.approveUnbanIncomplete))
				return nil
			}
			deleted = n
		}
		slog.Info("ban-appeal: appeal approved via signed link",
			slog.String("appeal_uuid", appealUUID), slog.String("client_ip", appeal.ClientIP), slog.Int("decisions_deleted", deleted))
	} else {
		slog.Info("ban-appeal: appeal rejected via signed link", slog.String("appeal_uuid", appealUUID))
	}
	h.auditResolve(r.Context(), action, appealUUID, appeal.ClientIP, fp, deleted, unbanErr)
	writeHTML(w, http.StatusOK, resolveResultPage(lang, status == StatusApproved, appeal.ClientIP, deleted, ""))
	return nil
}

// --- audit seam ------------------------------------------------------------

// ResolveAudit is the record of a signed-link appeal decision (#363 P3b Q2).
// It carries the action, the appeal id, the target IP, a token FINGERPRINT
// (never the clear token), and the unban result — enough to reconstruct what
// happened without exposing the capability.
type ResolveAudit struct {
	Action           string // approve | reject
	AppealUUID       string
	TargetIP         string
	TokenFingerprint string // sha256(token)[:8], hex
	UnbanDeleted     int    // LAPI decisions removed (approve only)
	UnbanError       string // non-empty when the unban failed
}

// AuditSink records a resolve decision. The cmd/arenet adapter writes it to
// the audit store with the synthetic actor "ban-appeal-signed-link"
// (timestamp is stamped by the store). Optional: nil → the slog lines above
// are the only record.
type AuditSink interface {
	RecordResolve(ctx context.Context, ev ResolveAudit)
}

var globalAuditSink atomic.Pointer[AuditSink]

// SetGlobalAuditSink installs the resolve-audit seam.
func SetGlobalAuditSink(s AuditSink) {
	if s == nil {
		globalAuditSink.Store(nil)
		return
	}
	globalAuditSink.Store(&s)
}

// GlobalAuditSink returns the installed audit seam, or nil.
func GlobalAuditSink() AuditSink {
	p := globalAuditSink.Load()
	if p == nil {
		return nil
	}
	return *p
}

func (h *ResolveHandler) auditResolve(ctx context.Context, action, appealUUID, targetIP, fp string, deleted int, unbanErr string) {
	if sink := GlobalAuditSink(); sink != nil {
		sink.RecordResolve(ctx, ResolveAudit{
			Action: action, AppealUUID: appealUUID, TargetIP: targetIP,
			TokenFingerprint: fp, UnbanDeleted: deleted, UnbanError: unbanErr,
		})
	}
}

// tokenFingerprint returns sha256(token)[:8] in hex — a stable, non-reversible
// handle for the audit log that never discloses the capability.
func tokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])[:8]
}

// --- unbanner seam ---------------------------------------------------------

var globalUnbanner atomic.Pointer[Unbanner]

// SetGlobalUnbanner installs the LAPI unban seam. nil → approve resolves the
// appeal but performs no LAPI delete (degraded; logged).
func SetGlobalUnbanner(u Unbanner) {
	if u == nil {
		globalUnbanner.Store(nil)
		return
	}
	globalUnbanner.Store(&u)
}

// GlobalUnbanner returns the installed unban seam, or nil.
func GlobalUnbanner() Unbanner {
	p := globalUnbanner.Load()
	if p == nil {
		return nil
	}
	return *p
}

// resolveLimiter bounds signed-resolve attempts per IP (abuse defence on a
// privileged public endpoint).
var resolveLimiter = newSlidingLimiter(postMaxPerWindow, rateWindow)

// Interface guard.
var _ caddyhttp.MiddlewareHandler = (*ResolveHandler)(nil)

// --- pages -----------------------------------------------------------------

func resolveConfirmPage(lang, action, targetIP, token string) string {
	s := catalog(lang)
	verb := s.verbApprove
	if action == ActionReject {
		verb = s.verbReject
	}
	body := fmt.Sprintf(s.resolveConfirmBody, html.EscapeString(verb), html.EscapeString(targetIP))
	button := fmt.Sprintf(s.resolveConfirmButton, html.EscapeString(verb))
	return pageShell(lang, s.resolveConfirmTitle, fmt.Sprintf(`
    <h1>%s</h1>
    <p>%s</p>
    <form method="post" action="%s" accept-charset="utf-8">
      <input type="hidden" name="token" value="%s">
      <button type="submit">%s</button>
    </form>`,
		s.resolveConfirmTitle, body, html.EscapeString(MountPathResolve), html.EscapeString(token), button))
}

func resolveResultPage(lang string, approved bool, targetIP string, deleted int, note string) string {
	s := catalog(lang)
	if note != "" {
		return pageShell(lang, s.resolveResultTitleDecision, `<h1>`+s.resolveResultTitleDecision+`</h1><p>`+html.EscapeString(note)+`</p>`)
	}
	if approved {
		return pageShell(lang, s.resolveResultTitleApproved, fmt.Sprintf(
			`<h1>`+s.resolveResultTitleApproved+`</h1><p>`+s.resolveResultApprovedBody+`</p>`,
			html.EscapeString(targetIP), deleted))
	}
	return pageShell(lang, s.resolveResultTitleRejected, fmt.Sprintf(
		`<h1>`+s.resolveResultTitleRejected+`</h1><p>`+s.resolveResultRejectedBody+`</p>`,
		html.EscapeString(targetIP)))
}
