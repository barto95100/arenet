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

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/barto95100/arenet/internal/audit"
	"github.com/barto95100/arenet/internal/auth"
	"github.com/barto95100/arenet/internal/banappeal"
)

// BanAppealAdminStore is the admin surface of the ban-appeal store the
// history UI drives (#363 P3c). *banappeal.Store satisfies it. Declared as
// a seam so the handler stays testable with a fake.
type BanAppealAdminStore interface {
	List(ctx context.Context, f banappeal.ListFilter) ([]banappeal.Appeal, error)
	GetByUUID(ctx context.Context, uuid string) (banappeal.Appeal, bool, error)
	Resolve(ctx context.Context, uuid string, status banappeal.Status, by string) (banappeal.Appeal, error)
	RotateSigningSeed(ctx context.Context) error
}

// SetBanAppealStore installs the admin ban-appeal store seam.
func (h *Handler) SetBanAppealStore(s BanAppealAdminStore) { h.banAppealStore = s }

// banAppealDTO is the wire shape for the history UI. The message is sent
// verbatim; the FRONTEND renders it text-only (never as HTML).
type banAppealDTO struct {
	UUID       string  `json:"uuid"`
	CreatedAt  string  `json:"createdAt"`
	ClientIP   string  `json:"clientIp"`
	Scenario   string  `json:"scenario"`
	Message    string  `json:"message"`
	Status     string  `json:"status"`
	ResolvedAt *string `json:"resolvedAt"`
	ResolvedBy string  `json:"resolvedBy"`
}

func toBanAppealDTO(a banappeal.Appeal) banAppealDTO {
	d := banAppealDTO{
		UUID:       a.UUID,
		CreatedAt:  a.CreatedAt.UTC().Format(time.RFC3339),
		ClientIP:   a.ClientIP,
		Scenario:   a.Scenario,
		Message:    a.Message,
		Status:     string(a.Status),
		ResolvedBy: a.ResolvedBy,
	}
	if a.ResolvedAt != nil {
		s := a.ResolvedAt.UTC().Format(time.RFC3339)
		d.ResolvedAt = &s
	}
	return d
}

// listBanAppeals (GET /security/ban-appeals) returns recent appeals,
// most-recent first, with an optional status filter. Admin-gated.
func (h *Handler) listBanAppeals(w http.ResponseWriter, r *http.Request) {
	if h.banAppealStore == nil {
		writeError(w, http.StatusServiceUnavailable, "ban-appeal store not configured")
		return
	}
	filter := banappeal.ListFilter{}
	switch banappeal.Status(r.URL.Query().Get("status")) {
	case banappeal.StatusPending:
		filter.Status = banappeal.StatusPending
	case banappeal.StatusApproved:
		filter.Status = banappeal.StatusApproved
	case banappeal.StatusRejected:
		filter.Status = banappeal.StatusRejected
	}
	rows, err := h.banAppealStore.List(r.Context(), filter)
	if err != nil {
		h.logger.Error("list ban appeals", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to list ban appeals")
		return
	}
	out := make([]banAppealDTO, 0, len(rows))
	for _, a := range rows {
		out = append(out, toBanAppealDTO(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"appeals": out})
}

// resolveBanAppealRequest is the POST body for a UI resolve.
type resolveBanAppealRequest struct {
	Action string `json:"action"` // "approve" | "reject"
}

// resolveBanAppeal (POST /security/ban-appeals/{uuid}/resolve) resolves an
// appeal from the admin UI (session-authed, CSRF-guarded). On approve it
// lifts the IP's bans via LAPI (same UnbanIP as the signed-link path). The
// real session actor is recorded in the audit.
func (h *Handler) resolveBanAppeal(w http.ResponseWriter, r *http.Request) {
	if h.banAppealStore == nil {
		writeError(w, http.StatusServiceUnavailable, "ban-appeal store not configured")
		return
	}
	uuid := chi.URLParam(r, "uuid")
	var req resolveBanAppealRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var status banappeal.Status
	switch req.Action {
	case "approve":
		status = banappeal.StatusApproved
	case "reject":
		status = banappeal.StatusRejected
	default:
		writeError(w, http.StatusBadRequest, "action must be 'approve' or 'reject'")
		return
	}

	actor := auth.UserIDFromContext(r.Context())
	appeal, err := h.banAppealStore.Resolve(r.Context(), uuid, status, actor)
	if err != nil {
		if err == banappeal.ErrNotFound {
			writeError(w, http.StatusNotFound, "appeal not found")
			return
		}
		if err == banappeal.ErrNotPending {
			writeError(w, http.StatusConflict, "appeal has already been handled")
			return
		}
		h.logger.Error("resolve ban appeal", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to resolve appeal")
		return
	}

	deleted := 0
	unbanErr := ""
	if status == banappeal.StatusApproved {
		n, uerr := h.UnbanIP(r.Context(), appeal.ClientIP)
		if uerr != nil {
			unbanErr = uerr.Error()
			h.logger.Error("ban appeal approve: unban failed (appeal stays approved)",
				"uuid", uuid, "err", unbanErr)
		} else {
			deleted = n
		}
	}

	// Audit with the REAL session actor (the admin path, unlike the
	// signed-link path which uses the synthetic actor).
	h.appendAudit(r, audit.Event{
		Action:     audit.ActionBanAppealResolved,
		TargetType: "ban_appeal",
		TargetID:   uuid,
		AfterJSON: mustMarshalForAudit(map[string]any{
			"action":           req.Action,
			"appealUUID":       uuid,
			"targetIP":         appeal.ClientIP,
			"decisionsDeleted": deleted,
			"unbanError":       unbanErr,
			"via":              "admin-ui",
		}),
	})

	resp := toBanAppealDTO(appeal)
	status503 := http.StatusOK
	body := map[string]any{"appeal": resp, "decisionsDeleted": deleted}
	if unbanErr != "" {
		// Resolve succeeded but the unban did not (Q3): clear signal, the
		// appeal stays approved, retryable.
		status503 = http.StatusServiceUnavailable
		body["unbanError"] = "lifting the restriction did not complete; retry"
	}
	writeJSON(w, status503, body)
}

// rotateBanAppealKey (POST /security/ban-appeals/rotate-key) regenerates the
// signing seed, invalidating ALL pending signed links. Admin-gated,
// CSRF-guarded; the UI confirms with a modal naming the pending count.
func (h *Handler) rotateBanAppealKey(w http.ResponseWriter, r *http.Request) {
	if h.banAppealStore == nil {
		writeError(w, http.StatusServiceUnavailable, "ban-appeal store not configured")
		return
	}
	// Count pending (for the operator's confirmation record) before rotating.
	pending := 0
	if rows, err := h.banAppealStore.List(r.Context(), banappeal.ListFilter{Status: banappeal.StatusPending}); err == nil {
		pending = len(rows)
	}
	if err := h.banAppealStore.RotateSigningSeed(r.Context()); err != nil {
		h.logger.Error("rotate ban-appeal signing key", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to rotate the signing key")
		return
	}
	h.appendAudit(r, audit.Event{
		Action:     audit.ActionBanAppealResolved,
		TargetType: "ban_appeal_signing_key",
		TargetID:   "rotate",
		AfterJSON:  mustMarshalForAudit(map[string]any{"action": "rotate_key", "pendingInvalidated": pending}),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pendingInvalidated": pending})
}
