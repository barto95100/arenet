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
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/barto95100/arenet/internal/audit"
	"github.com/barto95100/arenet/internal/banappeal"
	"github.com/barto95100/arenet/internal/storage"
)

// #403 P2 — ban-appeal custom form template API.
//
// Surface:
//   GET  /security/ban-appeals/template          (read,    viewer)
//   PUT  /security/ban-appeals/template          (write,   admin)
//   POST /security/ban-appeals/template/preview  (preview, viewer)
//
// The template is a single global singleton (storage's
// BanAppealTemplateConfig, posed in P1). An empty FormHTML means "serve
// the built-in Go-generated form" — the built-in is minted per request
// with a fresh CAPTCHA, so unlike the maintenance page there is no
// static built-in HTML to echo on GET; a fresh/reset store returns
// {formHtml:"", isDefault:true} and the built-in is previewed via POST
// preview with an empty body.
//
// PUT validates in a strict order — required placeholders + method=post
// (banappeal.ValidateTemplateHTML) BEFORE the size caps — so a broken
// template is rejected before its bytes are weighed, and emits an audit
// row carrying size metadata only (never the template content, which may
// be operator-private).

// banAppealTemplateRequest is the wire shape accepted by PUT. It omits
// isDefault on purpose: isDefault is server-derived (= formHtml == "")
// and never stored, so DisallowUnknownFields rejects a client that tries
// to send it rather than silently ignoring it.
type banAppealTemplateRequest struct {
	FormHTML       string `json:"formHtml"`
	SuccessMessage string `json:"successMessage"`
}

// banAppealTemplateResponse is returned by GET and echoed by PUT.
// IsDefault is computed from FormHTML (empty == built-in) — it is never
// persisted, so a stored flag can never drift from the real buffer.
type banAppealTemplateResponse struct {
	FormHTML       string `json:"formHtml"`
	SuccessMessage string `json:"successMessage"`
	IsDefault      bool   `json:"isDefault"`
}

// banAppealTemplatePreviewRequest is the POST preview body (a candidate
// template, not necessarily valid or persisted).
type banAppealTemplatePreviewRequest struct {
	FormHTML       string `json:"formHtml"`
	SuccessMessage string `json:"successMessage"`
}

// banAppealTemplatePreviewResponse carries the sanitized, placeholder-
// resolved HTML a visitor would receive (sample CAPTCHA values).
type banAppealTemplatePreviewResponse struct {
	HTML string `json:"html"`
}

func (h *Handler) getBanAppealTemplate(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.store.GetBanAppealTemplateConfig(r.Context())
	if err != nil {
		h.logger.Error("get ban_appeal_template config", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to get ban-appeal template")
		return
	}
	writeJSON(w, http.StatusOK, banAppealTemplateResponse{
		FormHTML:       cfg.FormHTML,
		SuccessMessage: cfg.SuccessMessage,
		IsDefault:      cfg.FormHTML == "",
	})
}

func (h *Handler) putBanAppealTemplate(w http.ResponseWriter, r *http.Request) {
	var req banAppealTemplateRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, translateDecodeError(err))
		return
	}

	// Trim-to-reset: outer whitespace is cosmetic; a whitespace-only
	// formHtml normalizes to "" (reset to built-in) instead of failing
	// ValidateTemplateHTML with a confusing "missing captcha_token"
	// error. Mirrors maintenance-page, which trims its Message.
	formHTML := strings.TrimSpace(req.FormHTML)
	successMessage := strings.TrimSpace(req.SuccessMessage)

	// Validation order (strict, fail-fast): semantic BEFORE caps.
	// ValidateTemplateHTML("") returns nil (a reset is legal).
	if err := banappeal.ValidateTemplateHTML(formHTML); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Size caps (the handler returns an actionable 400; storage's
	// validate() is the defense-in-depth backstop behind the Put).
	if len(formHTML) > storage.MaxBanAppealFormHTMLBytes {
		writeError(w, http.StatusBadRequest, "formHtml exceeds the maximum size")
		return
	}
	if utf8.RuneCountInString(successMessage) > storage.MaxBanAppealSuccessMessageChars {
		writeError(w, http.StatusBadRequest, "successMessage exceeds the maximum length")
		return
	}

	if err := h.store.PutBanAppealTemplateConfig(r.Context(), storage.BanAppealTemplateConfig{
		FormHTML:       formHTML,
		SuccessMessage: successMessage,
	}); err != nil {
		h.logger.Error("put ban_appeal_template config", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to save ban-appeal template")
		return
	}

	// Audit: SIZE METADATA ONLY. The template HTML and success message
	// may be operator-private and must never leak into the audit bucket.
	meta := struct {
		FormHTMLBytes       int  `json:"formHtmlBytes"`
		SuccessMessageChars int  `json:"successMessageChars"`
		IsReset             bool `json:"isReset"`
	}{
		FormHTMLBytes:       len(formHTML),
		SuccessMessageChars: utf8.RuneCountInString(successMessage),
		IsReset:             formHTML == "",
	}
	afterJSON, _ := json.Marshal(meta)
	h.appendAudit(r, audit.Event{
		Action:     audit.ActionBanAppealTemplateUpdated,
		TargetType: "ban_appeal_template",
		TargetID:   "config",
		AfterJSON:  afterJSON,
	})

	writeJSON(w, http.StatusOK, banAppealTemplateResponse{
		FormHTML:       formHTML,
		SuccessMessage: successMessage,
		IsDefault:      formHTML == "",
	})
}

func (h *Handler) previewBanAppealTemplate(w http.ResponseWriter, r *http.Request) {
	var req banAppealTemplatePreviewRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, translateDecodeError(err))
		return
	}
	// Preview renders a candidate verbatim (no validation): the operator
	// is iterating and must see the real result even of an incomplete
	// template. An empty/whitespace-only formHtml previews the built-in.
	// RenderPreview wraps the unmodified live renderForm → one sanitize
	// path, editor and visitor can never diverge. It never touches the
	// store.
	html := banappeal.RenderPreview(banappeal.BanAppealTemplate{
		FormHTML:       strings.TrimSpace(req.FormHTML),
		SuccessMessage: strings.TrimSpace(req.SuccessMessage),
	})
	writeJSON(w, http.StatusOK, banAppealTemplatePreviewResponse{HTML: html})
}
