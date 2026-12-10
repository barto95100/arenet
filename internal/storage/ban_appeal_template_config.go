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

package storage

import (
	"context"
	"encoding/json"
	"fmt"

	bolt "go.etcd.io/bbolt"
)

// BanAppealTemplateConfig is the single global custom template for the
// public ban-appeal form (#403). Empty FormHTML = serve the built-in form
// byte-identical (zero regression). Singleton, same convention as
// MaintenancePageConfig.
//
// Layering note: the required-placeholder / form-method validation lives in
// internal/banappeal (it owns the placeholder set and the sanitizer), wired
// at the API save path. This struct's validate() enforces only the size caps,
// so the storage package stays a leaf (no dependency on the Caddy-heavy
// banappeal package).
type BanAppealTemplateConfig struct {
	// FormHTML is the operator-authored form-page template. Empty → built-in
	// fallback. Resolved (placeholders substituted, incl. the per-request
	// CAPTCHA) and sanitized at serve time by the banappeal handler.
	FormHTML string `json:"formHtml,omitempty"`
	// ConfirmHTML is the operator-authored confirmation-page template, shown
	// after a successful submission (#403 follow-up). Empty → the built-in
	// confirmPage() stands (byte-identical). Resolved (success_message /
	// request.host / request.path substituted) and sanitized at serve time by
	// the banappeal handler, same pipeline as FormHTML.
	ConfirmHTML string `json:"confirmHtml,omitempty"`
	// SuccessMessage is the operator confirmation text shown after a
	// successful submission. Plain text, HTML-escaped at render time (never
	// here). Empty → the built-in confirmation wording stands. Also the value
	// the {arenet.ban-appeal.success_message} placeholder resolves to.
	SuccessMessage string `json:"successMessage,omitempty"`
	// Language selects the language of the BUILT-IN pages (form, confirmation,
	// neutral and resolve pages) and of the localized inline error note (#422).
	// "" or "en" → English (unchanged default); "fr" → French. It does NOT
	// affect a custom FormHTML/ConfirmHTML template, whose wording the operator
	// owns. Empty is kept as the zero value so an untouched install stays
	// byte-identical. Validated against BanAppealLanguages.
	Language string `json:"language,omitempty"`
}

// BanAppealLanguages is the set of accepted Language values ("" means the
// English default). The built-in string catalog lives in internal/banappeal;
// storage only gate-keeps the value so the bucket never holds an unknown code.
var BanAppealLanguages = map[string]bool{"": true, "en": true, "fr": true}

// banAppealTemplateKey is the fixed single-row key in
// bucketBanAppealTemplate (same singleton convention as maintenancePageKey).
const banAppealTemplateKey = "config"

// Size caps (bytes / runes). FormHTML is generous for one styled page incl. a
// <style> block and a small data-URI logo, but far below the 1 MiB error-page
// cap so an obese template cannot spam the editor/preview. SuccessMessage is
// aligned with the appeal-message cap.
const (
	// MaxBanAppealFormHTMLBytes caps the custom form template.
	MaxBanAppealFormHTMLBytes = 64 << 10 // 64 KiB
	// MaxBanAppealSuccessMessageChars caps the confirmation text.
	MaxBanAppealSuccessMessageChars = 500
)

// validate enforces the size caps. Required-placeholder validation is applied
// at the save path (P2) via internal/banappeal, not here.
func (c BanAppealTemplateConfig) validate() error {
	if len(c.FormHTML) > MaxBanAppealFormHTMLBytes {
		return fmt.Errorf("ban-appeal template: formHtml exceeds %d bytes", MaxBanAppealFormHTMLBytes)
	}
	if len(c.ConfirmHTML) > MaxBanAppealFormHTMLBytes {
		return fmt.Errorf("ban-appeal template: confirmHtml exceeds %d bytes", MaxBanAppealFormHTMLBytes)
	}
	if n := len([]rune(c.SuccessMessage)); n > MaxBanAppealSuccessMessageChars {
		return fmt.Errorf("ban-appeal template: successMessage exceeds %d characters", MaxBanAppealSuccessMessageChars)
	}
	if !BanAppealLanguages[c.Language] {
		return fmt.Errorf("ban-appeal template: unsupported language %q", c.Language)
	}
	return nil
}

// GetBanAppealTemplateConfig returns the persisted template, or a zero value
// (empty FormHTML) with nil error on a fresh install — the handler then serves
// the built-in form.
func (s *Store) GetBanAppealTemplateConfig(ctx context.Context) (BanAppealTemplateConfig, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	var out BanAppealTemplateConfig
	err := s.db.View(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw := tx.Bucket([]byte(bucketBanAppealTemplate)).Get([]byte(banAppealTemplateKey))
		if raw == nil {
			return nil // fresh install → zero value (built-in)
		}
		return json.Unmarshal(raw, &out)
	})
	if err != nil {
		return BanAppealTemplateConfig{}, err
	}
	return out, nil
}

// PutBanAppealTemplateConfig upserts the singleton template after validating
// the size caps.
func (s *Store) PutBanAppealTemplateConfig(ctx context.Context, c BanAppealTemplateConfig) error {
	if err := c.validate(); err != nil {
		return err
	}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	buf, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal ban-appeal template config: %w", err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return tx.Bucket([]byte(bucketBanAppealTemplate)).Put([]byte(banAppealTemplateKey), buf)
	})
}
