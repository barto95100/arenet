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
	"strings"
	"testing"
)

func TestG_ban_appeal_template_round_trip(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	// Fresh install → zero value (built-in).
	got, err := s.GetBanAppealTemplateConfig(ctx)
	if err != nil {
		t.Fatalf("Get fresh: %v", err)
	}
	if got.FormHTML != "" || got.SuccessMessage != "" {
		t.Fatalf("fresh install not zero: %+v", got)
	}

	want := BanAppealTemplateConfig{
		FormHTML:       "<form method=\"post\"></form>",
		ConfirmHTML:    "<html><body><h1>Merci</h1></body></html>",
		SuccessMessage: "Thanks",
	}
	if err := s.PutBanAppealTemplateConfig(ctx, want); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err = s.GetBanAppealTemplateConfig(ctx)
	if err != nil {
		t.Fatalf("Get after put: %v", err)
	}
	if got != want {
		t.Fatalf("round-trip mismatch: got %+v want %+v", got, want)
	}
}

// TestG_ban_appeal_confirm_html_cap — the confirmation template shares the
// form-template size cap (#403 follow-up, D-C1).
func TestG_ban_appeal_confirm_html_cap(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	tooBig := BanAppealTemplateConfig{ConfirmHTML: strings.Repeat("c", MaxBanAppealFormHTMLBytes+1)}
	if err := s.PutBanAppealTemplateConfig(ctx, tooBig); err == nil || !strings.Contains(err.Error(), "confirmHtml") {
		t.Fatalf("oversized confirmHtml not rejected: %v", err)
	}

	ok := BanAppealTemplateConfig{ConfirmHTML: strings.Repeat("c", MaxBanAppealFormHTMLBytes)}
	if err := s.PutBanAppealTemplateConfig(ctx, ok); err != nil {
		t.Fatalf("at-cap confirmHtml rejected: %v", err)
	}
}

func TestG_ban_appeal_template_caps(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	tooBig := BanAppealTemplateConfig{FormHTML: strings.Repeat("a", MaxBanAppealFormHTMLBytes+1)}
	if err := s.PutBanAppealTemplateConfig(ctx, tooBig); err == nil || !strings.Contains(err.Error(), "formHtml") {
		t.Fatalf("oversized formHtml not rejected: %v", err)
	}

	longMsg := BanAppealTemplateConfig{SuccessMessage: strings.Repeat("x", MaxBanAppealSuccessMessageChars+1)}
	if err := s.PutBanAppealTemplateConfig(ctx, longMsg); err == nil || !strings.Contains(err.Error(), "successMessage") {
		t.Fatalf("oversized successMessage not rejected: %v", err)
	}

	// At the cap boundary is accepted.
	ok := BanAppealTemplateConfig{
		FormHTML:       strings.Repeat("a", MaxBanAppealFormHTMLBytes),
		SuccessMessage: strings.Repeat("x", MaxBanAppealSuccessMessageChars),
	}
	if err := s.PutBanAppealTemplateConfig(ctx, ok); err != nil {
		t.Fatalf("at-cap config rejected: %v", err)
	}
}
