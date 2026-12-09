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

package backup

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/barto95100/arenet/internal/storage"
)

// #403 P2 — ban-appeal template backup guards.

// TestBackupBanAppealTemplate_RoundTrip_G — a configured template
// survives export → JSON → import byte-for-byte.
func TestBackupBanAppealTemplate_RoundTrip_G(t *testing.T) {
	ctx := context.Background()
	src, srcUsers := newTestStoreWithUserStore(t)
	want := storage.BanAppealTemplateConfig{
		FormHTML:       `<form method="post" action="{arenet.ban-appeal.action_url}">{arenet.ban-appeal.captcha_token}</form>`,
		ConfirmHTML:    `<html><body><h1>Merci</h1><p>{arenet.ban-appeal.success_message}</p></body></html>`,
		SuccessMessage: "Thanks, we will review it.",
	}
	if err := src.PutBanAppealTemplateConfig(ctx, want); err != nil {
		t.Fatalf("seed: %v", err)
	}

	snap, err := Export(ctx, src, srcUsers, "test", true)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if snap.Extras == nil || snap.Extras.BanAppealTemplate == nil {
		t.Fatal("export carries no ban_appeal_template section")
	}
	body, _ := json.Marshal(snap)
	var decoded Snapshot
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}

	dst, dstUsers := newTestStoreWithUserStore(t)
	if _, err := Import(ctx, dst, dstUsers, &decoded, ImportOptions{AllowEmptyUsers: true}); err != nil {
		t.Fatalf("import: %v", err)
	}
	got, err := dst.GetBanAppealTemplateConfig(ctx)
	if err != nil {
		t.Fatalf("get restored: %v", err)
	}
	if got != want {
		t.Errorf("round-trip mismatch:\n got=%+v\nwant=%+v", got, want)
	}
}

// TestBackupBanAppealTemplate_RestoreWipesStale_G — restoring a backup
// that has NO ban_appeal_template section (a pre-v2.89.0 backup) clears
// any template already on the target, back to the built-in form. This
// exercises the pre-seeded bucket clear in RestoreSnapshot.
func TestBackupBanAppealTemplate_RestoreWipesStale_G(t *testing.T) {
	ctx := context.Background()
	src, srcUsers := newTestStoreWithUserStore(t) // src has no template

	snap, err := Export(ctx, src, srcUsers, "test", true)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	body, _ := json.Marshal(snap)
	var decoded Snapshot
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// Simulate a pre-v2.89.0 backup: no ban_appeal_template section.
	decoded.Extras.BanAppealTemplate = nil

	dst, dstUsers := newTestStoreWithUserStore(t)
	if err := dst.PutBanAppealTemplateConfig(ctx, storage.BanAppealTemplateConfig{
		FormHTML: `<form method="post">stale {arenet.ban-appeal.captcha_token}</form>`,
	}); err != nil {
		t.Fatalf("seed stale template on target: %v", err)
	}
	if _, err := Import(ctx, dst, dstUsers, &decoded, ImportOptions{AllowEmptyUsers: true}); err != nil {
		t.Fatalf("import: %v", err)
	}
	got, err := dst.GetBanAppealTemplateConfig(ctx)
	if err != nil {
		t.Fatalf("get restored: %v", err)
	}
	if got.FormHTML != "" {
		t.Errorf("restore did not wipe the stale template: %q", got.FormHTML)
	}
}
