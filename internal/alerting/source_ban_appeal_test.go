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

package alerting

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/barto95100/arenet/internal/storage"
)

// fakeAppealReader records the `since` it was asked for and returns a fixed
// count + pending list.
type fakeAppealReader struct {
	count   int
	since   time.Time
	err     error
	pending []PendingAppeal
}

func (f *fakeAppealReader) CountSince(_ context.Context, since time.Time) (int, error) {
	f.since = since
	return f.count, f.err
}

func (f *fakeAppealReader) ListPendingSince(_ context.Context, _ time.Time, _ int) ([]PendingAppeal, error) {
	return f.pending, nil
}

// fakeLinker returns fixed links; ok controls whether a public URL is set.
type fakeLinker struct{ ok bool }

func (l fakeLinker) ResolveLinks(uuid, ip string) (string, string, bool) {
	if !l.ok {
		return "", "", false
	}
	return "https://admin.example.fr/_arenet/ban-appeal/resolve?token=A-" + uuid,
		"https://admin.example.fr/_arenet/ban-appeal/resolve?token=R-" + uuid, true
}

func (l fakeLinker) HistoryURL() (string, bool) {
	if !l.ok {
		return "", false
	}
	return "https://admin.example.fr/security/ban-appeals", true
}

// TestBanAppealSource_Name pins the registry key / AlertRule.Source value.
func TestBanAppealSource_Name(t *testing.T) {
	if got := NewBanAppealSource(nil, nil).Name(); got != "ban_appeal" {
		t.Errorf("Name = %q; want ban_appeal", got)
	}
}

// TestBanAppealSource_ReadCountsWindow — Read returns the count as a Float
// and asks the counter for the correct window start.
func TestBanAppealSource_ReadCountsWindow(t *testing.T) {
	fc := &fakeAppealReader{count: 3}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	src := &BanAppealSource{reader: fc, now: func() time.Time { return now }}

	v, err := src.Read(context.Background(), json.RawMessage(`{"windowSecs":600}`))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if v.Float == nil || *v.Float != 3 {
		t.Fatalf("Float = %v; want 3", v.Float)
	}
	if v.String != nil {
		t.Errorf("String set on a threshold source; want nil")
	}
	wantSince := now.Add(-600 * time.Second)
	if !fc.since.Equal(wantSince) {
		t.Errorf("counted since %v; want %v", fc.since, wantSince)
	}
	if v.Labels["window_secs"] != "600" {
		t.Errorf("window_secs label = %q; want 600", v.Labels["window_secs"])
	}
}

// TestBanAppealSource_DefaultWindow — zero window defaults to 10m.
func TestBanAppealSource_DefaultWindow(t *testing.T) {
	fc := &fakeAppealReader{count: 0}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	src := &BanAppealSource{reader: fc, now: func() time.Time { return now }}
	if _, err := src.Read(context.Background(), json.RawMessage(`{}`)); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if want := now.Add(-time.Duration(banAppealDefaultWindowSecs) * time.Second); !fc.since.Equal(want) {
		t.Errorf("default window start = %v; want %v (10m)", fc.since, want)
	}
}

// TestBanAppealSource_NilReaderDegraded — a nil reader returns an error,
// never a panic (AC #13 degraded-mode contract).
func TestBanAppealSource_NilReaderDegraded(t *testing.T) {
	src := NewBanAppealSource(nil, nil)
	if _, err := src.Read(context.Background(), json.RawMessage(`{}`)); err == nil {
		t.Error("Read with nil reader returned no error; want boot-degraded error")
	}
}

// TestBanAppealSource_NilLinkerStillEmitsMetadata — a nil linker (never wired,
// distinct from a linker reporting ok=false) still emits the operational
// metadata when count>0; only the URLs are empty. Guards the `s.linker != nil`
// branch so a nil linker never panics and never drops ip/scenario/appeal_uuid.
func TestBanAppealSource_NilLinkerStillEmitsMetadata(t *testing.T) {
	fc := &fakeAppealReader{count: 2, pending: []PendingAppeal{
		{UUID: "u1", ClientIP: "203.0.113.1", Scenario: "crowdsecurity/http-probing"},
	}}
	v, err := NewBanAppealSource(fc, nil).Read(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if v.Context == nil {
		t.Fatal("Context nil with a nil linker; want metadata (count>0)")
	}
	if v.Context["client_ip"] != "203.0.113.1" || v.Context["scenario"] != "crowdsecurity/http-probing" || v.Context["appeal_uuid"] != "u1" {
		t.Errorf("metadata dropped with a nil linker: %v", v.Context)
	}
	if v.Context["approve_url"] != "" || v.Context["reject_url"] != "" || v.Context["history_url"] != "" {
		t.Errorf("URLs non-empty with a nil linker: %v", v.Context)
	}
}

// TestBanAppealSource_NoContextWhenNoPending — count==0 (or an empty pending
// list) attaches no Context at all; the alert is a bare count.
func TestBanAppealSource_NoContextWhenNoPending(t *testing.T) {
	fc := &fakeAppealReader{count: 0}
	v, _ := NewBanAppealSource(fc, fakeLinker{ok: true}).Read(context.Background(), json.RawMessage(`{}`))
	if v.Context != nil {
		t.Errorf("Context = %v; want nil when there is nothing pending", v.Context)
	}
}

// --- #405: ban_appeal template Context enrichment (completing P3a) ---

// twoPending builds a reader with two pending appeals carrying a scenario, so
// the "flat = first" and "list complete" invariants are both exercisable.
func twoPending() *fakeAppealReader {
	return &fakeAppealReader{count: 2, pending: []PendingAppeal{
		{UUID: "u1", ClientIP: "203.0.113.1", Scenario: "crowdsecurity/http-probing"},
		{UUID: "u2", ClientIP: "203.0.113.2", Scenario: "crowdsecurity/ssh-bf"},
	}}
}

func readCtx(t *testing.T, linker AppealLinker) map[string]any {
	t.Helper()
	v, err := NewBanAppealSource(twoPending(), linker).Read(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if v.Context == nil {
		t.Fatalf("Context nil; want enrichment (count>0)")
	}
	return v.Context
}

func keysOf(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

// G_ban_appeal_placeholders_rendered_when_source_matches — with a linker
// reporting a public URL, Context carries every documented #405 key, the URLs
// are non-empty, the pending list is enriched with scenario + appeal_uuid, and
// the appellant message never leaks.
func TestG_ban_appeal_placeholders_rendered_when_source_matches(t *testing.T) {
	ctx := readCtx(t, fakeLinker{ok: true})
	for _, k := range []string{"client_ip", "scenario", "appeal_uuid", "approve_url", "reject_url", "history_url", "pending"} {
		if _, present := ctx[k]; !present {
			t.Errorf("Context missing key %q; got %v", k, keysOf(ctx))
		}
	}
	for _, k := range []string{"approve_url", "reject_url", "history_url"} {
		if s, _ := ctx[k].(string); s == "" {
			t.Errorf("Context[%q] empty; want a URL when public URL set", k)
		}
	}
	pending, ok := ctx["pending"].([]map[string]string)
	if !ok || len(pending) != 2 {
		t.Fatalf("pending = %v; want 2 entries", ctx["pending"])
	}
	for _, p := range pending {
		if p["ip"] == "" || p["scenario"] == "" || p["appeal_uuid"] == "" {
			t.Errorf("pending entry missing ip/scenario/appeal_uuid: %v", p)
		}
		if p["approve_url"] == "" || p["reject_url"] == "" {
			t.Errorf("pending entry missing urls (public URL set): %v", p)
		}
		if _, bad := p["message"]; bad {
			t.Error("pending leaked the appellant message; must never include it")
		}
	}
}

// G_ban_appeal_urls_empty_when_public_url_unset — a linker with no public URL
// (ok=false) renders the URLs empty, but IP/scenario/UUID are emitted anyway
// (point 3: operational metadata does not depend on PUBLIC_URL).
func TestG_ban_appeal_urls_empty_when_public_url_unset(t *testing.T) {
	ctx := readCtx(t, fakeLinker{ok: false})
	for _, k := range []string{"approve_url", "reject_url", "history_url"} {
		if s, _ := ctx[k].(string); s != "" {
			t.Errorf("Context[%q] = %q; want empty when public URL unset", k, s)
		}
	}
	// Metadata present (non-empty) regardless of the URL gate. Which appeal it
	// mirrors (first) is G_ban_appeal_flat_fields_match_first_pending's job —
	// kept orthogonal here so a reorder trips only that guard.
	for _, k := range []string{"client_ip", "scenario", "appeal_uuid"} {
		if s, _ := ctx[k].(string); s == "" {
			t.Errorf("Context[%q] empty without public URL; metadata must survive", k)
		}
	}
	pending, ok := ctx["pending"].([]map[string]string)
	if !ok || len(pending) != 2 || pending[0]["ip"] == "" || pending[0]["scenario"] == "" || pending[0]["appeal_uuid"] == "" {
		t.Fatalf("pending metadata dropped without public URL: %v", ctx["pending"])
	}
	if pending[0]["approve_url"] != "" || pending[0]["reject_url"] != "" {
		t.Errorf("pending urls non-empty without public URL: %v", pending[0])
	}
}

// G_ban_appeal_flat_fields_match_first_pending — the flat top-level fields are
// the FIRST pending appeal, never a later one (no silent reorder/drop).
func TestG_ban_appeal_flat_fields_match_first_pending(t *testing.T) {
	ctx := readCtx(t, fakeLinker{ok: true})
	if ctx["client_ip"] != "203.0.113.1" {
		t.Errorf("client_ip = %v; want pending[0] 203.0.113.1", ctx["client_ip"])
	}
	if ctx["scenario"] != "crowdsecurity/http-probing" {
		t.Errorf("scenario = %v; want pending[0]", ctx["scenario"])
	}
	if ctx["appeal_uuid"] != "u1" {
		t.Errorf("appeal_uuid = %v; want pending[0] u1", ctx["appeal_uuid"])
	}
	approve, _ := ctx["approve_url"].(string)
	if !strings.Contains(approve, "u1") || strings.Contains(approve, "u2") {
		t.Errorf("approve_url = %q; want the first appeal's link (u1), not u2", approve)
	}
}

// G_generic_placeholders_still_work — the flat AlertEvent fields an operator
// template references are untouched by the #405 Context enrichment.
func TestG_generic_placeholders_still_work(t *testing.T) {
	ctx := alertEventTemplateContext{
		RuleName: "Ban appeals", Severity: "warning", Source: "ban_appeal", Value: float64(2),
	}
	tmpl, err := compileBodyTemplate("{{.RuleName}}|{{.Severity}}|{{.Source}}|{{.Value}}")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	out, err := renderTemplate(tmpl, ctx)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if out != "Ban appeals|warning|ban_appeal|2" {
		t.Errorf("generic render = %q; want unchanged", out)
	}
}

// G_other_sources_not_affected — the watcher passes SourceValue.Context
// through verbatim and injects no ban_appeal keys. A cert_renewal_failed-shaped
// value keeps its own key and gains none of the enrichment keys.
func TestG_other_sources_not_affected(t *testing.T) {
	v := SourceValue{Context: map[string]any{"renewals_failed": 3}}
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ec := newAlertEventTemplateContext(
		storage.AlertRule{ID: "r", Name: "Cert", Source: "cert_renewal_failed"}, v, now)
	if ec.Context["renewals_failed"] != 3 {
		t.Errorf("source's own Context key dropped: %v", ec.Context)
	}
	for _, k := range []string{"client_ip", "scenario", "appeal_uuid", "approve_url", "reject_url", "history_url", "pending"} {
		if _, bad := ec.Context[k]; bad {
			t.Errorf("ban_appeal key %q leaked into a cert_renewal_failed alert", k)
		}
	}
}

// TestBanAppealSource_ValidateParams — window bounds enforced.
func TestBanAppealSource_ValidateParams(t *testing.T) {
	src := NewBanAppealSource(nil, nil)
	if err := src.ValidateParams(json.RawMessage(`{"windowSecs":600}`)); err != nil {
		t.Errorf("valid window rejected: %v", err)
	}
	if err := src.ValidateParams(json.RawMessage(`{}`)); err != nil {
		t.Errorf("zero window (→default) rejected: %v", err)
	}
	if err := src.ValidateParams(json.RawMessage(`{"windowSecs":5}`)); err == nil {
		t.Error("windowSecs=5 accepted; want out-of-range error")
	}
	if err := src.ValidateParams(json.RawMessage(`{"windowSecs":999999}`)); err == nil {
		t.Error("windowSecs=999999 accepted; want out-of-range error")
	}
	if err := src.ValidateParams(json.RawMessage(`not json`)); err == nil {
		t.Error("invalid JSON accepted; want error")
	}
}
