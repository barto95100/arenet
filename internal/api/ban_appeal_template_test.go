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
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/barto95100/arenet/internal/audit"
	"github.com/barto95100/arenet/internal/auth"
	"github.com/barto95100/arenet/internal/storage"
)

// #403 P2 — ban-appeal custom form template API guards.

const tmplPath = "/api/v1/security/ban-appeals/template"
const tmplPreviewPath = "/api/v1/security/ban-appeals/template/preview"

// validBanAppealTemplate carries the 3 required placeholders + method=post +
// the 3 required field names (challenge/answer/message).
const validBanAppealTemplate = `<form method="post" action="{arenet.ban-appeal.action_url}">` +
	`<p>{arenet.ban-appeal.captcha_question}</p>` +
	`<textarea name="message" maxlength="{arenet.ban-appeal.message_maxlen}"></textarea>` +
	`<input type="hidden" name="challenge" value="{arenet.ban-appeal.captcha_token}">` +
	`<input type="text" name="answer"><button type="submit">Send</button></form>`

// jsonString JSON-encodes a Go string into a quoted JSON string literal
// (escapes quotes, backslashes, etc.) for embedding in a request body.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func putTemplate(t *testing.T, env *testEnv, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, tmplPath, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)
	return rec
}

func getTemplateConfig(t *testing.T, env *testEnv) storage.BanAppealTemplateConfig {
	t.Helper()
	cfg, err := env.store.GetBanAppealTemplateConfig(context.Background())
	if err != nil {
		t.Fatalf("GetBanAppealTemplateConfig: %v", err)
	}
	return cfg
}

// viewerCookie seeds a viewer OIDC user + session and returns its cookie.
func viewerCookie(t *testing.T, env *testEnv, suffix string) *http.Cookie {
	t.Helper()
	ctx := context.Background()
	v, err := newTestUserStore(t, env).CreateOIDCUser(ctx, "viewer-"+suffix, "Viewer "+suffix, "", "sub-"+suffix)
	if err != nil {
		t.Fatalf("seed viewer: %v", err)
	}
	if v.Role != auth.UserRoleViewer {
		t.Fatalf("seed-viewer role = %q; want viewer", v.Role)
	}
	s, err := auth.NewSessionStore(env.store.DB()).Create(ctx, v.ID, false, "127.0.0.1", "test/1")
	if err != nil {
		t.Fatalf("seed session: %v", err)
	}
	return &http.Cookie{Name: sessionCookieName, Value: s.ID}
}

// TestG_get_wire_shape — GET returns the exact camelCase wire shape on a
// fresh store (literal JSON, not a struct round-trip).
func TestG_get_wire_shape(t *testing.T) {
	env := newTestEnv(t, false)
	req := httptest.NewRequest(http.MethodGet, tmplPath, nil)
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
	}
	got := strings.TrimSpace(rec.Body.String())
	want := `{"formHtml":"","confirmHtml":"","successMessage":"","language":"","isDefault":true}`
	if got != want {
		t.Errorf("GET wire shape\n got=%s\nwant=%s", got, want)
	}
}

// TestG_confirm_html_round_trips_via_put — a PUT carrying confirmHtml echoes
// it and a following GET reflects it (#403 follow-up).
func TestG_confirm_html_round_trips_via_put(t *testing.T) {
	env := newTestEnv(t, false)
	confirmTpl := `<html><body><h1>Merci</h1></body></html>`
	body := `{"formHtml":` + jsonString(validBanAppealTemplate) +
		`,"confirmHtml":` + jsonString(confirmTpl) + `,"successMessage":"Thanks."}`
	rec := putTemplate(t, env, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body)
	}
	var echo banAppealTemplateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatalf("decode PUT echo: %v", err)
	}
	if echo.ConfirmHTML != confirmTpl {
		t.Errorf("PUT echo confirmHtml = %q, want %q", echo.ConfirmHTML, confirmTpl)
	}
	getReq := httptest.NewRequest(http.MethodGet, tmplPath, nil)
	getRec := httptest.NewRecorder()
	env.router.ServeHTTP(getRec, getReq)
	var got banAppealTemplateResponse
	if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode GET: %v", err)
	}
	if got.ConfirmHTML != confirmTpl {
		t.Errorf("GET after PUT confirmHtml = %q, want %q", got.ConfirmHTML, confirmTpl)
	}
}

// TestG_confirm_reset_does_not_touch_form — resetting the confirmation
// (confirmHtml="") in a PUT that keeps formHtml must not wipe the form, and
// vice-versa (D-C10, two panes / one PUT).
func TestG_confirm_reset_does_not_touch_form(t *testing.T) {
	env := newTestEnv(t, false)
	// Seed both.
	seed := `{"formHtml":` + jsonString(validBanAppealTemplate) +
		`,"confirmHtml":` + jsonString(`<html><body>C</body></html>`) + `,"successMessage":"S"}`
	if rec := putTemplate(t, env, seed); rec.Code != http.StatusOK {
		t.Fatalf("seed PUT status=%d body=%s", rec.Code, rec.Body)
	}
	// Reset only the confirmation, keep the form.
	resetConfirm := `{"formHtml":` + jsonString(validBanAppealTemplate) + `,"confirmHtml":"","successMessage":"S"}`
	rec := putTemplate(t, env, resetConfirm)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset PUT status=%d body=%s", rec.Code, rec.Body)
	}
	var got banAppealTemplateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ConfirmHTML != "" {
		t.Errorf("confirmHtml not reset: %q", got.ConfirmHTML)
	}
	if got.FormHTML != validBanAppealTemplate {
		t.Errorf("form was wiped by a confirmation reset: %q", got.FormHTML)
	}
}

// TestG_preview_target_confirm — preview with target="confirm" renders the
// confirmation page (built-in wording for an empty template), not the form.
func TestG_preview_target_confirm(t *testing.T) {
	env := newTestEnv(t, false)
	body := `{"confirmHtml":"","successMessage":"Bespoke thank-you","target":"confirm"}`
	req := httptest.NewRequest(http.MethodPost, tmplPreviewPath, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview status=%d body=%s", rec.Code, rec.Body)
	}
	var out banAppealTemplatePreviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !strings.Contains(out.HTML, "Appeal received") || !strings.Contains(out.HTML, "Bespoke thank-you") {
		t.Errorf("confirm preview did not render the confirmation page:\n%s", out.HTML)
	}
	if strings.Contains(out.HTML, "name=\"challenge\"") {
		t.Errorf("confirm preview leaked the form:\n%s", out.HTML)
	}
}

// TestG_put_wire_accepts — PUT accepts {formHtml, successMessage}, echoes
// it, and a following GET reflects it.
func TestG_put_wire_accepts(t *testing.T) {
	env := newTestEnv(t, false)
	body := `{"formHtml":` + jsonString(validBanAppealTemplate) + `,"successMessage":"Thanks."}`
	rec := putTemplate(t, env, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body)
	}
	var echo banAppealTemplateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatalf("decode PUT echo: %v", err)
	}
	if echo.FormHTML != validBanAppealTemplate || echo.SuccessMessage != "Thanks." || echo.IsDefault {
		t.Errorf("PUT echo = %+v", echo)
	}
	getReq := httptest.NewRequest(http.MethodGet, tmplPath, nil)
	getRec := httptest.NewRecorder()
	env.router.ServeHTTP(getRec, getReq)
	var got banAppealTemplateResponse
	if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode GET: %v", err)
	}
	if got.FormHTML != validBanAppealTemplate || got.SuccessMessage != "Thanks." || got.IsDefault {
		t.Errorf("GET after PUT = %+v", got)
	}
}

// TestG_rbac_put_admin_only — a viewer session is rejected on the PUT.
func TestG_rbac_put_admin_only(t *testing.T) {
	env := newTestEnv(t, false)
	cookie := viewerCookie(t, env, "put")
	req := httptest.NewRequest(http.MethodPut, tmplPath,
		strings.NewReader(`{"formHtml":"","successMessage":""}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("VIEWER ESCALATION: PUT status=%d body=%s", rec.Code, rec.Body)
	}
}

// TestG_rbac_get_preview_viewer — a viewer can GET and preview (read-side).
func TestG_rbac_get_preview_viewer(t *testing.T) {
	env := newTestEnv(t, false)
	cookie := viewerCookie(t, env, "get")

	getReq := httptest.NewRequest(http.MethodGet, tmplPath, nil)
	getReq.AddCookie(cookie)
	getRec := httptest.NewRecorder()
	env.router.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Errorf("viewer GET status=%d body=%s", getRec.Code, getRec.Body)
	}

	prevReq := httptest.NewRequest(http.MethodPost, tmplPreviewPath,
		strings.NewReader(`{"formHtml":"","successMessage":""}`))
	prevReq.Header.Set("Content-Type", "application/json")
	prevReq.AddCookie(cookie)
	prevRec := httptest.NewRecorder()
	env.router.ServeHTTP(prevRec, prevReq)
	if prevRec.Code != http.StatusOK {
		t.Errorf("viewer preview status=%d body=%s", prevRec.Code, prevRec.Body)
	}
}

// TestG_put_rejects_missing_captcha_token — semantic validation (D-P2-3).
func TestG_put_rejects_missing_captcha_token(t *testing.T) {
	env := newTestEnv(t, false)
	noToken := `<form method="post" action="{arenet.ban-appeal.action_url}">` +
		`<p>{arenet.ban-appeal.captcha_question}</p><button type="submit">s</button></form>`
	rec := putTemplate(t, env, `{"formHtml":`+jsonString(noToken)+`,"successMessage":""}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("missing captcha_token: status=%d body=%s; want 400", rec.Code, rec.Body)
	}
}

// TestG_put_rejects_missing_method_post — semantic validation (D-P2-3).
func TestG_put_rejects_missing_method_post(t *testing.T) {
	env := newTestEnv(t, false)
	noPost := `<form action="{arenet.ban-appeal.action_url}">` +
		`<p>{arenet.ban-appeal.captcha_question}</p>` +
		`<input type="hidden" name="c" value="{arenet.ban-appeal.captcha_token}">` +
		`<button type="submit">s</button></form>`
	rec := putTemplate(t, env, `{"formHtml":`+jsonString(noPost)+`,"successMessage":""}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("missing method=post: status=%d body=%s; want 400", rec.Code, rec.Body)
	}
}

// TestG_put_caps_formhtml — formHtml over the byte cap is rejected.
func TestG_put_caps_formhtml(t *testing.T) {
	env := newTestEnv(t, false)
	big := validBanAppealTemplate + strings.Repeat("x", storage.MaxBanAppealFormHTMLBytes)
	rec := putTemplate(t, env, `{"formHtml":`+jsonString(big)+`,"successMessage":""}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("oversized formHtml: status=%d; want 400", rec.Code)
	}
}

// TestG_put_caps_successmessage — successMessage over the rune cap is rejected.
func TestG_put_caps_successmessage(t *testing.T) {
	env := newTestEnv(t, false)
	big := strings.Repeat("a", storage.MaxBanAppealSuccessMessageChars+1)
	rec := putTemplate(t, env,
		`{"formHtml":`+jsonString(validBanAppealTemplate)+`,"successMessage":`+jsonString(big)+`}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("oversized successMessage: status=%d; want 400", rec.Code)
	}
}

// TestG_preview_cannot_persist — POST preview never writes the store.
func TestG_preview_cannot_persist(t *testing.T) {
	env := newTestEnv(t, false)
	before := getTemplateConfig(t, env)

	prevReq := httptest.NewRequest(http.MethodPost, tmplPreviewPath,
		strings.NewReader(`{"formHtml":`+jsonString(validBanAppealTemplate)+`,"successMessage":"X"}`))
	prevReq.Header.Set("Content-Type", "application/json")
	prevRec := httptest.NewRecorder()
	env.router.ServeHTTP(prevRec, prevReq)
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview status=%d body=%s", prevRec.Code, prevRec.Body)
	}

	after := getTemplateConfig(t, env)
	if after != before {
		t.Errorf("preview mutated the store: before=%+v after=%+v", before, after)
	}
}

// TestG_audit_contains_actor_not_token — the PUT audit row carries size
// metadata + an actor, NEVER the template content (no PII leak).
func TestG_audit_contains_actor_not_token(t *testing.T) {
	env := newTestEnv(t, false)
	const marker = "SECRETMARKER123"
	tpl := strings.Replace(validBanAppealTemplate, "Send", marker, 1)
	rec := putTemplate(t, env, `{"formHtml":`+jsonString(tpl)+`,"successMessage":"`+marker+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body)
	}

	var evt *audit.Event
	for i := range env.audit.events {
		if env.audit.events[i].Action == audit.ActionBanAppealTemplateUpdated {
			evt = &env.audit.events[i]
		}
	}
	if evt == nil {
		t.Fatal("no ban_appeal_template_updated audit event emitted")
	}
	if evt.ActorUserID == "" {
		t.Error("audit event has no actor")
	}
	raw := string(evt.AfterJSON) + " " + string(evt.BeforeJSON) + " " + evt.Message
	if strings.Contains(raw, marker) {
		t.Errorf("AUDIT PII LEAK: event carries template content %q:\n%s", marker, raw)
	}
	if !strings.Contains(string(evt.AfterJSON), "formHtmlBytes") {
		t.Errorf("audit AfterJSON missing size metadata: %s", evt.AfterJSON)
	}
}

// TestG_put_empty_resets_to_fallback — PUT "" AND whitespace-only both
// reset the stored template to empty (built-in served; byte-identity is
// pinned by banappeal's P1 golden). Seeds a custom template first so the
// reset is actually observable.
func TestG_put_empty_resets_to_fallback(t *testing.T) {
	env := newTestEnv(t, false)

	for _, resetBody := range []string{`""`, `"   "`} {
		// Seed a non-empty custom template.
		if rec := putTemplate(t, env,
			`{"formHtml":`+jsonString(validBanAppealTemplate)+`,"successMessage":"X"}`); rec.Code != http.StatusOK {
			t.Fatalf("seed PUT status=%d body=%s", rec.Code, rec.Body)
		}
		if cfg := getTemplateConfig(t, env); cfg.FormHTML == "" {
			t.Fatal("seed did not persist a custom template")
		}
		// Reset.
		rec := putTemplate(t, env, `{"formHtml":`+resetBody+`,"successMessage":""}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("reset %s: status=%d body=%s; want 200", resetBody, rec.Code, rec.Body)
		}
		if cfg := getTemplateConfig(t, env); cfg.FormHTML != "" {
			t.Errorf("reset %s did not clear the template: %q", resetBody, cfg.FormHTML)
		}
		var echo banAppealTemplateResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &echo)
		if !echo.IsDefault {
			t.Errorf("reset %s: isDefault=false; want true", resetBody)
		}
	}
}
