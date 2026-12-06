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

// Emission guards for #362 (arenet_access_denied on the 403 route).
// They assert what the generated Caddy config carries — the body the
// handler will expand and serve to a banned client.

package caddymgr

import (
	"strings"
	"testing"

	"github.com/barto95100/arenet/internal/accessdenied"
	"github.com/barto95100/arenet/internal/storage"
)

// accessDeniedBody returns the access-denied handler's body from a
// route's 403 error route, or "" if the handler is absent.
func accessDeniedBody(routes []httpRoute) string {
	for _, r := range routes {
		if len(r.Match) == 0 || r.Match[0].Expression != "{http.error.status_code} == 403" {
			continue
		}
		for _, h := range r.Handle {
			if h["handler"] == accessdenied.HandlerName {
				b, _ := h["body"].(string)
				return b
			}
		}
	}
	return ""
}

func sampleRoute() storage.Route {
	return storage.Route{
		ID:        "r1",
		Host:      "example.com",
		Upstreams: []storage.Upstream{{URL: "http://127.0.0.1:9000", Weight: 1}},
	}
}

// G: the built-in "Accès restreint" page is emitted on the 403 route by
// default (D8 on-by-default) when no template customises it.
func TestAccessDenied_BuiltinOn403Route(t *testing.T) {
	body := accessDeniedBody(buildErrorRoutesForRoute(sampleRoute(), nil, "", "", nil))
	if body == "" {
		t.Fatal("no arenet_access_denied handler on the 403 route")
	}
	if !strings.Contains(body, "Accès restreint") {
		t.Errorf("built-in access-denied body not emitted; got:\n%s", body)
	}
	// Ban placeholders survive sanitize (text position) for runtime
	// expansion by the handler.
	for _, ph := range []string{"{arenet.ban.scenario}", "{arenet.ban.remaining}", "{arenet.ban.ip}"} {
		if !strings.Contains(body, ph) {
			t.Errorf("ban placeholder %s stripped by sanitize; got:\n%s", ph, body)
		}
	}
}

// G: an operator template's AccessDenied overrides the built-in.
func TestAccessDenied_TemplateOverride(t *testing.T) {
	tmpl := storage.ErrorPageTemplate{
		ID:           "t1",
		Name:         "custom",
		AccessDenied: `<!doctype html><h1>Vous êtes banni</h1><p>{arenet.ban.scenario}</p>`,
	}
	route := sampleRoute()
	route.ErrorPageTemplateID = "t1"
	body := accessDeniedBody(buildErrorRoutesForRoute(route, map[string]storage.ErrorPageTemplate{"t1": tmpl}, "", "", nil))
	if !strings.Contains(body, "Vous êtes banni") {
		t.Errorf("template AccessDenied override not used; got:\n%s", body)
	}
	if strings.Contains(body, "Accès restreint") {
		t.Errorf("built-in leaked despite a configured override; got:\n%s", body)
	}
}

// G_contact_placeholders_optional (emit): empty contact config strips
// the contact CTA; a configured form_url keeps it and substitutes.
func TestAccessDenied_ContactOptional(t *testing.T) {
	// Default built-in, no contact → CTA stripped.
	empty := accessDeniedBody(buildErrorRoutesForRoute(sampleRoute(), nil, "", "", nil))
	if strings.Contains(empty, "contactez-nous") {
		t.Errorf("contact CTA present with empty contact config; want stripped; got:\n%s", empty)
	}

	// form_url configured → CTA present with the URL substituted.
	set := accessDeniedBody(buildErrorRoutesForRoute(sampleRoute(), nil, "", "https://appeal.example.test/x", nil))
	if !strings.Contains(set, "contactez-nous") {
		t.Errorf("contact CTA stripped despite configured form_url; got:\n%s", set)
	}
	if !strings.Contains(set, "https://appeal.example.test/x") {
		t.Errorf("configured form_url not substituted into the CTA href; got:\n%s", set)
	}
}

// G_contact_placeholders_html_escaped (emit): a malicious contact value
// is neutralised by SanitizeErrorPageBody — no executable markup
// survives into the emitted body.
func TestAccessDenied_ContactEscaped(t *testing.T) {
	body := accessDeniedBody(buildErrorRoutesForRoute(sampleRoute(), nil, "", `"><script>alert(1)</script>`, nil))
	if strings.Contains(body, "<script>") {
		t.Errorf("contact value produced executable <script> in emitted body (XSS):\n%s", body)
	}
}
