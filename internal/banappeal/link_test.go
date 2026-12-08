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
	"net/url"
	"strings"
	"testing"
)

// G_email_links_absolute_when_public_url_set — with a public URL, the links
// are absolute, point at the resolve path, carry a verifiable token, and the
// two actions differ.
func TestG_email_links_absolute_when_public_url_set(t *testing.T) {
	s := openTemp(t)
	lb := NewLinkBuilder(s, "https://admin.example.fr")
	approve, reject, ok := lb.ResolveLinks("u1", "203.0.113.7")
	if !ok {
		t.Fatal("ok=false with a public URL set")
	}
	for _, link := range []string{approve, reject} {
		if !strings.HasPrefix(link, "https://admin.example.fr"+MountPathResolve+"?token=") {
			t.Errorf("link not absolute at the resolve path: %q", link)
		}
	}
	if approve == reject {
		t.Error("approve and reject links are identical; want distinct tokens")
	}
	// The embedded token verifies and carries the bound claims.
	u, _ := url.Parse(approve)
	claims, vok := s.Verify(u.Query().Get("token"))
	if !vok {
		t.Fatal("approve token does not verify")
	}
	if claims[claimAction] != ActionApprove || claims[claimTargetIP] != "203.0.113.7" || claims[claimAppealUUID] != "u1" {
		t.Errorf("claims = %v; want approve/u1/203.0.113.7", claims)
	}
}

// G_email_links_omitted_when_public_url_empty — no public URL → ok=false,
// no links (the alert falls back to the history UI).
func TestG_email_links_omitted_when_public_url_empty(t *testing.T) {
	s := openTemp(t)
	lb := NewLinkBuilder(s, "")
	if a, r, ok := lb.ResolveLinks("u1", "203.0.113.7"); ok || a != "" || r != "" {
		t.Errorf("links produced with empty public URL: a=%q r=%q ok=%v", a, r, ok)
	}
	// A nil store also yields no links.
	if _, _, ok := NewLinkBuilder(nil, "https://admin.example.fr").ResolveLinks("u1", "x"); ok {
		t.Error("ok=true with a nil store; want false")
	}
}

// G_history_url_absolute_when_public_url_set — HistoryURL concatenates the
// public origin with the history UI path; empty + ok=false when unset (#405).
// It signs nothing, so a nil store is irrelevant — only the origin gates it.
func TestG_history_url(t *testing.T) {
	s := openTemp(t)
	if h, ok := NewLinkBuilder(s, "https://admin.example.fr").HistoryURL(); !ok || h != "https://admin.example.fr/security/ban-appeals" {
		t.Errorf("HistoryURL = %q ok=%v; want https://admin.example.fr/security/ban-appeals", h, ok)
	}
	if h, ok := NewLinkBuilder(s, "").HistoryURL(); ok || h != "" {
		t.Errorf("HistoryURL with empty public URL = %q ok=%v; want empty/false", h, ok)
	}
	// nil store, origin set → still a history link (no signing needed).
	if h, ok := NewLinkBuilder(nil, "https://admin.example.fr").HistoryURL(); !ok || h == "" {
		t.Errorf("HistoryURL with nil store = %q ok=%v; want a link (no signing)", h, ok)
	}
}
