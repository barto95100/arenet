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

package config

import "testing"

// TestG_public_url_rejected_if_malformed pins the boot-validation contract:
// only a well-formed HTTPS origin is accepted; everything else → ok=false
// (the caller WARNs and falls back to no absolute links, never crashes).
func TestG_public_url_rejected_if_malformed(t *testing.T) {
	cases := []struct {
		raw      string
		wantOK   bool
		wantNorm string
	}{
		{"https://admin.example.fr", true, "https://admin.example.fr"},
		{"https://admin.example.fr/", true, "https://admin.example.fr"},              // trailing slash stripped
		{"https://admin.example.fr/some/path?x=1", true, "https://admin.example.fr"}, // path/query dropped
		{"https://admin.example.fr:8443", true, "https://admin.example.fr:8443"},     // port kept
		{"  https://admin.example.fr  ", true, "https://admin.example.fr"},           // trimmed
		{"http://admin.example.fr", false, ""},                                       // not https
		{"ftp://admin.example.fr", false, ""},                                        // not https
		{"https://", false, ""},                                                      // no host
		{"admin.example.fr", false, ""},                                              // no scheme
		{"not a url", false, ""},                                                     // garbage
		{"", false, ""},                                                              // unset
	}
	for _, c := range cases {
		gotNorm, gotOK := NormalizePublicURL(c.raw)
		if gotOK != c.wantOK {
			t.Errorf("NormalizePublicURL(%q) ok = %v; want %v", c.raw, gotOK, c.wantOK)
		}
		if gotNorm != c.wantNorm {
			t.Errorf("NormalizePublicURL(%q) norm = %q; want %q", c.raw, gotNorm, c.wantNorm)
		}
	}
}
