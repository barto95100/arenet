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
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// G_sign_verify_roundtrip — a freshly signed token verifies and returns
// the business claims, with the reserved exp stripped.
func TestG_sign_verify_roundtrip(t *testing.T) {
	s := openTemp(t)
	claims := map[string]string{"appeal_uuid": "abc", "action": "approve", "decision_id": "42"}
	tok, err := s.Sign(claims, time.Hour)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	got, ok := s.Verify(tok)
	if !ok {
		t.Fatal("Verify ok=false for a fresh token")
	}
	if _, present := got["exp"]; present {
		t.Error("Verify returned the reserved 'exp' claim; want it stripped")
	}
	for k, v := range claims {
		if got[k] != v {
			t.Errorf("claim %q = %q; want %q", k, got[k], v)
		}
	}
	// 'exp' is reserved as an input claim.
	if _, err := s.Sign(map[string]string{"exp": "x"}, time.Hour); err == nil {
		t.Error("Sign accepted a reserved 'exp' input claim; want error")
	}
}

// G_verify_rejects_tampered — flipping the signature (or payload) makes
// Verify fail (constant-time compare).
func TestG_verify_rejects_tampered(t *testing.T) {
	s := openTemp(t)
	tok, err := s.Sign(map[string]string{"k": "v"}, time.Hour)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	part0, sig, _ := strings.Cut(tok, ".")
	// Flip the last char of the signature.
	last := sig[len(sig)-1]
	repl := byte('A')
	if last == 'A' {
		repl = 'B'
	}
	tampered := part0 + "." + sig[:len(sig)-1] + string(repl)
	if _, ok := s.Verify(tampered); ok {
		t.Error("Verify accepted a tampered signature; want ok=false")
	}
	if _, ok := s.Verify("garbage-no-dot"); ok {
		t.Error("Verify accepted a malformed token; want ok=false")
	}
}

// G_verify_rejects_expired — once the clock passes exp, Verify fails.
func TestG_verify_rejects_expired(t *testing.T) {
	s := openTemp(t)
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	withClock(t, base)
	tok, err := s.Sign(map[string]string{"k": "v"}, 10*time.Minute)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// Still valid just before expiry.
	withClock(t, base.Add(9*time.Minute))
	if _, ok := s.Verify(tok); !ok {
		t.Error("Verify ok=false before expiry; want true")
	}
	// Expired at/after exp.
	withClock(t, base.Add(10*time.Minute))
	if _, ok := s.Verify(tok); ok {
		t.Error("Verify accepted an expired token; want ok=false")
	}
}

// G_seed_persists — reopening the same security.db file reuses the stored
// seed, so a token signed before the reopen still verifies.
func TestG_seed_persists(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "security.db")

	s1, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	tok, err := s1.Sign(map[string]string{"k": "v"}, time.Hour)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	_ = s1.Close()

	s2, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	defer s2.Close()
	if _, ok := s2.Verify(tok); !ok {
		t.Error("token signed before reopen fails after reopen; seed not persisted")
	}
}

// G_rotate_invalidates — RotateSigningSeed makes previously signed tokens
// stop verifying (D2).
func TestG_rotate_invalidates(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	tok, err := s.Sign(map[string]string{"k": "v"}, time.Hour)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, ok := s.Verify(tok); !ok {
		t.Fatal("pre-rotate Verify ok=false; want true")
	}
	if err := s.RotateSigningSeed(ctx); err != nil {
		t.Fatalf("RotateSigningSeed: %v", err)
	}
	if _, ok := s.Verify(tok); ok {
		t.Error("token still verifies after rotation; want ok=false")
	}
	// A token signed with the new seed verifies.
	tok2, err := s.Sign(map[string]string{"k": "v2"}, time.Hour)
	if err != nil {
		t.Fatalf("Sign post-rotate: %v", err)
	}
	if _, ok := s.Verify(tok2); !ok {
		t.Error("token signed with the rotated seed fails; want ok=true")
	}
}
