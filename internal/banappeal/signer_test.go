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
	"bytes"
	"context"
	"encoding/base64"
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

// G_verify_rejects_tampered — flipping a byte of the signed payload or of the
// signature makes Verify fail (constant-time compare).
//
// The tamper is applied to the DECODED bytes, not to a base64 character. A
// 32-byte HMAC encodes to 43 RawURLEncoding chars whose final char carries 4
// meaningful bits plus 2 discarded padding bits; flipping that last char only
// touches padding ~1/16 of the time, RawURLEncoding drops those bits, and the
// re-decoded signature is byte-identical — so the old last-char flip was a
// no-op at that rate and the test failed intermittently (#425). Flipping a
// decoded byte is always a real change.
func TestG_verify_rejects_tampered(t *testing.T) {
	s := openTemp(t)
	tok, err := s.Sign(map[string]string{"k": "v"}, time.Hour)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	part0, sigPart, found := strings.Cut(tok, ".")
	if !found {
		t.Fatalf("Sign produced a token without a '.' separator: %q", tok)
	}

	// Signature tamper.
	tamperedSig := flipFirstDecodedByte(t, sigPart)
	assertDecodesDiffer(t, "signature", sigPart, tamperedSig)
	if _, ok := s.Verify(part0 + "." + tamperedSig); ok {
		t.Error("Verify accepted a signature-tampered token; want ok=false")
	}

	// Signed-payload tamper.
	tamperedPayload := flipFirstDecodedByte(t, part0)
	assertDecodesDiffer(t, "payload", part0, tamperedPayload)
	if _, ok := s.Verify(tamperedPayload + "." + sigPart); ok {
		t.Error("Verify accepted a payload-tampered token; want ok=false")
	}

	// Malformed token (no separator) is rejected.
	if _, ok := s.Verify("garbage-no-dot"); ok {
		t.Error("Verify accepted a malformed token; want ok=false")
	}
}

// flipFirstDecodedByte decodes a RawURLEncoding part, flips every bit of its
// first byte (^0xFF), and re-encodes. Tampering a decoded byte guarantees a
// value that re-decodes to different bytes; flipping a base64 character can be
// absorbed by discarded padding bits (the #425 flake).
func flipFirstDecodedByte(t *testing.T, part string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		t.Fatalf("decode %q: %v", part, err)
	}
	if len(raw) == 0 {
		t.Fatalf("decoded part is empty: %q", part)
	}
	raw[0] ^= 0xFF
	return base64.RawURLEncoding.EncodeToString(raw)
}

// assertDecodesDiffer is the falsifiable guard against a no-op tamper: it fails
// if the tampered part decodes to the same bytes as the original. It bites if
// someone reverts to flipping a trailing base64 char whose bits are padding.
func assertDecodesDiffer(t *testing.T, label, orig, tampered string) {
	t.Helper()
	o, err := base64.RawURLEncoding.DecodeString(orig)
	if err != nil {
		t.Fatalf("decode original %s %q: %v", label, orig, err)
	}
	tb, err := base64.RawURLEncoding.DecodeString(tampered)
	if err != nil {
		return // a non-decodable tamper is a genuine change
	}
	if bytes.Equal(o, tb) {
		t.Fatalf("%s tamper is a no-op: tampered value decodes to the original bytes", label)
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
