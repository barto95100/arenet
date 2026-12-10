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
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// b64urlAlphabet is the RawURLEncoding alphabet, index-ordered.
const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// noncanonicalReencode returns a RawURLEncoding string that decodes (non-strict)
// to the SAME bytes as `part` but is not canonical — it flips a padding bit in
// the final character by advancing it one alphabet index. ok=false when the
// encoding has no spare padding bits to flip (len%4==0). Strict base64 rejects
// the result; non-strict base64 accepts it as the identical bytes.
func noncanonicalReencode(part string) (string, bool) {
	if part == "" || len(part)%4 == 0 {
		return "", false
	}
	idx := strings.IndexByte(b64urlAlphabet, part[len(part)-1])
	if idx < 0 || idx+1 >= len(b64urlAlphabet) {
		return "", false
	}
	return part[:len(part)-1] + string(b64urlAlphabet[idx+1]), true
}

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

// G_verify_rejects_noncanonical_signature — Verify decodes the signature with
// Strict() base64, so a re-encoding that flips only discarded padding bits
// (byte-identical HMAC, non-canonical string) is rejected. This closes the
// token-string malleability that sits behind the constant-time HMAC compare.
func TestG_verify_rejects_noncanonical_signature(t *testing.T) {
	s := openTemp(t)
	tok, err := s.Sign(map[string]string{"k": "v"}, time.Hour)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, ok := s.Verify(tok); !ok {
		t.Fatal("canonical token from Sign failed to verify")
	}
	part0, sigPart, _ := strings.Cut(tok, ".")

	nc, ok := noncanonicalReencode(sigPart)
	if !ok {
		t.Fatalf("could not build a non-canonical signature encoding from %q", sigPart)
	}
	// Sanity: the non-canonical form decodes (non-strict) to the identical bytes.
	o, _ := base64.RawURLEncoding.DecodeString(sigPart)
	n, err := base64.RawURLEncoding.DecodeString(nc)
	if err != nil || !bytes.Equal(o, n) {
		t.Fatalf("non-canonical signature not byte-equal to the original (err=%v)", err)
	}
	if nc == sigPart {
		t.Fatal("non-canonical re-encoding equals the canonical string")
	}
	if _, ok := s.Verify(part0 + "." + nc); ok {
		t.Error("Verify accepted a non-canonically encoded signature; want ok=false (Strict)")
	}
}

// G_verify_rejects_noncanonical_payload — Verify decodes the signed payload
// with Strict() base64 too (consistency with the signature path). We sign a
// non-canonically encoded payload directly so the HMAC over the string matches,
// which isolates the payload decode as the only thing that can reject the
// token. In normal operation the HMAC over the exact signed string already
// precludes a non-canonical payload from a legitimately signed token (Sign
// always emits canonical encoding); this guards the decode defensively.
func TestG_verify_rejects_noncanonical_payload(t *testing.T) {
	s := openTemp(t)
	seed := s.currentSeed()
	if len(seed) == 0 {
		t.Fatal("no signing seed")
	}
	// Build a valid-JSON payload (with a future exp) whose encoding has spare
	// padding bits to flip (len%4 != 0).
	var canonical string
	var payload []byte
	for i := 0; i < 6; i++ {
		m := map[string]string{
			"k":      "v",
			"pad":    strings.Repeat("x", i),
			expClaim: strconv.FormatInt(nowFunc().Add(time.Hour).Unix(), 10),
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if enc := base64.RawURLEncoding.EncodeToString(b); len(enc)%4 != 0 {
			canonical, payload = enc, b
			break
		}
	}
	if canonical == "" {
		t.Fatal("could not build a payload with spare padding bits")
	}
	nc, ok := noncanonicalReencode(canonical)
	if !ok {
		t.Fatal("could not build a non-canonical payload encoding")
	}
	back, err := base64.RawURLEncoding.DecodeString(nc)
	if err != nil || !bytes.Equal(back, payload) {
		t.Fatalf("non-canonical payload not byte-equal to the original (err=%v)", err)
	}
	// Sign the NON-CANONICAL part0 string so the HMAC matches it.
	token := nc + "." + base64.RawURLEncoding.EncodeToString(mac(seed, nc))
	if _, ok := s.Verify(token); ok {
		t.Error("Verify accepted a non-canonically encoded payload; want ok=false (Strict)")
	}
}
