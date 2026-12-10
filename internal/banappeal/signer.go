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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// expClaim is the reserved claim key carrying a token's absolute expiry
// (unix seconds). Callers must not use it as a business claim.
const expClaim = "exp"

// Sign mints a compact HMAC-SHA256 signed token carrying the given string
// claims plus an absolute expiry (now + ttl). It is stdlib-only (no JWT
// dependency, per CLAUDE.md) and stateless — Phase 2 uses it for the
// CAPTCHA challenge ({answer, salt}), Phase 3 for the unban/reject link
// ({appeal_uuid, action, decision_id}).
//
// Format: base64url(json(claims ∪ {exp})) + "." + base64url(HMAC(seed, part0)).
func (s *Store) Sign(claims map[string]string, ttl time.Duration) (string, error) {
	seed := s.currentSeed()
	if len(seed) == 0 {
		return "", errors.New("banappeal: no signing seed")
	}
	m := make(map[string]string, len(claims)+1)
	for k, v := range claims {
		if k == expClaim {
			return "", errors.New("banappeal: 'exp' is a reserved claim")
		}
		m[k] = v
	}
	m[expClaim] = strconv.FormatInt(nowFunc().Add(ttl).Unix(), 10)

	payload, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	part0 := base64.RawURLEncoding.EncodeToString(payload)
	sig := mac(seed, part0)
	return part0 + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verify checks a token's signature (constant-time) against the live seed
// and its expiry, returning the business claims (without the reserved
// `exp`). ok=false on a malformed token, a bad/forged signature, a seed
// mismatch (e.g. after RotateSigningSeed), or an expired token.
func (s *Store) Verify(token string) (map[string]string, bool) {
	seed := s.currentSeed()
	if len(seed) == 0 {
		return nil, false
	}
	part0, sigPart, found := strings.Cut(token, ".")
	if !found || part0 == "" || sigPart == "" {
		return nil, false
	}
	// Strict() rejects non-canonical encodings (trailing padding bits set), so
	// a byte-equal re-encoding of the signature or payload does not verify. Sign
	// always emits canonical RawURLEncoding, so no legitimately signed token is
	// ever rejected by this; it only closes token-string malleability.
	gotSig, err := base64.RawURLEncoding.Strict().DecodeString(sigPart)
	if err != nil {
		return nil, false
	}
	if !hmac.Equal(gotSig, mac(seed, part0)) {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(part0)
	if err != nil {
		return nil, false
	}
	var m map[string]string
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, false
	}
	expStr, ok := m[expClaim]
	if !ok {
		return nil, false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		return nil, false
	}
	if !nowFunc().Before(time.Unix(exp, 0)) {
		return nil, false // expired (exp <= now)
	}
	delete(m, expClaim)
	return m, true
}

// mac computes HMAC-SHA256(seed, msg).
func mac(seed []byte, msg string) []byte {
	h := hmac.New(sha256.New, seed)
	h.Write([]byte(msg))
	return h.Sum(nil)
}
