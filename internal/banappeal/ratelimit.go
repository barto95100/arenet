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
	"sync"
	"time"
)

// slidingLimiter is a minimal in-process sliding-window rate limiter keyed
// by an arbitrary string (here the client IP). It is self-contained — the
// ban-appeal handler runs inside the Caddy data plane, not the admin chi
// router, so the auth-package login limiter (which keys on 401/403) does not
// apply. Bounded by maxKeys with lazy eviction so a flood of distinct keys
// cannot grow it without limit.
//
// In the refined IP-authoritative identity model the client IP *is* the
// banned entity, so a single per-IP budget subsumes the earlier "per
// decision_id" budget (decision_id is 0 in Phase 2 — see handler.go).
type slidingLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	max     int
	maxKeys int
	hits    map[string][]time.Time
	now     func() time.Time
}

// newSlidingLimiter builds a limiter allowing max events per window per key.
func newSlidingLimiter(max int, window time.Duration) *slidingLimiter {
	return &slidingLimiter{
		window:  window,
		max:     max,
		maxKeys: 50000,
		hits:    make(map[string][]time.Time),
		now:     func() time.Time { return time.Now() },
	}
}

// allow records an attempt for key and reports whether it is within budget.
// An empty key is always allowed (no-op), mirroring the auth limiter: a
// missing client IP must not become a single shared bucket that locks
// everyone out.
func (l *slidingLimiter) allow(key string) bool {
	if key == "" {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	cutoff := now.Add(-l.window)

	kept := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.max {
		l.hits[key] = kept
		return false
	}
	kept = append(kept, now)
	l.hits[key] = kept

	if len(l.hits) > l.maxKeys {
		l.evictStaleLocked(cutoff)
	}
	return true
}

// evictStaleLocked drops keys whose every timestamp is older than cutoff.
// Caller holds l.mu.
func (l *slidingLimiter) evictStaleLocked(cutoff time.Time) {
	for k, ts := range l.hits {
		stale := true
		for _, t := range ts {
			if t.After(cutoff) {
				stale = false
				break
			}
		}
		if stale {
			delete(l.hits, k)
		}
	}
}
