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
	"errors"
	"fmt"
	"time"
)

// ban_appeal Source (#363 P3a).
//
// Counts ban-appeal submissions (ban_appeals rows) over a sliding window
// ending at "now", returned as a SourceValue.Float so a ThresholdEvaluator
// compares it against a per-rule limit. The operator typically configures
// "> 0" (tell me about any appeal) or a small burst threshold.
//
// Sibling of waf_event_rate / cert_renewal_failed (the persist-then-count
// pattern — the alerting pipeline is poll-only, there is no push event).
//
// Deliberately MINIMAL: it emits ONLY the count and the window in Labels.
// It does NOT emit the appellant's free-text message (user-controlled: XSS
// risk in a template, PII leak if pushed to a webhook/Slack/Discord) nor
// per-appeal IP/scenario — the operator opens the Ban Appeals history UI
// (#363 P3c) for the detail, and the alert template links there.
//
// Default window 10m; the operator pairs a cooldown on the rule so one
// burst doesn't re-page every polling tick.

// BanAppealParams is the Source.Read params shape.
type BanAppealParams struct {
	// WindowSecs is the lookback window in seconds. Range [60, 604800].
	// Defaults to 600 (10m) when zero.
	WindowSecs int `json:"windowSecs"`
}

const (
	banAppealDefaultWindowSecs = 600    // 10m
	banAppealMinWindowSecs     = 60     // 1m
	banAppealMaxWindowSecs     = 604800 // 7d
)

// PendingAppeal is the minimal per-appeal metadata the source may attach to
// the alert Context so the operator can act: the banned IP (operational,
// NOT the free-text message) and the appeal id. Defined here with stdlib
// fields so the alerting package takes no dependency on the banappeal
// package (the cmd/arenet adapter maps banappeal.Appeal → this).
type PendingAppeal struct {
	UUID     string
	ClientIP string
}

// BanAppealReader is the seam the source reads through. A cmd/arenet adapter
// over *banappeal.Store satisfies it. Pure stdlib signatures so alerting
// takes NO structural dependency on banappeal (mirror of CertEventCounter).
type BanAppealReader interface {
	CountSince(ctx context.Context, since time.Time) (int, error)
	ListPendingSince(ctx context.Context, since time.Time, limit int) ([]PendingAppeal, error)
}

// AppealLinker mints absolute signed approve/reject links for an appeal
// (banappeal.LinkBuilder satisfies it). Optional: nil, or ok=false when the
// public URL is unset, means the alert carries no absolute action links and
// the operator uses the history UI instead (#363 P3b decision A).
type AppealLinker interface {
	ResolveLinks(appealUUID, targetIP string) (approve, reject string, ok bool)
}

// maxLinkedAppeals bounds how many per-appeal link sets the alert carries.
const maxLinkedAppeals = 20

// BanAppealSource counts ban-appeal submissions over a window and, when a
// linker is wired, attaches per-appeal signed approve/reject links.
type BanAppealSource struct {
	reader BanAppealReader
	linker AppealLinker     // optional; nil = no action links in the alert
	now    func() time.Time // injectable for tests
}

// NewBanAppealSource constructs the source. reader may be nil — Read then
// returns a boot-degraded error rather than panicking (AC #13 contract).
// linker may be nil (no email action links).
func NewBanAppealSource(reader BanAppealReader, linker AppealLinker) *BanAppealSource {
	return &BanAppealSource{reader: reader, linker: linker, now: time.Now}
}

// Name implements Source.
func (s *BanAppealSource) Name() string { return "ban_appeal" }

// ValidateParams implements Source.
func (s *BanAppealSource) ValidateParams(raw json.RawMessage) error {
	var p BanAppealParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("ban_appeal: params not valid JSON: %w", err)
	}
	w := p.WindowSecs
	if w == 0 {
		w = banAppealDefaultWindowSecs
	}
	if w < banAppealMinWindowSecs || w > banAppealMaxWindowSecs {
		return fmt.Errorf("ban_appeal: windowSecs %d out of range [%d, %d]",
			p.WindowSecs, banAppealMinWindowSecs, banAppealMaxWindowSecs)
	}
	return nil
}

// Read implements Source. Returns the count of ban-appeal submissions in
// the window as a Float. Labels carry only the window. When a linker is
// wired, Context carries per-appeal {ip, approve_url, reject_url} so the
// alert template can render two action buttons — NEVER the free-text
// message (PII / XSS).
func (s *BanAppealSource) Read(ctx context.Context, raw json.RawMessage) (SourceValue, error) {
	if s.reader == nil {
		return SourceValue{}, errors.New("ban_appeal: store not wired (boot-degraded)")
	}
	var p BanAppealParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return SourceValue{}, fmt.Errorf("ban_appeal: params decode: %w", err)
	}
	if p.WindowSecs == 0 {
		p.WindowSecs = banAppealDefaultWindowSecs
	}
	since := s.now().Add(-time.Duration(p.WindowSecs) * time.Second)
	count, err := s.reader.CountSince(ctx, since)
	if err != nil {
		return SourceValue{}, fmt.Errorf("ban_appeal: count: %w", err)
	}
	v := FloatValue(float64(count))
	v.Labels = map[string]string{"window_secs": fmt.Sprintf("%d", p.WindowSecs)}

	// Attach per-appeal signed action links when a linker is configured and
	// there is something to act on.
	if count > 0 && s.linker != nil {
		pending, perr := s.reader.ListPendingSince(ctx, since, maxLinkedAppeals)
		if perr == nil && len(pending) > 0 {
			links := make([]map[string]string, 0, len(pending))
			for _, a := range pending {
				approve, reject, ok := s.linker.ResolveLinks(a.UUID, a.ClientIP)
				if !ok {
					break // public URL unset → no absolute links at all
				}
				links = append(links, map[string]string{
					"ip":          a.ClientIP,
					"approve_url": approve,
					"reject_url":  reject,
				})
			}
			if len(links) > 0 {
				v.Context = map[string]any{"pending": links}
			}
		}
	}
	return v, nil
}
