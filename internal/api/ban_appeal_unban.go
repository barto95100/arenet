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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/barto95100/arenet/internal/audit"
	"github.com/barto95100/arenet/internal/storage"
)

// UnbanIP lifts every active CrowdSec decision covering ip, by re-resolving
// them against LAPI (NOT the local mirror, which can lag and lacks the
// integer id). It backs the #363 ban-appeal approve action (P3b) via the
// banappeal.Unbanner seam. The caller supplies ONLY a server-stored IP —
// never a client-supplied value (anti-IDOR).
//
//  1. GET /v1/decisions?ip=<ip>&contains=true with the bouncer key — contains
//     makes LAPI also return the range (CIDR) decisions covering the IP, so a
//     scope=range ban is lifted too (#363 Q6).
//  2. DELETE /v1/decisions/:id for each returned id, via the watcher JWT
//     (deletes are machine-only). Best-effort per id; the count of removed
//     decisions is returned.
//
// Every id comes from LAPI's own response and is rebuilt from a parsed
// uint64, so nothing a requester sent can reach the LAPI path.
func (h *Handler) UnbanIP(ctx context.Context, ip string) (int, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return 0, errors.New("ban-appeal unban: empty ip")
	}
	cfg, err := h.store.GetCrowdSecConfig(ctx)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return 0, fmt.Errorf("ban-appeal unban: load crowdsec config: %w", err)
	}
	if errors.Is(err, storage.ErrNotFound) || strings.TrimSpace(cfg.APIKey) == "" {
		return 0, errors.New("ban-appeal unban: crowdsec bouncer not configured")
	}

	ids, err := h.activeDecisionIDsForIP(ctx, cfg, ip)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}

	creds, credsErr := h.store.GetWatcherCredentials(ctx)
	if credsErr != nil && !errors.Is(credsErr, storage.ErrNotFound) {
		return 0, fmt.Errorf("ban-appeal unban: load watcher credentials: %w", credsErr)
	}
	if errors.Is(credsErr, storage.ErrNotFound) || !storage.WatcherCredentialsConfigured(creds) {
		return 0, errors.New("ban-appeal unban: security automation (machine credentials) not configured")
	}

	timeout := h.crowdSecLAPITimeout(ctx)
	deleted := 0
	for _, id := range ids {
		n, derr := h.deleteDecisionOnLAPI(ctx, creds, timeout, id)
		if derr != nil {
			// Best-effort: one failing id must not strand the others.
			h.logger.Warn("ban-appeal unban: delete decision failed", "id", id, "ip", ip, "err", derr)
			continue
		}
		deleted += n
	}
	// Auditing is the caller's responsibility (it owns the action context):
	// the signed-link resolve handler records action/appeal/fingerprint; the
	// P3c admin endpoint records the real session actor. UnbanIP is a pure
	// capability.
	return deleted, nil
}

// activeDecisionIDsForIP queries LAPI for active decisions covering ip
// (contains=true) using the bouncer key, returning their integer ids.
func (h *Handler) activeDecisionIDsForIP(ctx context.Context, cfg storage.CrowdSecConfig, ip string) ([]uint64, error) {
	qs := url.Values{}
	qs.Set("ip", ip)
	qs.Set("contains", "true")
	probeURL := strings.TrimRight(cfg.LAPIURL, "/") + "/v1/decisions?" + qs.Encode()

	// Bound the list call (Q3): a slow/hung LAPI must not stall the operator's
	// browser. Same timeout contract as the delete calls.
	ctx, cancel := context.WithTimeout(ctx, h.crowdSecLAPITimeout(ctx))
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return nil, fmt.Errorf("ban-appeal unban: build request: %w", err)
	}
	req.Header.Set("X-Api-Key", cfg.APIKey)
	req.Header.Set("User-Agent", "arenet/ban-appeal-unban")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ban-appeal unban: list decisions: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK:
		// parse below
	case http.StatusNoContent:
		return nil, nil // no active decisions
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, errors.New("ban-appeal unban: LAPI rejected the bouncer key")
	default:
		return nil, fmt.Errorf("ban-appeal unban: LAPI list returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("ban-appeal unban: read LAPI response: %w", err)
	}
	var raw []rawDecision
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("ban-appeal unban: decode LAPI response: %w", err)
	}
	ids := make([]uint64, 0, len(raw))
	for _, d := range raw {
		if d.ID > 0 {
			ids = append(ids, uint64(d.ID))
		}
	}
	return ids, nil
}

// unbanIPAdapter satisfies banappeal.Unbanner over *Handler so the data-plane
// resolve handler (a Caddy module) can trigger the LAPI unban via a seam,
// without importing internal/api. Installed by cmd/arenet.
type unbanIPAdapter struct{ h *Handler }

func (a unbanIPAdapter) UnbanIP(ctx context.Context, ip string) (int, error) {
	if a.h == nil {
		return 0, errors.New("ban-appeal unban: handler not wired")
	}
	return a.h.UnbanIP(ctx, ip)
}

// BanAppealUnbanner returns the Unbanner adapter for this handler, for
// cmd/arenet to install via banappeal.SetGlobalUnbanner. Typed as `any` so
// internal/api takes no import of internal/banappeal (the seam interface is
// structural).
func (h *Handler) BanAppealUnbanner() any { return unbanIPAdapter{h: h} }

// RecordBanAppealResolveAudit writes the audit record for a signed-link
// appeal decision (#363 P3b Q2): the action, appeal id, target IP, a token
// FINGERPRINT (never the clear token), and the unban result. The store
// stamps the timestamp; the actor is the synthetic "ban-appeal-signed-link".
// cmd/arenet bridges banappeal's AuditSink seam to this.
func (h *Handler) RecordBanAppealResolveAudit(ctx context.Context, action, appealUUID, targetIP, tokenFP string, deleted int, unbanErr string) {
	h.appendAuditBackground(ctx, "ban-appeal-signed-link", audit.Event{
		Action:     audit.ActionBanAppealResolved,
		TargetType: "ban_appeal",
		TargetID:   appealUUID,
		AfterJSON: mustMarshalForAudit(map[string]any{
			"action":           action,
			"appealUUID":       appealUUID,
			"targetIP":         targetIP,
			"tokenFingerprint": tokenFP,
			"decisionsDeleted": deleted,
			"unbanError":       unbanErr,
			"via":              "signed-link",
		}),
	})
}
