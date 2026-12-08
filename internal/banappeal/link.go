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
	"strconv"
	"time"
)

const (
	// MountPathResolve is the single exact path serving the signed
	// approve/reject action (#363 P3b). Under the reserved /_arenet/ space.
	MountPathResolve = "/_arenet/ban-appeal/resolve"

	// historyUIPath is the SvelteKit route of the Ban Appeals history UI
	// (#363 P3c, Security → Ban Appeals). NOT under /_arenet/ — it is an
	// authenticated admin-plane page, reached by the operator, never a banned
	// client. HistoryURL concatenates it onto the public origin (#405).
	historyUIPath = "/security/ban-appeals"

	// ActionApprove / ActionReject are the signed-token action claim values.
	ActionApprove = "approve"
	ActionReject  = "reject"

	// resolveTokenTTL is how long a signed resolve link stays valid (D2: 7d).
	resolveTokenTTL = 7 * 24 * time.Hour

	// Token claim keys.
	claimAppealUUID = "appeal_uuid"
	claimAction     = "action"
	claimTargetIP   = "target_ip"
	claimIssuedAt   = "iat"
)

// LinkBuilder mints absolute, signed approve/reject links for an appeal,
// concatenating the operator's public origin with the resolve path. It is
// the ONLY place that owns the path; the public URL is an origin with no
// path opinion (#363 P3b decision A). nil publicURL (knob unset or malformed
// at boot) → ok=false and no links, so callers degrade to the history UI.
type LinkBuilder struct {
	store     *Store
	publicURL string // normalized origin, "" when unset
}

// NewLinkBuilder constructs a builder. publicURL must already be normalized
// (config.NormalizePublicURL); pass "" to disable absolute links.
func NewLinkBuilder(store *Store, publicURL string) *LinkBuilder {
	return &LinkBuilder{store: store, publicURL: publicURL}
}

// ResolveLinks returns the absolute signed approve and reject URLs for an
// appeal. ok=false when the public URL is unset or signing is unavailable —
// callers then omit email links (no absolute URL can be formed). The two
// tokens differ only in their action claim, binding the target IP so the
// resolve handler never trusts a request value.
func (b *LinkBuilder) ResolveLinks(appealUUID, targetIP string) (approve, reject string, ok bool) {
	if b == nil || b.store == nil || b.publicURL == "" {
		return "", "", false
	}
	approve, err := b.signedLink(appealUUID, targetIP, ActionApprove)
	if err != nil {
		return "", "", false
	}
	reject, err = b.signedLink(appealUUID, targetIP, ActionReject)
	if err != nil {
		return "", "", false
	}
	return approve, reject, true
}

// HistoryURL returns the absolute URL of the Ban Appeals history UI
// (Security → Ban Appeals), concatenating the operator's public origin with
// the UI path (#405). ok=false when the public URL is unset — callers then
// render an empty history link, the same degrade contract as ResolveLinks.
// Unlike ResolveLinks it signs nothing, so a nil store is irrelevant here;
// only the public origin gates it.
func (b *LinkBuilder) HistoryURL() (history string, ok bool) {
	if b == nil || b.publicURL == "" {
		return "", false
	}
	return b.publicURL + historyUIPath, true
}

func (b *LinkBuilder) signedLink(appealUUID, targetIP, action string) (string, error) {
	token, err := b.store.Sign(map[string]string{
		claimAppealUUID: appealUUID,
		claimAction:     action,
		claimTargetIP:   targetIP,
		claimIssuedAt:   strconv.FormatInt(nowFunc().Unix(), 10),
	}, resolveTokenTTL)
	if err != nil {
		return "", err
	}
	return b.publicURL + MountPathResolve + "?token=" + url.QueryEscape(token), nil
}
