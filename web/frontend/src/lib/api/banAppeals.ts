// Arenet - Homelab-friendly reverse proxy with integrated security
// Copyright (C) 2026  The Arenet Authors
// Licensed under the GNU AGPL v3 or later. See LICENSE.

// #363 P3c — typed wrappers for the Ban Appeals admin endpoints.
//   - GET  /api/v1/security/ban-appeals                  (admin)
//   - POST /api/v1/security/ban-appeals/{uuid}/resolve   (admin)
//   - POST /api/v1/security/ban-appeals/rotate-key       (admin)
//
// Backend mirror: internal/api/ban_appeals_handlers.go (wire shape pinned by
// TestBanAppeals_ListWire / _RotateKeyWire).

import { request } from './client';

export type BanAppealStatus = 'pending' | 'approved' | 'rejected';

/**
 * Wire shape of a ban appeal. `message` is operator-authored free text and
 * MUST be rendered text-only (never as HTML / never with {@html}).
 */
export interface BanAppeal {
	uuid: string;
	createdAt: string;
	clientIp: string;
	scenario: string;
	message: string;
	status: BanAppealStatus;
	resolvedAt: string | null;
	resolvedBy: string;
}

/** List ban appeals, optionally filtered by status. Most-recent first. */
export async function listBanAppeals(status?: BanAppealStatus): Promise<BanAppeal[]> {
	const qs = status ? `?status=${encodeURIComponent(status)}` : '';
	const res = await request<{ appeals: BanAppeal[] | null }>('GET', `/security/ban-appeals${qs}`);
	return res.appeals ?? [];
}

/** Result of a resolve call: the updated appeal + how many LAPI decisions were removed. */
export interface ResolveResult {
	appeal: BanAppeal;
	decisionsDeleted: number;
	unbanError?: string;
}

/**
 * Approve or reject an appeal. Approve lifts the appellant IP's active
 * CrowdSec decisions via LAPI. Throws on 409 (already handled) or 503
 * (approved but the unban did not complete — retryable).
 */
export async function resolveBanAppeal(uuid: string, action: 'approve' | 'reject'): Promise<ResolveResult> {
	return request<ResolveResult>('POST', `/security/ban-appeals/${encodeURIComponent(uuid)}/resolve`, { action });
}

/** Rotate the signing key. Invalidates ALL pending signed links. */
export async function rotateBanAppealKey(): Promise<{ ok: boolean; pendingInvalidated: number }> {
	return request<{ ok: boolean; pendingInvalidated: number }>('POST', '/security/ban-appeals/rotate-key', {});
}
