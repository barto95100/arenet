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
import type { PlaceholderDef } from './error-templates';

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

// --- #403 P3 — custom ban-appeal form template -----------------------------
//
// Wire mirror of internal/api/ban_appeal_template.go (camelCase JSON tags):
//   - GET  /api/v1/security/ban-appeals/template          (viewer)
//   - PUT  /api/v1/security/ban-appeals/template          (admin)
//   - POST /api/v1/security/ban-appeals/template/preview  (viewer)
//
// All three speak the JSON envelope (writeJSON), so the shared request()
// helper applies — unlike error-templates' text/html preview.

/**
 * GET / PUT wire shape. `isDefault` is SERVER-derived (formHtml == "") and
 * never stored — the editor reads it to label the built-in starting state
 * rather than track a flag that could drift (D-P3 / P2 banAppealTemplateResponse).
 */
export interface BanAppealTemplateConfig {
	formHtml: string;
	/** The confirmation-page template shown after a successful submission.
	 * Empty → the built-in confirmPage (#403 follow-up). */
	confirmHtml: string;
	successMessage: string;
	/** Language of the BUILT-IN pages and the localized inline error note
	 * (#422): '' or 'en' → English (default), 'fr' → French. Has no effect on a
	 * custom form/confirmation template, whose wording the operator owns. */
	language: BanAppealLanguage;
	isDefault: boolean;
}

/** Accepted built-in-pages languages (#422); '' is treated as 'en'. */
export type BanAppealLanguage = '' | 'en' | 'fr';

/**
 * The required placeholders a NON-empty custom template must carry, else
 * the public form cannot mint a CAPTCHA and every appellant is rejected.
 *
 * SINGLE CLIENT SOURCE OF TRUTH — the inline "missing placeholder" feedback
 * and the Save-disabled gate read exactly this set. It mirrors the Go
 * `banappeal.requiredPlaceholders` (internal/banappeal/template.go:47). The
 * PUT endpoint's ValidateTemplateHTML is the REAL gate (client = UX only);
 * G_required_placeholder_set_pinned pins these literals so a silent drift
 * from the Go set rings a bell on the TS side (the Go P1 guard
 * G_no_captcha_placeholder_breaks_save pins the same set on its side —
 * cross-boundary coverage, neither can see the other).
 */
export const BAN_APPEAL_REQUIRED_PLACEHOLDERS = [
	'{arenet.ban-appeal.captcha_token}',
	'{arenet.ban-appeal.captcha_question}',
	'{arenet.ban-appeal.action_url}'
] as const;

/**
 * The fixed set of 9 placeholders the Variables panel offers for
 * click-to-insert. Two are optional feedback tokens, empty on the first
 * display: `{arenet.ban-appeal.error_message}` (#413) resolves to a short inline
 * failure note on a reject, and `{arenet.ban-appeal.message_value}` (#420)
 * resolves to the visitor's own message echoed back on a reject so their text is
 * not lost — place it inside the `<textarea>`. Mirror of
 * internal/banappeal/template.go Placeholder*.
 */
export const BAN_APPEAL_PLACEHOLDERS: PlaceholderDef[] = [
	{ token: '{arenet.ban-appeal.captcha_token}', label: 'CAPTCHA token — hidden input value (required)', example: '' },
	{ token: '{arenet.ban-appeal.captcha_question}', label: 'CAPTCHA question to display (required)', example: '3 + 4' },
	{ token: '{arenet.ban-appeal.action_url}', label: 'Form action URL (required)', example: '/_arenet/ban-appeal' },
	{ token: '{arenet.ban-appeal.message_maxlen}', label: 'Max length of the appeal message', example: '500' },
	{ token: '{arenet.ban-appeal.error_message}', label: 'Inline error on a failed CAPTCHA (empty on first display)', example: 'The verification answer was incorrect. Please try again.' },
	{ token: '{arenet.ban-appeal.message_value}', label: "Visitor's message, echoed into the <textarea> on a reject (empty on first display)", example: 'I was blocked by mistake.' },
	{ token: '{arenet.ban-appeal.success_message}', label: 'Confirmation message after submit', example: '' },
	{ token: '{arenet.request.host}', label: 'Requested host (HTML-safe)', example: 'example.com' },
	{ token: '{arenet.request.path}', label: 'Requested path (HTML-safe)', example: '/' }
];

/**
 * The placeholders offered for the CONFIRMATION-page template (#403
 * follow-up). Only these resolve at post-submission render time — the
 * CAPTCHA/action tokens are meaningless there. None is required (an empty
 * confirmation template falls back to the built-in page). Mirror of the Go
 * renderConfirm substitution set (internal/banappeal/template.go).
 */
export const BAN_APPEAL_CONFIRM_PLACEHOLDERS: PlaceholderDef[] = [
	{ token: '{arenet.ban-appeal.success_message}', label: 'Operator success message (HTML-safe)', example: '' },
	{ token: '{arenet.request.host}', label: 'Requested host (HTML-safe)', example: 'example.com' },
	{ token: '{arenet.request.path}', label: 'Requested path (HTML-safe)', example: '/' }
];

/** GET the current custom template. */
export async function getBanAppealTemplate(): Promise<BanAppealTemplateConfig> {
	return request<BanAppealTemplateConfig>('GET', '/security/ban-appeals/template');
}

/**
 * PUT a new template. A whitespace-only / empty `formHtml` resets to the
 * built-in (the server trims then treats "" as reset). Echoes the stored
 * state (with server-derived isDefault).
 */
export async function putBanAppealTemplate(
	formHtml: string,
	confirmHtml: string,
	successMessage: string,
	language: BanAppealLanguage
): Promise<BanAppealTemplateConfig> {
	return request<BanAppealTemplateConfig>('PUT', '/security/ban-appeals/template', {
		formHtml,
		confirmHtml,
		successMessage,
		language
	});
}

/**
 * POST a candidate FORM template for server-side rendering (sanitize parity,
 * non-bypassable). Returns the HTML a visitor would receive, with sample
 * CAPTCHA values. Permissive: no validation, no persistence (Save is the
 * strict gate). Empty body previews the built-in form.
 */
export async function previewBanAppealTemplate(
	formHtml: string,
	successMessage: string
): Promise<string> {
	const res = await request<{ html: string }>(
		'POST',
		'/security/ban-appeals/template/preview',
		{ formHtml, successMessage, target: 'form' }
	);
	return res.html;
}

/**
 * POST a candidate CONFIRMATION template for server-side rendering (same
 * sanitize path as the live confirmation page). Empty body previews the
 * built-in confirmPage with the given success message (#403 follow-up).
 */
export async function previewBanAppealConfirm(
	confirmHtml: string,
	successMessage: string
): Promise<string> {
	const res = await request<{ html: string }>(
		'POST',
		'/security/ban-appeals/template/preview',
		{ confirmHtml, successMessage, target: 'confirm' }
	);
	return res.html;
}

/**
 * The required placeholders missing from a NON-empty buffer. An empty
 * buffer returns [] (a valid reset to the built-in). Drives the inline
 * "Save disabled + missing list" UX only — the server re-validates on PUT.
 */
export function missingRequiredPlaceholders(formHtml: string): string[] {
	if (formHtml.trim() === '') return [];
	return BAN_APPEAL_REQUIRED_PLACEHOLDERS.filter((ph) => !formHtml.includes(ph));
}
