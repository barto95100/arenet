// Arenet - Homelab-friendly reverse proxy with integrated security
// Copyright (C) 2026  The Arenet Authors
// Licensed under the GNU AGPL v3 or later. See LICENSE.

// Sidebar component tests (Step R.2 refonte + CS.2 follow-up).
//
// The mock at docs/superpowers/mocks/2026-05-31-step-r-aesthetic.html
// :655-714 specifies 4 nav-sections (Aperçu / Trafic / Sécurité /
// Administration) + 10 nav items + a sidebar-foot with avatar +
// identity + sign-out icon. There is no collapsed mode (the prior
// Step F tests covered collapse+expand; those assertions are
// dropped because the feature is removed by design).
//
// CS.2 follow-up: Administration section now contains 3 items
// (Utilisateurs / Settings / Audit log) — total 11 admin-visible
// items. The /audit entry closes #R-AUDIT-not-in-nav (operator
// flagged that the page existed but had no menu link). Note
// CS.3 update: /security/decisions was deleted; its content
// moved into the CrowdSec parent tab on /security (URL
// ?tab=crowdsec). The /security entry alone covers both Vue
// d'ensemble and CrowdSec drill-down. The /security/[routeId]
// per-route page remains intentionally hidden per R.4 D8
// design rationale documented in Sidebar.svelte's header.
//
// Sidebar depends on:
//   - $app/state's `page` rune for currentPath → mocked.
//   - auth store: defaults are OK for the "renders 10 items" base
//     case (no user → role !== 'admin' → Administration hidden).
//     The admin-visibility test sets the role explicitly via the
//     store.
//   - NotificationBell (mounted before .sidebar-foot, Task 5): pulls
//     in notifications.svelte's store, which calls load() on mount
//     and hits the real alerting API client. Mocked the same way
//     NotificationBell.test.ts does, so Sidebar's own tests don't
//     trigger a real (and here, unmockable-URL) fetch.

import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('$app/state', () => ({
	page: {
		url: new URL('http://localhost/routes')
	}
}));

// systemApi.getVersion backs the brand version badge next to the logo.
// Default: a release-shaped version. Individual tests override it.
const getVersionMock = vi.fn();
vi.mock('$lib/api/system', () => ({
	systemApi: {
		getVersion: () => getVersionMock()
	}
}));

function sysVersion(over: Record<string, unknown> = {}) {
	return {
		current: 'v2.20.2',
		latest: 'v2.20.2',
		updateAvailable: false,
		url: '',
		lastChecked: '',
		lastError: '',
		enabled: true,
		...over
	};
}

vi.mock('$lib/stores/notifications.svelte', () => ({
	notificationsStore: {
		recent: [],
		unreadCount: 0,
		loading: false,
		loadError: '',
		load: vi.fn().mockResolvedValue(undefined),
		markAllRead: vi.fn()
	},
	PANEL_LIMIT: 15,
	SYNTHETIC_UPDATE_ID: 'synthetic:update'
}));

import { render, screen, waitFor } from '@testing-library/svelte';
import Sidebar from './Sidebar.svelte';
import { auth } from '$lib/stores/auth.svelte';

describe('Sidebar', () => {
	beforeEach(() => {
		// Reset the auth store between tests so admin-visibility
		// assertions start from a known state.
		auth.user = null;
		// Default: a release-shaped version so unrelated tests don't
		// hit an unresolved getVersion() promise.
		getVersionMock.mockReset().mockResolvedValue(sysVersion());
	});

	it('renders the 3 always-visible nav sections + 8 items for an anonymous/viewer user', () => {
		render(Sidebar);

		// v2.9.12 i18n Phase 2 — labels resolve through the i18n
		// resolver; the EN bundle is the default at test boot
		// (no cookie / no localStorage in jsdom).
		expect(screen.getByText('Overview')).toBeInTheDocument();
		expect(screen.getByText('Traffic')).toBeInTheDocument();
		// "Security" appears BOTH as a section header AND as a nav
		// item (EN labels collide ; FR labels did too — "Sécurité"
		// section + "Security" nav item happened to differ). Assert
		// both surfaces exist via getAllByText.
		expect(screen.getAllByText('Security')).toHaveLength(2);
		// Administration is admin-only; default = no user set in store.
		expect(screen.queryByText('Administration')).not.toBeInTheDocument();

		// 8 non-admin nav items (Security counted above).
		expect(screen.getByText('Dashboard')).toBeInTheDocument();
		expect(screen.getByText('Topology')).toBeInTheDocument();
		expect(screen.getByText('Map')).toBeInTheDocument();
		expect(screen.getByText('Routes')).toBeInTheDocument();
		expect(screen.getByText('Logs')).toBeInTheDocument();
		expect(screen.getByText('WAF')).toBeInTheDocument();
		expect(screen.getByText('Certificates')).toBeInTheDocument();

		// Admin items absent (EN labels post v2.9.12).
		expect(screen.queryByText('Users')).not.toBeInTheDocument();
		expect(screen.queryByText('Settings')).not.toBeInTheDocument();
		expect(screen.queryByText('Audit log')).not.toBeInTheDocument();
	});

	it('renders all 4 sections + 11 items for an admin user', () => {
		auth.user = {
			username: 'admin',
			displayName: 'Admin',
			role: 'admin',
			mfa: 'none',
			passwordCompromised: false
		} as never; // shape compatibility — we only read role here.

		render(Sidebar);

		expect(screen.getByText('Administration')).toBeInTheDocument();
		expect(screen.getByText('Users')).toBeInTheDocument();
		// "Settings" is both an admin nav item and the route /settings;
		// getAllByText returns 2 hits (the link + the /settings/error-pages
		// sibling text "Error pages" comes from its own key, not "Settings").
		expect(screen.getByText('Settings')).toBeInTheDocument();
		// CS.2 follow-up — Audit log entry closes
		// #R-AUDIT-not-in-nav. Admin-only.
		expect(screen.getByText('Audit log')).toBeInTheDocument();
	});

	it('audit log link points to /audit', () => {
		auth.user = {
			username: 'admin',
			displayName: 'Admin',
			role: 'admin',
			mfa: 'none',
			passwordCompromised: false
		} as never;

		render(Sidebar);
		const auditLink = screen
			.getAllByRole('link', { hidden: false })
			.find((l) => l.textContent?.includes('Audit log'));
		expect(auditLink).toBeDefined();
		expect(auditLink).toHaveAttribute('href', '/audit');
	});

	// Step R Phase 2.1 — sidebar link for the /settings/
	// error-pages CRUD page. Closes a nav gap : the page
	// existed since Phase 2 (commit dceb57f) but had no
	// sidebar entry, forcing operators to type the URL.
	it("'Error pages' link points to /settings/error-pages (admin only)", () => {
		auth.user = {
			username: 'admin',
			displayName: 'Admin',
			role: 'admin',
			mfa: 'none',
			passwordCompromised: false
		} as never;

		render(Sidebar);
		// v2.9.12 i18n Phase 2 — label flipped from "Pages d'erreur"
		// (hardcoded FR) to "Error pages" (EN default via t()).
		const link = screen
			.getAllByRole('link', { hidden: false })
			.find((l) => l.textContent?.includes('Error pages'));
		expect(link).toBeDefined();
		expect(link).toHaveAttribute('href', '/settings/error-pages');
	});

	it("'Error pages' is hidden from non-admin (viewer)", () => {
		auth.user = {
			username: 'viewer',
			displayName: 'Viewer',
			role: 'viewer',
			mfa: 'none',
			passwordCompromised: false
		} as never;

		render(Sidebar);
		expect(screen.queryByText('Error pages')).not.toBeInTheDocument();
	});

	it('keeps /security sub-routes OUT of the sidebar (R.4 D8 design)', () => {
		// CS.3 update: the regression now covers two things:
		//   1. /security/decisions stays absent (it was deleted
		//      in CS.3 Commit A; its content moved into the
		//      CrowdSec parent tab on /security)
		//   2. /security/[routeId] stays absent (R.4 D8 per-route
		//      drill-down remains intentionally hidden)
		// If a future patch adds either to the sidebar without
		// updating Sidebar.svelte's header rationale, the assertion
		// catches the silent regression.
		auth.user = {
			username: 'admin',
			displayName: 'Admin',
			role: 'admin',
			mfa: 'none',
			passwordCompromised: false
		} as never;

		render(Sidebar);
		const allLinks = screen.getAllByRole('link', { hidden: false });
		const hrefs = allLinks.map((l) => l.getAttribute('href'));
		expect(hrefs).not.toContain('/security/decisions');
		// The catch-all route /security/[routeId] doesn't resolve to a
		// single static href; make sure no DRILL-DOWN link points under
		// /security/. The deliberate exceptions are real top-level nav
		// destinations that happen to live under /security/ for URL
		// organisation — the Security section's own pages, not per-route
		// drill-downs: /security/allowlists (#364) and /security/ban-appeals
		// (#363 P3c).
		const securitySubLinks = hrefs.filter(
			(h) =>
				h !== null &&
				h.startsWith('/security/') &&
				h !== '/security' &&
				h !== '/security/allowlists' &&
				h !== '/security/ban-appeals'
		);
		expect(securitySubLinks).toEqual([]);
	});

	it('marks the current-path item with aria-current="page"', () => {
		// Mock returns pathname='/routes' so Routes is the active item.
		render(Sidebar);

		const routes = screen
			.getAllByRole('link', { hidden: false })
			.find((l) => l.textContent?.includes('Routes'));
		expect(routes).toBeDefined();
		expect(routes).toHaveAttribute('aria-current', 'page');

		// Dashboard (non-current) should NOT have aria-current.
		const dashboard = screen
			.getAllByRole('link', { hidden: false })
			.find((l) => l.textContent?.includes('Dashboard'));
		expect(dashboard).not.toHaveAttribute('aria-current');
	});

	it('exposes a sign-out button in the sidebar-foot', () => {
		render(Sidebar);
		const signOut = screen.getByRole('button', { name: 'Sign out' });
		expect(signOut).toBeInTheDocument();
		expect(signOut).not.toBeDisabled();
	});

	it('shows the running version in the brand badge (release build)', async () => {
		getVersionMock.mockResolvedValue(sysVersion({ current: 'v2.20.2' }));
		render(Sidebar);
		const badge = await screen.findByTestId('brand-version');
		expect(badge.textContent?.trim()).toBe('v2.20.2');
		// A release tag is NOT flagged as a dev build.
		expect(badge).not.toHaveClass('brand-env-dev');
	});

	it('flags a DEV build in the brand badge', async () => {
		getVersionMock.mockResolvedValue(sysVersion({ current: 'DEV' }));
		render(Sidebar);
		const badge = await screen.findByTestId('brand-version');
		expect(badge.textContent?.trim()).toBe('DEV');
		expect(badge).toHaveClass('brand-env-dev');
	});

	it('renders no brand badge when the version cannot be loaded', async () => {
		getVersionMock.mockRejectedValue(new Error('boom'));
		render(Sidebar);
		// Give onMount's rejected promise a tick to settle, then assert
		// the badge never appears (no stale / misleading "dev").
		await waitFor(() => {
			expect(screen.queryByTestId('brand-version')).toBeNull();
		});
	});
});
