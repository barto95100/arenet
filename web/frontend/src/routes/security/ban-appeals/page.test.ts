// Arenet - Homelab-friendly reverse proxy with integrated security
// Copyright (C) 2026  The Arenet Authors
// Licensed under the GNU AGPL v3 or later. See LICENSE.

// #403 P3 — /security/ban-appeals "Custom form" section tests.
//
// Guards the operator-facing contracts of the template editor (TDD
// RED-first). CodeMirror internals are exercised by HtmlEditor.test.ts;
// here HtmlEditor is a BLACK BOX — assertions read .cm-content (the
// rendered doc) or the parent-side reactions (missing-placeholder list,
// Save-disabled, preview call args). The appeals-list half of the page is
// untouched by this change.

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte';
import enBundle from '$lib/i18n/locales/en.json';
import frBundle from '$lib/i18n/locales/fr.json';

const { api, toastMock } = vi.hoisted(() => ({
	api: {
		listBanAppeals: vi.fn(),
		resolveBanAppeal: vi.fn(),
		rotateBanAppealKey: vi.fn(),
		getBanAppealTemplate: vi.fn(),
		putBanAppealTemplate: vi.fn(),
		previewBanAppealTemplate: vi.fn(),
		previewBanAppealConfirm: vi.fn()
	},
	toastMock: { pushToast: vi.fn() }
}));

// Keep the real constants + missingRequiredPlaceholders (the code under
// test for guards 3/5/11); swap only the network-facing functions.
vi.mock('$lib/api/banAppeals', async () => {
	const real = await vi.importActual<typeof import('$lib/api/banAppeals')>('$lib/api/banAppeals');
	return { ...real, ...api };
});
vi.mock('$lib/stores/toast', () => toastMock);

import Page from './+page.svelte';

// A complete, valid custom template: method="post" + the 3 required
// placeholders. Does NOT contain the {arenet.request.host} token (used by
// the variables-insert guard).
const VALID_TPL =
	'<form method="post" action="{arenet.ban-appeal.action_url}">' +
	'<p>{arenet.ban-appeal.captcha_question}</p>' +
	'<input type="hidden" name="t" value="{arenet.ban-appeal.captcha_token}">' +
	'<textarea name="message"></textarea><button>Send</button></form>';

beforeEach(() => {
	for (const fn of Object.values(api)) fn.mockReset();
	toastMock.pushToast.mockReset();
	api.listBanAppeals.mockResolvedValue([]);
	api.previewBanAppealTemplate.mockResolvedValue('<h1>preview</h1>');
	api.previewBanAppealConfirm.mockResolvedValue('<h1>Appeal received</h1>');
	api.getBanAppealTemplate.mockResolvedValue({ formHtml: '', confirmHtml: '', successMessage: '', language: 'en', isDefault: true });
	api.putBanAppealTemplate.mockResolvedValue({ formHtml: '', confirmHtml: '', successMessage: '', language: 'en', isDefault: true });
});

async function openTemplateTab() {
	render(Page);
	await waitFor(() => expect(api.listBanAppeals).toHaveBeenCalled());
	await fireEvent.click(screen.getByRole('tab', { name: /Custom form/ }));
	await waitFor(() => expect(api.getBanAppealTemplate).toHaveBeenCalled());
}

describe('/security/ban-appeals — custom form editor', () => {
	// G1 — a fresh/reset store (isDefault:true) labels the built-in state.
	it('G_empty_shows_builtin_state', async () => {
		api.getBanAppealTemplate.mockResolvedValue({ formHtml: '', successMessage: '', isDefault: true });
		await openTemplateTab();
		await waitFor(() => expect(screen.getByText('Built-in')).toBeInTheDocument());
	});

	// G2 — a stored custom template pre-fills the CodeMirror editor.
	it('G_load_populates_editor', async () => {
		api.getBanAppealTemplate.mockResolvedValue({ formHtml: VALID_TPL, successMessage: 'hi', isDefault: false });
		const { container } = render(Page);
		await waitFor(() => expect(api.listBanAppeals).toHaveBeenCalled());
		await fireEvent.click(screen.getByRole('tab', { name: /Custom form/ }));
		await waitFor(() => expect(api.getBanAppealTemplate).toHaveBeenCalled());
		await waitFor(() => {
			expect(container.querySelector('.cm-content')?.textContent).toContain(
				'{arenet.ban-appeal.captcha_token}'
			);
		});
	});

	// G3 — an edit flows editor→parent (bind:value): inserting the missing
	// required token clears it from the missing-placeholder list.
	it('G_edit_updates_buffer', async () => {
		const missingActionUrl = VALID_TPL.replace('{arenet.ban-appeal.action_url}', '/static');
		api.getBanAppealTemplate.mockResolvedValue({
			formHtml: missingActionUrl,
			successMessage: '',
			isDefault: false
		});
		await openTemplateTab();
		await waitFor(() =>
			expect(
				screen.getByText('{arenet.ban-appeal.action_url}', { selector: 'li code' })
			).toBeInTheDocument()
		);
		await fireEvent.click(screen.getByRole('button', { name: /action_url/ }));
		await waitFor(() => {
			expect(
				screen.queryByText('{arenet.ban-appeal.action_url}', { selector: 'li code' })
			).toBeNull();
		});
	});

	// G4 — clicking a Variables entry inserts THAT token into the editor doc.
	it('G_variables_panel_inserts', async () => {
		api.getBanAppealTemplate.mockResolvedValue({ formHtml: VALID_TPL, successMessage: '', isDefault: false });
		const { container } = render(Page);
		await waitFor(() => expect(api.listBanAppeals).toHaveBeenCalled());
		await fireEvent.click(screen.getByRole('tab', { name: /Custom form/ }));
		await waitFor(() => expect(container.querySelector('.cm-content')).not.toBeNull());
		// VALID_TPL has no host token yet.
		expect(container.querySelector('.cm-content')?.textContent).not.toContain('{arenet.request.host}');
		await fireEvent.click(screen.getByRole('button', { name: /arenet\.request\.host/ }));
		await waitFor(() => {
			expect(container.querySelector('.cm-content')?.textContent).toContain('{arenet.request.host}');
		});
	});

	// G5 — a buffer missing a required placeholder greys Save + lists it.
	it('G_missing_placeholder_disables_save', async () => {
		const missing = VALID_TPL.replace('{arenet.ban-appeal.captcha_token}', 'XXX');
		api.getBanAppealTemplate.mockResolvedValue({ formHtml: missing, successMessage: '', isDefault: false });
		await openTemplateTab();
		await waitFor(() => {
			expect(screen.getByRole('button', { name: /Save template/ })).toBeDisabled();
		});
		expect(
			screen.getByText('{arenet.ban-appeal.captcha_token}', { selector: 'li code' })
		).toBeInTheDocument();
	});

	// G6 — confirming the reset PUTs an empty formHtml, preserving the
	// confirmation template + success message (full-upsert, reset isolation).
	it('G_reset_to_builtin_puts_empty', async () => {
		api.getBanAppealTemplate.mockResolvedValue({ formHtml: VALID_TPL, confirmHtml: '<p>C</p>', successMessage: 'x', isDefault: false });
		api.putBanAppealTemplate.mockResolvedValue({ formHtml: '', confirmHtml: '<p>C</p>', successMessage: 'x', isDefault: true });
		await openTemplateTab();
		await fireEvent.click(screen.getByRole('button', { name: /Revert to built-in/ }));
		// resetButton + resetConfirmButton share the label; the modal's is last.
		const confirmBtn = screen.getAllByRole('button', { name: /Revert to built-in/ }).pop();
		await fireEvent.click(confirmBtn!);
		// Form reset: formHtml="", but confirmHtml and successMessage preserved.
		await waitFor(() => expect(api.putBanAppealTemplate).toHaveBeenCalledWith('', '<p>C</p>', 'x', 'en'));
	});

	// G6b — editing the confirmation pane previews via the confirm endpoint,
	// and reverting it PUTs confirmHtml="" while keeping the form intact
	// (D-C10, two panes / one PUT).
	it('G_confirm_pane_previews_and_reset_isolates_form', async () => {
		api.getBanAppealTemplate.mockResolvedValue({
			formHtml: VALID_TPL,
			confirmHtml: '<html><body>Merci</body></html>',
			successMessage: 'x',
			isDefault: false
		});
		await openTemplateTab();
		// Switch to the confirmation sub-tab.
		await fireEvent.click(screen.getByRole('tab', { name: /Confirmation page/ }));
		// The confirmation preview goes through the confirm endpoint, not the form one.
		await waitFor(() => expect(api.previewBanAppealConfirm).toHaveBeenCalled());
		// Revert the confirmation.
		await fireEvent.click(screen.getByRole('button', { name: /Revert to built-in/ }));
		const confirmBtn = screen.getAllByRole('button', { name: /Revert to built-in/ }).pop();
		await fireEvent.click(confirmBtn!);
		// confirmHtml reset to "", but the form template is preserved.
		await waitFor(() => expect(api.putBanAppealTemplate).toHaveBeenCalledWith(VALID_TPL, '', 'x', 'en'));
	});

	// G7 — the preview always goes through the server (sanitize parity):
	// the current buffer is handed to the server render endpoint, never
	// rendered client-side. (An initial built-in preview may fire while the
	// editor mounts; what matters is the buffer reaching the server.)
	it('G_preview_calls_server', async () => {
		api.getBanAppealTemplate.mockResolvedValue({ formHtml: VALID_TPL, successMessage: '', isDefault: false });
		await openTemplateTab();
		await waitFor(() => {
			const sawBuffer = api.previewBanAppealTemplate.mock.calls.some((c) =>
				String(c[0]).includes('{arenet.ban-appeal.captcha_token}')
			);
			expect(sawBuffer).toBe(true);
		});
	});

	// G8 — the preview iframe is fully sandboxed (no scripts ever).
	it('G_preview_iframe_sandbox_no_scripts', async () => {
		api.getBanAppealTemplate.mockResolvedValue({ formHtml: VALID_TPL, successMessage: '', isDefault: false });
		await openTemplateTab();
		const frame = (await waitFor(() => {
			const el = document.querySelector('iframe.preview-frame');
			expect(el).not.toBeNull();
			return el;
		})) as HTMLIFrameElement;
		expect(frame.getAttribute('sandbox')).toBe('');
		expect(frame.getAttribute('sandbox') ?? '').not.toContain('allow-scripts');
	});

	// G8b — the preview column is pinned (sticky) and the iframe is bounded to
	// one viewport, so it stays on screen while the operator scrolls a long
	// buffer instead of being a tiny fixed box that scrolls away (#403 follow-up,
	// mirrors settings/error-pages). Structural tripwire: jsdom cannot render
	// `position: sticky`, so this guards the contract classes — a revert to the
	// ad-hoc fixed-height / non-sticky preview reddens it.
	it('G_preview_pane_sticky_viewport_sized', async () => {
		api.getBanAppealTemplate.mockResolvedValue({ formHtml: VALID_TPL, successMessage: '', isDefault: false });
		await openTemplateTab();
		const frame = (await waitFor(() => {
			const el = document.querySelector('iframe.preview-frame');
			expect(el).not.toBeNull();
			return el;
		})) as HTMLIFrameElement;
		// The pane that holds the preview is sticky and starts (not stretches).
		const pane = frame.closest('.preview-pane');
		expect(pane).not.toBeNull();
		expect(pane!.className).toContain('lg:sticky');
		expect(pane!.className).toContain('lg:self-start');
		// The iframe is bounded to one viewport, not pinned to a tiny fixed box.
		expect(frame.className).toContain('lg:h-[calc(100vh-var(--tb-height)-96px)]');
		expect(frame.getAttribute('style') ?? '').not.toContain('min-height: 360px');
	});

	// G9 — a failed preview shows an inline error, never a blank iframe.
	it('G_preview_error_shown_not_hidden', async () => {
		api.getBanAppealTemplate.mockResolvedValue({ formHtml: VALID_TPL, successMessage: '', isDefault: false });
		api.previewBanAppealTemplate.mockRejectedValue(new Error('server down'));
		await openTemplateTab();
		await waitFor(() => expect(document.querySelector('.preview-error')).not.toBeNull());
		expect(document.querySelector('iframe.preview-frame')).toBeNull();
	});

	// G10 — the reset button opens a confirm modal; it does NOT PUT directly.
	it('G_reset_requires_modal_confirmation', async () => {
		api.getBanAppealTemplate.mockResolvedValue({ formHtml: VALID_TPL, successMessage: '', isDefault: false });
		await openTemplateTab();
		await fireEvent.click(screen.getByRole('button', { name: /Revert to built-in/ }));
		await screen.findByText(/Revert to the built-in form\?/);
		expect(api.putBanAppealTemplate).not.toHaveBeenCalled();
	});

	// G11 — the client required-placeholder set is pinned to the Go set.
	it('G_required_placeholder_set_pinned', async () => {
		const { BAN_APPEAL_REQUIRED_PLACEHOLDERS } = await vi.importActual<
			typeof import('$lib/api/banAppeals')
		>('$lib/api/banAppeals');
		expect([...BAN_APPEAL_REQUIRED_PLACEHOLDERS]).toEqual([
			'{arenet.ban-appeal.captcha_token}',
			'{arenet.ban-appeal.captcha_question}',
			'{arenet.ban-appeal.action_url}'
		]);
	});

	// G12 — a server-side 400 on save surfaces an actionable toast (no
	// silent swallow). Preview is permissive, Save is strict.
	it('G_save_strict_surfaces_400', async () => {
		api.getBanAppealTemplate.mockResolvedValue({ formHtml: VALID_TPL, successMessage: '', isDefault: false });
		api.putBanAppealTemplate.mockRejectedValue(new Error('formHtml exceeds the maximum size'));
		await openTemplateTab();
		const save = await screen.findByRole('button', { name: /Save template/ });
		await waitFor(() => expect(save).not.toBeDisabled());
		await fireEvent.click(save);
		await waitFor(() => {
			expect(toastMock.pushToast).toHaveBeenCalledWith(
				expect.stringContaining('maximum size'),
				'danger'
			);
		});
	});

	// G13 — the new banAppeals.template.* namespace exists in EN AND FR
	// (spot parity; the exhaustive guard is lib/i18n/index.test.ts).
	it('G_i18n_parity_template_keys', () => {
		const en = (enBundle as { banAppeals: { template: Record<string, string> } }).banAppeals.template;
		const fr = (frBundle as { banAppeals: { template: Record<string, string> } }).banAppeals.template;
		expect(Object.keys(en).sort()).toEqual(Object.keys(fr).sort());
		expect(Object.keys(en).length).toBeGreaterThan(0);
	});

	// G14 — the built-in-pages language "Apply" button (#422) is disabled while
	// the <select> still matches the persisted language, enables on a real
	// change, and persists the chosen language on click. Guards the cosmetic
	// fix: the button was an undefined-token string that rendered as plain text
	// and was never gated on the language actually changing.
	it('G_language_apply_disabled_until_changed', async () => {
		await openTemplateTab();
		const apply = await screen.findByRole('button', { name: /Apply language/ });
		// Loaded language is 'en' and the select still shows 'en' → no change.
		expect(apply).toBeDisabled();

		const select = screen.getByRole('combobox', { name: /Built-in pages language/ });
		await fireEvent.change(select, { target: { value: 'fr' } });
		await waitFor(() => expect(apply).not.toBeDisabled());

		await fireEvent.click(apply);
		await waitFor(() =>
			expect(api.putBanAppealTemplate).toHaveBeenCalledWith('', '', '', 'fr')
		);
	});
});
