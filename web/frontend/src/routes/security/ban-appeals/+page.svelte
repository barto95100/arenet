<!--
  Arenet - Homelab-friendly reverse proxy with integrated security
  Copyright (C) 2026  The Arenet Authors
  Licensed under the GNU AGPL v3 or later. See LICENSE.

  #363 P3c — Ban Appeals history. Lists self-serve ban-appeal submissions,
  lets an admin approve (→ unban the IP's CrowdSec decisions via LAPI) or
  reject, and rotate the link-signing key (invalidates all pending links).
  The appellant message is operator-authored free text and is rendered
  TEXT-ONLY (never {@html}).

  #403 P3 — second section "Custom form": edit the public ban-appeal form
  template (CodeMirror + server-rendered sandboxed preview + Variables
  panel + revert-to-built-in). Wired to the P2 endpoints. The preview ALWAYS
  goes through the server (sanitize parity is non-bypassable); Save is the
  strict gate (client check + server ValidateTemplateHTML backstop).
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import PageHeader from '$lib/components/PageHeader.svelte';
	import Button from '$lib/components/Button.svelte';
	import Badge from '$lib/components/Badge.svelte';
	import Spinner from '$lib/components/Spinner.svelte';
	import EmptyState from '$lib/components/EmptyState.svelte';
	import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
	import TemplateEditorPane from '$lib/components/TemplateEditorPane.svelte';
	import { serverErrorMessage } from '$lib/api/server-errors';
	import { pushToast } from '$lib/stores/toast';
	import { t } from '$lib/i18n';
	import { language } from '$lib/stores/language.svelte';
	import {
		listBanAppeals,
		resolveBanAppeal,
		rotateBanAppealKey,
		getBanAppealTemplate,
		putBanAppealTemplate,
		previewBanAppealTemplate,
		previewBanAppealConfirm,
		missingRequiredPlaceholders,
		BAN_APPEAL_PLACEHOLDERS,
		BAN_APPEAL_CONFIRM_PLACEHOLDERS,
		type BanAppeal,
		type BanAppealStatus
	} from '$lib/api/banAppeals';

	function tl(key: string, params?: Record<string, string | number>): string {
		void language.current;
		return t(key, params);
	}

	// --- Section nav ---------------------------------------------------
	let section = $state<'appeals' | 'template'>('appeals');

	// --- Appeals list (existing #363) ----------------------------------
	let appeals = $state<BanAppeal[]>([]);
	let loading = $state(true);
	let errorMsg = $state('');
	let filter = $state<BanAppealStatus | ''>('');
	let busyUUID = $state('');

	let rotateOpen = $state(false);

	const pendingCount = $derived(appeals.filter((a) => a.status === 'pending').length);

	async function load() {
		loading = true;
		errorMsg = '';
		try {
			appeals = await listBanAppeals(filter || undefined);
		} catch (e) {
			errorMsg = serverErrorMessage(e);
		} finally {
			loading = false;
		}
	}

	onMount(load);

	async function setFilter(f: BanAppealStatus | '') {
		filter = f;
		await load();
	}

	async function resolve(uuid: string, action: 'approve' | 'reject') {
		busyUUID = uuid;
		try {
			const res = await resolveBanAppeal(uuid, action);
			if (action === 'approve') {
				pushToast(
					tl('banAppeals.toastApproved', { n: res.decisionsDeleted }),
					'success'
				);
			} else {
				pushToast(tl('banAppeals.toastRejected'), 'success');
			}
			await load();
		} catch (e) {
			pushToast(serverErrorMessage(e), 'danger');
		} finally {
			busyUUID = '';
		}
	}

	async function doRotate() {
		try {
			const res = await rotateBanAppealKey();
			pushToast(tl('banAppeals.toastRotated', { n: res.pendingInvalidated }), 'success');
			rotateOpen = false;
			await load();
		} catch (e) {
			pushToast(serverErrorMessage(e), 'danger');
		}
	}

	function badgeVariant(s: BanAppealStatus): 'status-warn' | 'status-up' | 'neutral' {
		if (s === 'pending') return 'status-warn';
		if (s === 'approved') return 'status-up';
		return 'neutral';
	}

	// --- Custom templates (#403 P3 form + follow-up confirmation) ------
	const MAX_SUCCESS_MESSAGE_CHARS = 500;
	// Mirror of banappeal.formMethodPostRE (template.go) — client UX only.
	const FORM_METHOD_POST_RE = /<form[^>]*\bmethod\s*=\s*["']?post\b/i;

	// Which template the operator is editing. Default 'form' so the section
	// opens on the form editor (unchanged from P3).
	let templateSub = $state<'form' | 'confirm'>('form');

	let tplLoaded = $state(false);
	let tplLoading = $state(false);
	let tplLoadError = $state('');
	let tplHtml = $state('');
	let tplConfirmHtml = $state('');
	let tplSuccessMessage = $state('');
	let tplSaving = $state(false);
	let resetOpen = $state(false);
	let resetConfirmOpen = $state(false);

	// Empty buffer == built-in (server-derived isDefault mirror). A whitespace-
	// only buffer trims to "" at save (reset to built-in), so we treat it the
	// same for the badge + reset-disabled state.
	const tplIsDefault = $derived(tplHtml.trim() === '');
	const tplConfirmIsDefault = $derived(tplConfirmHtml.trim() === '');
	const missingPlaceholders = $derived(missingRequiredPlaceholders(tplHtml));
	const missingMethodPost = $derived(!tplIsDefault && !FORM_METHOD_POST_RE.test(tplHtml));
	// The form template gates Save; the confirmation template has no required
	// placeholders (D-C4), so it never blocks Save.
	const formValidationItems = $derived([
		...missingPlaceholders,
		...(missingMethodPost ? ['method="post"'] : [])
	]);
	const saveDisabled = $derived(
		tplSaving || missingPlaceholders.length > 0 || missingMethodPost
	);

	async function loadTemplate() {
		tplLoading = true;
		tplLoadError = '';
		try {
			const cfg = await getBanAppealTemplate();
			tplHtml = cfg.formHtml;
			tplConfirmHtml = cfg.confirmHtml;
			tplSuccessMessage = cfg.successMessage;
			tplLoaded = true;
		} catch (e) {
			tplLoadError = serverErrorMessage(e);
		} finally {
			tplLoading = false;
		}
	}

	function openTemplateSection() {
		section = 'template';
		if (!tplLoaded && !tplLoading) void loadTemplate();
	}

	// One PUT is a full upsert of BOTH templates (D-C10): each save/reset sends
	// the current form + confirm + success, so resetting one never wipes the
	// other. Every write rebinds all three fields from the server echo.
	async function putAll(formHtml: string, confirmHtml: string, toastKey: string) {
		const cfg = await putBanAppealTemplate(formHtml, confirmHtml, tplSuccessMessage);
		tplHtml = cfg.formHtml;
		tplConfirmHtml = cfg.confirmHtml;
		tplSuccessMessage = cfg.successMessage;
		pushToast(tl(toastKey), 'success');
	}

	async function saveTemplate() {
		if (saveDisabled) return;
		tplSaving = true;
		try {
			await putAll(tplHtml, tplConfirmHtml, 'banAppeals.template.toastSaved');
		} catch (e) {
			pushToast(serverErrorMessage(e), 'danger');
		} finally {
			tplSaving = false;
		}
	}

	async function doReset() {
		try {
			await putAll('', tplConfirmHtml, 'banAppeals.template.toastReset');
			resetOpen = false;
		} catch (e) {
			pushToast(serverErrorMessage(e), 'danger');
		}
	}

	async function doResetConfirm() {
		try {
			await putAll(tplHtml, '', 'banAppeals.template.toastConfirmReset');
			resetConfirmOpen = false;
		} catch (e) {
			pushToast(serverErrorMessage(e), 'danger');
		}
	}

	const previewForm = (v: string) => previewBanAppealTemplate(v, tplSuccessMessage);
	const previewConfirm = (v: string) => previewBanAppealConfirm(v, tplSuccessMessage);
</script>

<PageHeader title={tl('banAppeals.title')} subtitle={tl('banAppeals.subtitle')}>
	{#snippet actions()}
		{#if section === 'appeals'}
			<Button variant="secondary" onclick={() => (rotateOpen = true)} disabled={loading}>
				{tl('banAppeals.rotateKey')}
			</Button>
		{/if}
	{/snippet}
</PageHeader>

<div
	class="mb-4 flex gap-2 border-b border-border-default"
	role="tablist"
	aria-label={tl('banAppeals.sectionNav')}
>
	<button
		class="rounded-t-md px-3 py-2 text-sm {section === 'appeals'
			? 'border-b-2 border-accent text-primary'
			: 'text-secondary'}"
		role="tab"
		aria-selected={section === 'appeals'}
		onclick={() => (section = 'appeals')}
	>
		{tl('banAppeals.tabAppeals')}
	</button>
	<button
		class="rounded-t-md px-3 py-2 text-sm {section === 'template'
			? 'border-b-2 border-accent text-primary'
			: 'text-secondary'}"
		role="tab"
		aria-selected={section === 'template'}
		onclick={openTemplateSection}
	>
		{tl('banAppeals.template.tabTitle')}
	</button>
</div>

{#if section === 'appeals'}
	<div class="mb-4 flex gap-2" role="tablist" aria-label={tl('banAppeals.filterLabel')}>
		{#each [['', 'banAppeals.filterAll'], ['pending', 'banAppeals.filterPending'], ['approved', 'banAppeals.filterApproved'], ['rejected', 'banAppeals.filterRejected']] as [val, key] (val)}
			<button
				class="rounded-md px-3 py-1.5 text-sm {filter === val
					? 'bg-accent text-on-accent'
					: 'bg-surface text-secondary border border-border-default'}"
				role="tab"
				aria-selected={filter === val}
				onclick={() => setFilter(val as BanAppealStatus | '')}
			>
				{tl(key)}
			</button>
		{/each}
	</div>

	{#if loading}
		<div class="flex justify-center py-12"><Spinner /></div>
	{:else if errorMsg}
		<EmptyState title={tl("banAppeals.errorTitle")} body={errorMsg} tone="warn" />
	{:else if appeals.length === 0}
		<EmptyState title={tl("banAppeals.emptyTitle")} body={tl("banAppeals.emptyDesc")} />
	{:else}
		<div class="overflow-x-auto rounded-lg border border-border-default">
			<table class="w-full text-sm" style="min-width: 0">
				<thead class="bg-surface text-left text-xs uppercase text-muted">
					<tr>
						<th class="px-3 py-2">{tl('banAppeals.colWhen')}</th>
						<th class="px-3 py-2">{tl('banAppeals.colIp')}</th>
						<th class="px-3 py-2">{tl('banAppeals.colScenario')}</th>
						<th class="px-3 py-2">{tl('banAppeals.colMessage')}</th>
						<th class="px-3 py-2">{tl('banAppeals.colStatus')}</th>
						<th class="px-3 py-2 text-right">{tl('banAppeals.colActions')}</th>
					</tr>
				</thead>
				<tbody class="divide-y divide-border-subtle">
					{#each appeals as a (a.uuid)}
						<tr>
							<td class="px-3 py-2 whitespace-nowrap text-muted">{a.createdAt}</td>
							<td class="px-3 py-2 font-mono">{a.clientIp}</td>
							<td class="px-3 py-2">{a.scenario || '—'}</td>
							<!-- TEXT-ONLY: operator-authored free text, never {@html}. -->
							<td class="px-3 py-2 max-w-sm" style="min-width: 0">
								<span class="block truncate" title={a.message}>{a.message || '—'}</span>
							</td>
							<td class="px-3 py-2">
								<Badge variant={badgeVariant(a.status)}>{tl('banAppeals.status_' + a.status)}</Badge>
								{#if a.status !== 'pending' && a.resolvedBy}
									<span class="ml-1 text-xs text-muted">({a.resolvedBy})</span>
								{/if}
							</td>
							<td class="px-3 py-2 text-right whitespace-nowrap">
								{#if a.status === 'pending'}
									<Button
										variant="primary"
										size="sm"
										disabled={busyUUID === a.uuid}
										onclick={() => resolve(a.uuid, 'approve')}
									>
										{tl('banAppeals.approve')}
									</Button>
									<Button
										variant="secondary"
										size="sm"
										disabled={busyUUID === a.uuid}
										onclick={() => resolve(a.uuid, 'reject')}
									>
										{tl('banAppeals.reject')}
									</Button>
								{:else}
									<span class="text-muted">—</span>
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
{:else}
	<!-- #403 P3 — Custom form template editor -->
	{#if tplLoading}
		<div class="flex justify-center py-12"><Spinner /></div>
	{:else if tplLoadError}
		<EmptyState title={tl('banAppeals.template.loadErrorTitle')} body={tplLoadError} tone="warn" />
	{:else}
		<div class="grid gap-4">
				<!-- Sub-tab: which template is being edited. Only the active pane
				     is mounted, so the preview runs for one buffer at a time. -->
				<div
					class="flex gap-2"
					role="tablist"
					aria-label={tl('banAppeals.template.subNav')}
				>
					<button
						class="rounded-md px-3 py-1.5 text-sm {templateSub === 'form'
							? 'bg-accent text-on-accent'
							: 'bg-surface text-secondary border border-border-default'}"
						role="tab"
						aria-selected={templateSub === 'form'}
						onclick={() => (templateSub = 'form')}
					>
						{tl('banAppeals.template.subForm')}
					</button>
					<button
						class="rounded-md px-3 py-1.5 text-sm {templateSub === 'confirm'
							? 'bg-accent text-on-accent'
							: 'bg-surface text-secondary border border-border-default'}"
						role="tab"
						aria-selected={templateSub === 'confirm'}
						onclick={() => (templateSub = 'confirm')}
					>
						{tl('banAppeals.template.subConfirm')}
					</button>
				</div>

				{#if templateSub === 'form'}
					{#if tplIsDefault}
						<div
							class="flex items-center gap-2 rounded-md border border-border-default bg-surface px-3 py-2 text-sm text-secondary"
						>
							<Badge variant="neutral">{tl('banAppeals.template.builtinBadge')}</Badge>
							<span>{tl('banAppeals.template.builtinHint')}</span>
						</div>
					{/if}

					<TemplateEditorPane
						bind:value={tplHtml}
						active={templateSub === 'form'}
						editorLabel={tl('banAppeals.template.editorLabel')}
						editorPlaceholder={tl('banAppeals.template.editorPlaceholder')}
						previewLabel={tl('banAppeals.template.previewLabel')}
						previewErrorLabel={tl('banAppeals.template.previewError')}
						variablesTitle={tl('banAppeals.template.variablesPanelTitle')}
						placeholders={BAN_APPEAL_PLACEHOLDERS}
						previewFn={previewForm}
						previewDep={tplSuccessMessage}
						validationTitle={tl('banAppeals.template.missingPlaceholders')}
						validationItems={formValidationItems}
					>
						{#snippet hint()}
							{tl('banAppeals.template.hint')}
							{tl('banAppeals.template.fieldNamesHint')}
							<a
								href="https://github.com/barto95100/arenet/issues/413"
								target="_blank"
								rel="noopener noreferrer"
								class="underline"
							>
								{tl('banAppeals.template.hintErrorMessageLink')}
							</a>
						{/snippet}
					</TemplateEditorPane>
				{:else}
					{#if tplConfirmIsDefault}
						<div
							class="flex items-center gap-2 rounded-md border border-border-default bg-surface px-3 py-2 text-sm text-secondary"
						>
							<Badge variant="neutral">{tl('banAppeals.template.builtinBadge')}</Badge>
							<span>{tl('banAppeals.template.confirmBuiltinHint')}</span>
						</div>
					{/if}

					<TemplateEditorPane
						bind:value={tplConfirmHtml}
						active={templateSub === 'confirm'}
						editorLabel={tl('banAppeals.template.confirmEditorLabel')}
						editorPlaceholder={tl('banAppeals.template.confirmEditorPlaceholder')}
						previewLabel={tl('banAppeals.template.confirmPreviewLabel')}
						previewErrorLabel={tl('banAppeals.template.previewError')}
						variablesTitle={tl('banAppeals.template.variablesPanelTitle')}
						placeholders={BAN_APPEAL_CONFIRM_PLACEHOLDERS}
						previewFn={previewConfirm}
						previewDep={tplSuccessMessage}
					>
						{#snippet hint()}
							{tl('banAppeals.template.confirmHint')}
						{/snippet}
					</TemplateEditorPane>
				{/if}

				<div class="flex flex-col gap-1">
					<label class="text-sm font-medium text-primary" for="ba-success-message">
						{tl('banAppeals.template.successMessageLabel')}
					</label>
					<textarea
						id="ba-success-message"
						rows="2"
						maxlength={MAX_SUCCESS_MESSAGE_CHARS}
						bind:value={tplSuccessMessage}
						placeholder={tl('banAppeals.template.successMessagePlaceholder')}
						class="w-full rounded-md border border-border-default bg-surface px-3 py-2 text-sm"
					></textarea>
					<span class="text-xs text-muted">
						{tplSuccessMessage.length} / {MAX_SUCCESS_MESSAGE_CHARS}
					</span>
				</div>

				<div class="flex gap-2">
					<Button variant="primary" onclick={saveTemplate} disabled={saveDisabled} loading={tplSaving}>
						{tl('banAppeals.template.save')}
					</Button>
					{#if templateSub === 'form'}
						<Button
							variant="secondary"
							onclick={() => (resetOpen = true)}
							disabled={tplIsDefault || tplSaving}
						>
							{tl('banAppeals.template.resetButton')}
						</Button>
					{:else}
						<Button
							variant="secondary"
							onclick={() => (resetConfirmOpen = true)}
							disabled={tplConfirmIsDefault || tplSaving}
						>
							{tl('banAppeals.template.confirmResetButton')}
						</Button>
					{/if}
				</div>
		</div>
	{/if}
{/if}

<ConfirmDialog
	bind:open={rotateOpen}
	title={tl('banAppeals.rotateConfirmTitle')}
	message={tl('banAppeals.rotateConfirmBody', { n: pendingCount })}
	confirmLabel={tl('banAppeals.rotateConfirmButton')}
	confirmVariant="danger"
	onConfirm={doRotate}
/>

<ConfirmDialog
	bind:open={resetOpen}
	title={tl('banAppeals.template.resetConfirmTitle')}
	message={tl('banAppeals.template.resetConfirmBody')}
	confirmLabel={tl('banAppeals.template.resetConfirmButton')}
	confirmVariant="danger"
	onConfirm={doReset}
/>

<ConfirmDialog
	bind:open={resetConfirmOpen}
	title={tl('banAppeals.template.confirmResetConfirmTitle')}
	message={tl('banAppeals.template.confirmResetConfirmBody')}
	confirmLabel={tl('banAppeals.template.confirmResetButton')}
	confirmVariant="danger"
	onConfirm={doResetConfirm}
/>
