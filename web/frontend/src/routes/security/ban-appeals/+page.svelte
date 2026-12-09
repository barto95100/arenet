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
	import HtmlEditor from '$lib/components/HtmlEditor.svelte';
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
		missingRequiredPlaceholders,
		BAN_APPEAL_PLACEHOLDERS,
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

	// --- Custom form template (#403 P3) --------------------------------
	const MAX_SUCCESS_MESSAGE_CHARS = 500;
	const PREVIEW_DEBOUNCE_MS = 300; // aligned with /settings/error-pages
	// Mirror of banappeal.formMethodPostRE (template.go) — client UX only.
	const FORM_METHOD_POST_RE = /<form[^>]*\bmethod\s*=\s*["']?post\b/i;

	let tplLoaded = $state(false);
	let tplLoading = $state(false);
	let tplLoadError = $state('');
	let tplHtml = $state('');
	let tplSuccessMessage = $state('');
	let tplSaving = $state(false);
	let resetOpen = $state(false);
	let editorRef = $state<HtmlEditor | undefined>();

	let previewHtml = $state('');
	let previewError = $state<string | null>(null);
	let previewTimer: ReturnType<typeof setTimeout> | null = null;

	// Empty buffer == built-in (server-derived isDefault mirror). A whitespace-
	// only buffer trims to "" at save (reset to built-in), so we treat it the
	// same for the badge + reset-disabled state.
	const tplIsDefault = $derived(tplHtml.trim() === '');
	const missingPlaceholders = $derived(missingRequiredPlaceholders(tplHtml));
	const missingMethodPost = $derived(!tplIsDefault && !FORM_METHOD_POST_RE.test(tplHtml));
	const saveDisabled = $derived(
		tplSaving || missingPlaceholders.length > 0 || missingMethodPost
	);

	async function loadTemplate() {
		tplLoading = true;
		tplLoadError = '';
		try {
			const cfg = await getBanAppealTemplate();
			tplHtml = cfg.formHtml;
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

	function schedulePreview() {
		if (previewTimer !== null) clearTimeout(previewTimer);
		previewTimer = setTimeout(() => {
			void renderPreview();
			previewTimer = null;
		}, PREVIEW_DEBOUNCE_MS);
	}

	async function renderPreview() {
		previewError = null;
		try {
			// ALWAYS server-rendered — the sanitize path a visitor hits, so
			// the editor can never show something the public form would not.
			previewHtml = await previewBanAppealTemplate(tplHtml, tplSuccessMessage);
		} catch (e) {
			previewError = serverErrorMessage(e);
			previewHtml = '';
		}
	}

	// Debounced preview on any buffer change, once the section is loaded.
	// Writes (previewHtml/previewError) happen in a later timer tick, not
	// during the effect, and the effect does not read them → no feedback loop.
	$effect(() => {
		void tplHtml;
		void tplSuccessMessage;
		if (section !== 'template' || !tplLoaded) return;
		schedulePreview();
	});

	async function saveTemplate() {
		if (saveDisabled) return;
		tplSaving = true;
		try {
			const cfg = await putBanAppealTemplate(tplHtml, tplSuccessMessage);
			tplHtml = cfg.formHtml;
			tplSuccessMessage = cfg.successMessage;
			pushToast(tl('banAppeals.template.toastSaved'), 'success');
		} catch (e) {
			pushToast(serverErrorMessage(e), 'danger');
		} finally {
			tplSaving = false;
		}
	}

	async function doReset() {
		try {
			const cfg = await putBanAppealTemplate('', '');
			tplHtml = cfg.formHtml;
			tplSuccessMessage = cfg.successMessage;
			resetOpen = false;
			pushToast(tl('banAppeals.template.toastReset'), 'success');
		} catch (e) {
			pushToast(serverErrorMessage(e), 'danger');
		}
	}

	function insertPlaceholder(token: string) {
		editorRef?.insertAtCursor(token);
	}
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
			{#if tplIsDefault}
				<div
					class="flex items-center gap-2 rounded-md border border-border-default bg-surface px-3 py-2 text-sm text-secondary"
				>
					<Badge variant="neutral">{tl('banAppeals.template.builtinBadge')}</Badge>
					<span>{tl('banAppeals.template.builtinHint')}</span>
				</div>
			{/if}

			<div class="grid gap-4 lg:grid-cols-2">
				<div class="flex flex-col gap-2">
					<div class="text-sm font-medium text-primary">
						{tl('banAppeals.template.editorLabel')}
					</div>
					<HtmlEditor
						bind:this={editorRef}
						bind:value={tplHtml}
						label={tl('banAppeals.template.editorLabel')}
						placeholder={tl('banAppeals.template.editorPlaceholder')}
						minHeight={360}
					/>
				</div>
				<!-- #403 follow-up — pin the preview column so it stays on screen
				     while the operator scrolls a long CodeMirror buffer, and
				     bound the iframe to one viewport (content scrolls inside it),
				     mirroring settings/error-pages .preview-pane/.preview-frame.
				     Sticky resolves against window scroll: no ancestor (.app-main
				     is position:relative only, no overflow/transform/contain) is a
				     scroll container. Gated to lg: where the grid is two columns. -->
				<div class="preview-pane flex flex-col gap-2 lg:sticky lg:top-[calc(var(--tb-height)+16px)] lg:self-start">
					<div class="text-sm font-medium text-primary">
						{tl('banAppeals.template.previewLabel')}
					</div>
					{#if previewError}
						<div
							class="preview-error rounded-md border border-status-warn bg-surface px-3 py-2 text-sm text-status-warn"
							role="alert"
						>
							{tl('banAppeals.template.previewError')}: {previewError}
						</div>
					{:else}
						<iframe
							title={tl('banAppeals.template.previewLabel')}
							sandbox=""
							srcdoc={previewHtml}
							class="preview-frame w-full min-h-[360px] rounded-md border border-border-default bg-white lg:h-[calc(100vh-var(--tb-height)-96px)]"
						></iframe>
					{/if}
				</div>
			</div>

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

			<div class="rounded-md border border-border-default p-3">
				<div class="mb-2 text-sm font-medium text-primary">
					{tl('banAppeals.template.variablesPanelTitle')}
				</div>
				<div class="flex flex-wrap gap-2">
					{#each BAN_APPEAL_PLACEHOLDERS as ph (ph.token)}
						<button
							type="button"
							class="rounded-md border border-border-default bg-surface px-2 py-1 text-xs hover:border-accent"
							title={ph.label}
							onclick={() => insertPlaceholder(ph.token)}
						>
							<code>{ph.token}</code>
						</button>
					{/each}
				</div>
				<p class="mt-2 text-xs text-muted">
					{tl('banAppeals.template.hint')}
					<a
						href="https://github.com/barto95100/arenet/issues/413"
						target="_blank"
						rel="noopener noreferrer"
						class="underline"
					>
						{tl('banAppeals.template.hintErrorMessageLink')}
					</a>
				</p>
			</div>

			{#if missingPlaceholders.length > 0 || missingMethodPost}
				<div
					class="rounded-md border border-status-warn bg-surface px-3 py-2 text-sm text-status-warn"
					role="alert"
				>
					<p class="font-medium">{tl('banAppeals.template.missingPlaceholders')}</p>
					<ul class="mt-1 list-disc pl-5">
						{#each missingPlaceholders as ph (ph)}
							<li><code>{ph}</code></li>
						{/each}
						{#if missingMethodPost}
							<li>{tl('banAppeals.template.missingMethodPost')}</li>
						{/if}
					</ul>
				</div>
			{/if}

			<div class="flex gap-2">
				<Button variant="primary" onclick={saveTemplate} disabled={saveDisabled} loading={tplSaving}>
					{tl('banAppeals.template.save')}
				</Button>
				<Button
					variant="secondary"
					onclick={() => (resetOpen = true)}
					disabled={tplIsDefault || tplSaving}
				>
					{tl('banAppeals.template.resetButton')}
				</Button>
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
