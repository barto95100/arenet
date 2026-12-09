<!--
	Arenet - Homelab-friendly reverse proxy with integrated security
	Copyright (C) 2026  The Arenet Authors

	This program is free software: you can redistribute it and/or modify
	it under the terms of the GNU Affero General Public License as
	published by the Free Software Foundation, either version 3 of the
	License, or (at your option) any later version.

	This program is distributed in the hope that it will be useful,
	but WITHOUT ANY WARRANTY; without even the implied warranty of
	MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
	GNU Affero General Public License for more details.

	You should have received a copy of the GNU Affero General Public License
	along with this program.  If not, see https://www.gnu.org/licenses/.
-->
<!--
	TemplateEditorPane — reusable HTML-template editor with a live, server-
	rendered sandboxed preview (#403 follow-up). Factored out of the ban-appeal
	custom-form editor so the form template and the confirmation-page template
	share one editor + preview + variables-panel + inline-validation unit.

	The preview is ALWAYS produced by the caller-supplied `previewFn` (a server
	round-trip in production), so what the operator sees is byte-for-byte what a
	visitor receives — the sanitize path can never be bypassed. The preview
	column is pinned (lg:sticky) and the iframe is bounded to one viewport
	(content scrolls inside it), mirroring settings/error-pages (#417).
-->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import HtmlEditor from '$lib/components/HtmlEditor.svelte';
	import type { PlaceholderDef } from '$lib/api/error-templates';

	const PREVIEW_DEBOUNCE_MS = 300; // aligned with /settings/error-pages

	interface Props {
		value: string;
		/** When false the pane is not mounted/visible; the preview is not run. */
		active?: boolean;
		editorLabel: string;
		editorPlaceholder: string;
		previewLabel: string;
		previewErrorLabel: string;
		variablesTitle: string;
		placeholders: PlaceholderDef[];
		/** Server-side render of the current buffer → the HTML a visitor gets. */
		previewFn: (value: string) => Promise<string>;
		/** Extra reactive dependency that also re-triggers the preview (e.g. the
		 *  shared success message), beyond `value` itself. */
		previewDep?: unknown;
		/** Optional inline validation: a title + the list of missing items. */
		validationTitle?: string;
		validationItems?: string[];
		/** Optional hint rendered under the variables panel. */
		hint?: Snippet;
	}

	let {
		value = $bindable(),
		active = true,
		editorLabel,
		editorPlaceholder,
		previewLabel,
		previewErrorLabel,
		variablesTitle,
		placeholders,
		previewFn,
		previewDep = undefined,
		validationTitle,
		validationItems = [],
		hint
	}: Props = $props();

	let editorRef = $state<HtmlEditor | undefined>();
	let previewHtml = $state('');
	let previewError = $state<string | null>(null);
	let previewTimer: ReturnType<typeof setTimeout> | null = null;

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
			previewHtml = await previewFn(value);
		} catch (e) {
			previewError = e instanceof Error ? e.message : String(e);
			previewHtml = '';
		}
	}

	// Debounced preview on any buffer / dependency change, while active. The
	// effect never reads previewHtml/previewError (written in a later tick), so
	// there is no feedback loop.
	$effect(() => {
		void value;
		void previewDep;
		if (!active) return;
		schedulePreview();
	});

	function insertPlaceholder(token: string) {
		editorRef?.insertAtCursor(token);
	}
</script>

<div class="grid gap-4 lg:grid-cols-2">
	<div class="flex flex-col gap-2">
		<div class="text-sm font-medium text-primary">{editorLabel}</div>
		<HtmlEditor
			bind:this={editorRef}
			bind:value
			label={editorLabel}
			placeholder={editorPlaceholder}
			minHeight={360}
		/>
	</div>
	<!-- Pinned preview column (#417): sticky resolves against window scroll; no
	     ancestor is a scroll container. lg: only, where the grid is two cols. -->
	<div class="preview-pane flex flex-col gap-2 lg:sticky lg:top-[calc(var(--tb-height)+16px)] lg:self-start">
		<div class="text-sm font-medium text-primary">{previewLabel}</div>
		{#if previewError}
			<div
				class="preview-error rounded-md border border-status-warn bg-surface px-3 py-2 text-sm text-status-warn"
				role="alert"
			>
				{previewErrorLabel}: {previewError}
			</div>
		{:else}
			<iframe
				title={previewLabel}
				sandbox=""
				srcdoc={previewHtml}
				class="preview-frame w-full min-h-[360px] rounded-md border border-border-default bg-white lg:h-[calc(100vh-var(--tb-height)-96px)]"
			></iframe>
		{/if}
	</div>
</div>

<div class="rounded-md border border-border-default p-3">
	<div class="mb-2 text-sm font-medium text-primary">{variablesTitle}</div>
	<div class="flex flex-wrap gap-2">
		{#each placeholders as ph (ph.token)}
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
	{#if hint}
		<p class="mt-2 text-xs text-muted">{@render hint()}</p>
	{/if}
</div>

{#if validationItems.length > 0}
	<div
		class="rounded-md border border-status-warn bg-surface px-3 py-2 text-sm text-status-warn"
		role="alert"
	>
		{#if validationTitle}<p class="font-medium">{validationTitle}</p>{/if}
		<ul class="mt-1 list-disc pl-5">
			{#each validationItems as item (item)}
				<li><code>{item}</code></li>
			{/each}
		</ul>
	</div>
{/if}
