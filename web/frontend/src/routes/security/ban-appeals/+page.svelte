<!--
  Arenet - Homelab-friendly reverse proxy with integrated security
  Copyright (C) 2026  The Arenet Authors
  Licensed under the GNU AGPL v3 or later. See LICENSE.

  #363 P3c — Ban Appeals history. Lists self-serve ban-appeal submissions,
  lets an admin approve (→ unban the IP's CrowdSec decisions via LAPI) or
  reject, and rotate the link-signing key (invalidates all pending links).
  The appellant message is operator-authored free text and is rendered
  TEXT-ONLY (never {@html}).
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import PageHeader from '$lib/components/PageHeader.svelte';
	import Button from '$lib/components/Button.svelte';
	import Badge from '$lib/components/Badge.svelte';
	import Spinner from '$lib/components/Spinner.svelte';
	import EmptyState from '$lib/components/EmptyState.svelte';
	import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
	import { serverErrorMessage } from '$lib/api/server-errors';
	import { pushToast } from '$lib/stores/toast';
	import { t } from '$lib/i18n';
	import { language } from '$lib/stores/language.svelte';
	import {
		listBanAppeals,
		resolveBanAppeal,
		rotateBanAppealKey,
		type BanAppeal,
		type BanAppealStatus
	} from '$lib/api/banAppeals';

	function tl(key: string, params?: Record<string, string | number>): string {
		void language.current;
		return t(key, params);
	}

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
</script>

<PageHeader title={tl('banAppeals.title')} subtitle={tl('banAppeals.subtitle')}>
	{#snippet actions()}
		<Button variant="secondary" onclick={() => (rotateOpen = true)} disabled={loading}>
			{tl('banAppeals.rotateKey')}
		</Button>
	{/snippet}
</PageHeader>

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

<ConfirmDialog
	bind:open={rotateOpen}
	title={tl('banAppeals.rotateConfirmTitle')}
	message={tl('banAppeals.rotateConfirmBody', { n: pendingCount })}
	confirmLabel={tl('banAppeals.rotateConfirmButton')}
	confirmVariant="danger"
	onConfirm={doRotate}
/>
