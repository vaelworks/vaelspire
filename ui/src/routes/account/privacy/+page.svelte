<script lang="ts">
	import { resolve } from '$app/paths';
	import DownloadIcon from '@lucide/svelte/icons/download';
	import Trash2Icon from '@lucide/svelte/icons/trash-2';
	import { eraseOwnAccount, exportOwnGdprData } from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import {
		Card,
		CardContent,
		CardDescription,
		CardHeader,
		CardTitle
	} from '$lib/components/ui/card/index.js';

	let error = $state<string | null>(null);
	let busy = $state(false);
	let exportJson = $state<string | null>(null);
	let confirmErase = $state(false);

	function downloadExport() {
		if (!exportJson) return;
		const blob = new Blob([exportJson], { type: 'application/json' });
		const url = URL.createObjectURL(blob);
		const anchor = document.createElement('a');
		anchor.href = url;
		anchor.download = 'vaelspire-personal-data.json';
		anchor.click();
		URL.revokeObjectURL(url);
	}

	async function handleExport() {
		busy = true;
		error = null;
		try {
			const bundle = await exportOwnGdprData();
			exportJson = JSON.stringify(bundle, null, 2);
		} catch (e) {
			error = e instanceof Error ? e.message : 'Export failed';
		} finally {
			busy = false;
		}
	}

	async function handleErase() {
		confirmErase = false;
		busy = true;
		error = null;
		try {
			await eraseOwnAccount();
			window.location.href = resolve('/login');
		} catch (e) {
			error = e instanceof Error ? e.message : 'Account erasure failed';
		} finally {
			busy = false;
		}
	}
</script>

<div class="space-y-6">
	<div>
		<h1 class="text-2xl font-bold text-foreground">Privacy &amp; Data Rights</h1>
		<p class="mt-1 text-sm text-muted-foreground">
			Export your account data bundle or exercise permanent account erasure.
		</p>
	</div>

	{#if error}
		<Alert variant="destructive">
			<AlertDescription>{error}</AlertDescription>
		</Alert>
	{/if}

	<Card>
		<CardHeader class="flex-row flex-wrap items-center justify-between gap-4">
			<div class="max-w-xl space-y-1">
				<CardTitle class="text-[var(--vael-accent-text)]">Export Personal Data</CardTitle>
				<CardDescription>
					Generates a portable JSON archive of your account profile, verified emails, E.164 phone
					numbers, addresses, group memberships, roles, and sessions.
				</CardDescription>
			</div>
			<Button variant="outline" disabled={busy} onclick={handleExport}>
				<DownloadIcon class="size-4" aria-hidden="true" />
				<span>Export My Data (JSON)</span>
			</Button>
		</CardHeader>

		{#if exportJson}
			<CardContent class="space-y-2">
				<div class="flex justify-end">
					<Button variant="outline" size="sm" onclick={downloadExport}>Download JSON</Button>
				</div>
				<pre
					class="max-h-80 overflow-auto rounded-lg border border-border bg-[var(--vael-bg-sunken)] p-4 font-mono text-xs text-[var(--vael-accent-text)]">{exportJson}</pre>
			</CardContent>
		{/if}
	</Card>

	<Card>
		<CardHeader class="flex-row flex-wrap items-center justify-between gap-4">
			<div class="max-w-xl space-y-1">
				<CardTitle class="text-destructive">Erase Account (GDPR Right to Erasure)</CardTitle>
				<CardDescription>
					Irreversibly scrubs personal identifiers and revokes every session and API key. Uppercase
					normalized SHA-256 identity hashes are retained strictly for forensic audit lookup.
				</CardDescription>
			</div>
			<div class="flex items-center gap-2">
				{#if confirmErase}
					<Button variant="destructive" disabled={busy} onclick={handleErase}>
						Confirm Permanent Erasure
					</Button>
					<Button variant="outline" disabled={busy} onclick={() => (confirmErase = false)}>
						Cancel
					</Button>
				{:else}
					<Button variant="destructive" disabled={busy} onclick={() => (confirmErase = true)}>
						<Trash2Icon class="size-4" aria-hidden="true" />
						<span>Erase My Account</span>
					</Button>
				{/if}
			</div>
		</CardHeader>
	</Card>
</div>
