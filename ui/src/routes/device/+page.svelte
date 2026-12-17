<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import {
		approveDeviceCode,
		getCurrentSession,
		initRuntimeRoutes,
		inspectDeviceCode,
		type SessionInfo
	} from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card, CardContent, CardDescription, CardHeader } from '$lib/components/ui/card/index.js';
	import { Checkbox } from '$lib/components/ui/checkbox/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';

	let session = $state<SessionInfo | null>(null);
	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);

	let userCode = $state('');
	let sessionScoped = $state(true);
	let sessionLabel = $state('');
	let preview = $state<{
		user_code: string;
		client_id: string;
		client_name: string;
		scope: string;
		resource: string;
		status: string;
		expires_at: string;
	} | null>(null);

	onMount(async () => {
		await initRuntimeRoutes();
		userCode = page.url.searchParams.get('user_code') ?? '';
		session = await getCurrentSession().catch(() => null);
		loading = false;
		if (session && userCode.trim()) {
			await lookupCode();
		}
	});

	async function lookupCode() {
		if (!userCode.trim()) return;
		busy = true;
		error = null;
		notice = null;
		try {
			preview = await inspectDeviceCode(userCode.trim());
		} catch (e) {
			preview = null;
			error = e instanceof Error ? e.message : 'Unable to find device authorization code';
		} finally {
			busy = false;
		}
	}

	async function decide(approve: boolean) {
		if (!preview) return;
		busy = true;
		error = null;
		try {
			const res = await approveDeviceCode({
				user_code: preview.user_code,
				approve,
				session_scoped: approve && sessionScoped,
				session_label: sessionLabel.trim()
			});
			notice = approve
				? `Device code ${res.user_code} approved.`
				: `Device code ${res.user_code} denied.`;
			preview = { ...preview, status: res.status };
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to update device authorization';
		} finally {
			busy = false;
		}
	}
</script>

<div class="mx-auto max-w-lg pt-6">
	<Card class="gap-6 p-6 sm:p-8">
		<CardHeader class="space-y-1.5">
			<h1 class="text-2xl font-bold text-foreground">Authorize Agent Device Code</h1>
			<CardDescription>Confirm the code shown in your local CLI or agent session.</CardDescription>
		</CardHeader>

		<CardContent>
			{#if loading}
				<div role="status" aria-busy="true" class="text-sm text-muted-foreground">
					Checking active session...
				</div>
			{:else if !session}
				<Alert variant="destructive">
					<AlertDescription class="space-y-3">
						<p>Sign in first to authorize this CLI or agent session.</p>
						<Button
							href={`${resolve('/login')}?next=${encodeURIComponent(page.url.pathname + page.url.search)}`}
							size="sm"
						>
							Sign In to Continue
						</Button>
					</AlertDescription>
				</Alert>
			{:else}
				<form
					onsubmit={(e) => {
						e.preventDefault();
						lookupCode();
					}}
					class="flex gap-2"
				>
					<Label for="device-user-code" class="sr-only">Device user code</Label>
					<Input
						id="device-user-code"
						type="text"
						bind:value={userCode}
						placeholder="Device code (e.g. ABCD-EFGH)"
						class="flex-1 font-mono tracking-wider uppercase"
						required
					/>
					<Button type="submit" variant="outline" disabled={busy} class="shrink-0">Look Up</Button>
				</form>

				{#if error}
					<Alert variant="destructive">
						<AlertDescription>{error}</AlertDescription>
					</Alert>
				{/if}
				{#if notice}
					<Alert variant="success" role="status">
						<AlertDescription>{notice}</AlertDescription>
					</Alert>
				{/if}

				{#if preview}
					<div class="space-y-4">
						<div
							class="space-y-2 rounded-lg border border-border bg-[var(--vael-bg-sunken)] p-4 text-sm"
						>
							<div class="flex justify-between gap-4">
								<span class="text-muted-foreground">Client</span>
								<span class="font-mono font-semibold text-[var(--vael-accent-text)]">
									{preview.client_name}
								</span>
							</div>
							<div class="flex justify-between gap-4">
								<span class="text-muted-foreground">Scopes</span>
								<span class="font-mono text-xs text-foreground">{preview.scope}</span>
							</div>
							{#if preview.resource}
								<div class="flex justify-between gap-4">
									<span class="text-muted-foreground">Target Resource</span>
									<span class="min-w-0 truncate font-mono text-xs text-[var(--vael-accent-text)]">
										{preview.resource}
									</span>
								</div>
							{/if}
							<div class="flex justify-between gap-4">
								<span class="text-muted-foreground">Status</span>
								<span class="font-mono text-xs text-secondary-foreground">{preview.status}</span>
							</div>
						</div>

						{#if preview.status === 'pending'}
							<div class="flex items-center gap-2">
								<Checkbox id="device-session-scoped" bind:checked={sessionScoped} />
								<Label for="device-session-scoped" class="cursor-pointer">
									Issue revocable session-scoped agent grant
								</Label>
							</div>
							{#if sessionScoped}
								<div class="space-y-1.5">
									<Label for="device-session-label">Workspace label (optional)</Label>
									<Input
										id="device-session-label"
										type="text"
										bind:value={sessionLabel}
										placeholder="Optional workspace label"
									/>
								</div>
							{/if}
							<div class="flex items-center gap-3">
								<Button disabled={busy} onclick={() => decide(true)} class="flex-1">
									Approve Device
								</Button>
								<Button variant="outline" disabled={busy} onclick={() => decide(false)}>
									Deny
								</Button>
							</div>
						{/if}
					</div>
				{/if}
			{/if}
		</CardContent>
	</Card>
</div>
