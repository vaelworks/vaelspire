<script lang="ts">
	import { onMount } from 'svelte';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import SlideDrawer from '$lib/components/SlideDrawer.svelte';
	import {
		createApiKey,
		getCurrentSession,
		listAgentSessions,
		listApiKeys,
		listSessions,
		revokeAgentSession,
		revokeApiKey,
		revokeSession,
		type AgentSessionGrant,
		type ApiKeyInfo,
		type SessionInfo
	} from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card, CardContent, CardHeader, CardTitle } from '$lib/components/ui/card/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import {
		Table,
		TableBody,
		TableCell,
		TableHead,
		TableHeader,
		TableRow
	} from '$lib/components/ui/table/index.js';

	let currentSession = $state<SessionInfo | null>(null);
	let sessions = $state<SessionInfo[]>([]);
	let apiKeys = $state<ApiKeyInfo[]>([]);
	let agentSessions = $state<AgentSessionGrant[]>([]);
	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let drawerError = $state<string | null>(null);
	let confirmAction = $state<string | null>(null);
	let copied = $state(false);

	let keyDrawerOpen = $state(false);
	let keyName = $state('');
	let keyScopes = $state('');
	let newlyIssuedToken = $state<string | null>(null);

	function openKeyDrawer() {
		drawerError = null;
		keyDrawerOpen = true;
	}

	async function copyIssuedToken() {
		if (!newlyIssuedToken || typeof navigator === 'undefined') return;
		try {
			await navigator.clipboard.writeText(newlyIssuedToken);
			copied = true;
			setTimeout(() => (copied = false), 2000);
		} catch {
			copied = false;
		}
	}

	async function loadAll() {
		loading = true;
		error = null;
		try {
			currentSession = await getCurrentSession();
			const [s, k, a] = await Promise.all([
				listSessions(),
				listApiKeys(),
				listAgentSessions().catch(() => [])
			]);
			sessions = s;
			apiKeys = k;
			agentSessions = a;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load sessions and API keys';
		} finally {
			loading = false;
		}
	}

	onMount(loadAll);

	async function handleRevokeSession(id: string) {
		confirmAction = null;
		try {
			await revokeSession(id);
			await loadAll();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Could not revoke session';
		}
	}

	async function handleCreateKey(event: SubmitEvent) {
		event.preventDefault();
		busy = true;
		drawerError = null;
		newlyIssuedToken = null;
		copied = false;
		try {
			const scopes = keyScopes
				.split(/[\s,]+/)
				.map((s) => s.trim())
				.filter(Boolean);
			const res = await createApiKey(keyName.trim(), scopes, currentSession?.user_id);
			newlyIssuedToken = res.token ?? res.key ?? res.secret ?? null;
			keyName = '';
			keyScopes = '';
			keyDrawerOpen = false;
			await loadAll();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Could not issue API key';
		} finally {
			busy = false;
		}
	}

	async function handleRevokeKey(id: string) {
		confirmAction = null;
		try {
			await revokeApiKey(id);
			await loadAll();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Could not revoke API key';
		}
	}

	async function handleRevokeAgentSession(id: string) {
		confirmAction = null;
		try {
			await revokeAgentSession(id);
			await loadAll();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Could not revoke agent grant';
		}
	}
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Sessions &amp; Keys</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Inspect active browser sessions, personal API keys, and delegated CLI/agent grants.
			</p>
		</div>
		<Button onclick={openKeyDrawer}>
			<PlusIcon class="size-4" aria-hidden="true" />
			<span>Issue API Key</span>
		</Button>
	</div>

	{#if error}
		<Alert variant="destructive">
			<AlertDescription>{error}</AlertDescription>
		</Alert>
	{/if}

	{#if newlyIssuedToken}
		<Alert variant="success" role="status">
			<AlertDescription class="space-y-2 text-xs">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div class="font-semibold">API Key Issued - Copy Now (shown once)</div>
					<div class="flex items-center gap-2">
						<Button variant="outline" size="sm" onclick={copyIssuedToken}>
							{copied ? 'Copied' : 'Copy'}
						</Button>
						<Button variant="outline" size="sm" onclick={() => (newlyIssuedToken = null)}>
							Dismiss
						</Button>
					</div>
				</div>
				<code
					class="block rounded border border-border bg-[var(--vael-bg-sunken)] p-3 font-mono break-all text-[var(--vael-accent-text)]"
				>
					{newlyIssuedToken}
				</code>
			</AlertDescription>
		</Alert>
	{/if}

	{#if loading}
		<Card role="status" aria-busy="true">
			<CardContent class="text-sm text-muted-foreground">Loading sessions and keys...</CardContent>
		</Card>
	{:else}
		<Card>
			<CardHeader>
				<CardTitle class="text-[var(--vael-accent-text)] tabular-nums">
					Active Browser Sessions ({sessions.length})
				</CardTitle>
			</CardHeader>
			<CardContent>
				<div class="divide-y divide-border md:hidden">
					{#each sessions as s (s.id)}
						<div class="space-y-2 py-3">
							<div class="flex items-start justify-between gap-2">
								<div class="min-w-0 font-mono text-xs break-all text-foreground">{s.id}</div>
								{#if currentSession && s.id === currentSession.id}
									<Badge variant="success" class="shrink-0">Current</Badge>
								{/if}
							</div>
							<div class="text-xs text-muted-foreground tabular-nums">Expires: {s.expires_at}</div>
							<div class="flex justify-end gap-2 pt-1">
								{#if confirmAction === `sess:${s.id}`}
									<Button variant="destructive" size="sm" onclick={() => handleRevokeSession(s.id)}>
										Confirm Revoke
									</Button>
									<Button variant="outline" size="sm" onclick={() => (confirmAction = null)}>
										Cancel
									</Button>
								{:else}
									<Button
										variant="destructive"
										size="sm"
										onclick={() => (confirmAction = `sess:${s.id}`)}
									>
										Revoke
									</Button>
								{/if}
							</div>
						</div>
					{/each}
				</div>
				<div class="hidden md:block">
					<Table>
						<TableHeader>
							<TableRow>
								<TableHead>Session ID</TableHead>
								<TableHead>Expires</TableHead>
								<TableHead class="text-right">Action</TableHead>
							</TableRow>
						</TableHeader>
						<TableBody>
							{#each sessions as s (s.id)}
								<TableRow>
									<TableCell class="font-mono text-xs text-foreground">
										{s.id}
										{#if currentSession && s.id === currentSession.id}
											<Badge variant="success" class="ml-2 font-sans">Current</Badge>
										{/if}
									</TableCell>
									<TableCell class="text-xs text-muted-foreground tabular-nums">
										{s.expires_at}
									</TableCell>
									<TableCell class="text-right">
										<div class="inline-flex items-center gap-2">
											{#if confirmAction === `sess:${s.id}`}
												<Button
													variant="destructive"
													size="sm"
													onclick={() => handleRevokeSession(s.id)}
												>
													Confirm Revoke
												</Button>
												<Button variant="outline" size="sm" onclick={() => (confirmAction = null)}>
													Cancel
												</Button>
											{:else}
												<Button
													variant="destructive"
													size="sm"
													onclick={() => (confirmAction = `sess:${s.id}`)}
												>
													Revoke
												</Button>
											{/if}
										</div>
									</TableCell>
								</TableRow>
							{/each}
						</TableBody>
					</Table>
				</div>
			</CardContent>
		</Card>

		<Card>
			<CardHeader>
				<CardTitle class="text-[var(--vael-accent-text)] tabular-nums">
					API Keys ({apiKeys.length})
				</CardTitle>
			</CardHeader>
			<CardContent>
				{#if apiKeys.length === 0}
					<p class="text-sm text-muted-foreground">No active API keys.</p>
				{:else}
					<div class="divide-y divide-border md:hidden">
						{#each apiKeys as key (key.id)}
							<div class="space-y-2 py-3">
								<div class="text-sm font-medium text-foreground">{key.name ?? 'unnamed'}</div>
								<div class="font-mono text-xs break-all text-muted-foreground">{key.id}</div>
								<div class="flex justify-end gap-2 pt-1">
									{#if confirmAction === `key:${key.id}`}
										<Button variant="destructive" size="sm" onclick={() => handleRevokeKey(key.id)}>
											Confirm Revoke
										</Button>
										<Button variant="outline" size="sm" onclick={() => (confirmAction = null)}>
											Cancel
										</Button>
									{:else}
										<Button
											variant="destructive"
											size="sm"
											onclick={() => (confirmAction = `key:${key.id}`)}
										>
											Revoke
										</Button>
									{/if}
								</div>
							</div>
						{/each}
					</div>
					<div class="hidden md:block">
						<Table>
							<TableHeader>
								<TableRow>
									<TableHead>Label</TableHead>
									<TableHead>ID</TableHead>
									<TableHead class="text-right">Action</TableHead>
								</TableRow>
							</TableHeader>
							<TableBody>
								{#each apiKeys as key (key.id)}
									<TableRow>
										<TableCell class="text-sm text-foreground">{key.name ?? 'unnamed'}</TableCell>
										<TableCell class="font-mono text-xs text-muted-foreground">{key.id}</TableCell>
										<TableCell class="text-right">
											<div class="inline-flex items-center gap-2">
												{#if confirmAction === `key:${key.id}`}
													<Button
														variant="destructive"
														size="sm"
														onclick={() => handleRevokeKey(key.id)}
													>
														Confirm Revoke
													</Button>
													<Button
														variant="outline"
														size="sm"
														onclick={() => (confirmAction = null)}
													>
														Cancel
													</Button>
												{:else}
													<Button
														variant="destructive"
														size="sm"
														onclick={() => (confirmAction = `key:${key.id}`)}
													>
														Revoke
													</Button>
												{/if}
											</div>
										</TableCell>
									</TableRow>
								{/each}
							</TableBody>
						</Table>
					</div>
				{/if}
			</CardContent>
		</Card>

		<Card>
			<CardHeader>
				<CardTitle class="text-[var(--vael-accent-text)] tabular-nums">
					Delegated Agent Sessions ({agentSessions.length})
				</CardTitle>
			</CardHeader>
			<CardContent>
				{#if agentSessions.length === 0}
					<p class="text-sm text-muted-foreground">No delegated agent sessions.</p>
				{:else}
					<div class="divide-y divide-border md:hidden">
						{#each agentSessions as grant (grant.id)}
							<div class="space-y-2 py-3">
								<div class="font-mono text-xs break-all text-[var(--vael-accent-text)]">
									{grant.client_id}
								</div>
								<div class="text-xs break-words text-secondary-foreground">
									{grant.label || 'session-grant'} · {grant.resource || grant.scope}
								</div>
								<div class="text-xs text-muted-foreground tabular-nums">
									{grant.revoked_at
										? `revoked (${grant.revoked_at})`
										: `Expires: ${grant.expires_at}`}
								</div>
								{#if !grant.revoked_at}
									<div class="flex justify-end gap-2 pt-1">
										{#if confirmAction === `agent:${grant.id}`}
											<Button
												variant="destructive"
												size="sm"
												onclick={() => handleRevokeAgentSession(grant.id)}
											>
												Confirm Revoke
											</Button>
											<Button variant="outline" size="sm" onclick={() => (confirmAction = null)}>
												Cancel
											</Button>
										{:else}
											<Button
												variant="destructive"
												size="sm"
												onclick={() => (confirmAction = `agent:${grant.id}`)}
											>
												Revoke
											</Button>
										{/if}
									</div>
								{/if}
							</div>
						{/each}
					</div>
					<div class="hidden md:block">
						<Table>
							<TableHeader>
								<TableRow>
									<TableHead>Client</TableHead>
									<TableHead>Label &amp; Scope</TableHead>
									<TableHead>Expires</TableHead>
									<TableHead class="text-right">Action</TableHead>
								</TableRow>
							</TableHeader>
							<TableBody>
								{#each agentSessions as grant (grant.id)}
									<TableRow>
										<TableCell class="font-mono text-xs text-[var(--vael-accent-text)]">
											{grant.client_id}
										</TableCell>
										<TableCell class="text-xs text-secondary-foreground">
											{grant.label || 'session-grant'} · {grant.resource || grant.scope}
										</TableCell>
										<TableCell class="text-xs text-muted-foreground tabular-nums">
											{grant.revoked_at ? `revoked (${grant.revoked_at})` : grant.expires_at}
										</TableCell>
										<TableCell class="text-right">
											{#if !grant.revoked_at}
												<div class="inline-flex items-center gap-2">
													{#if confirmAction === `agent:${grant.id}`}
														<Button
															variant="destructive"
															size="sm"
															onclick={() => handleRevokeAgentSession(grant.id)}
														>
															Confirm Revoke
														</Button>
														<Button
															variant="outline"
															size="sm"
															onclick={() => (confirmAction = null)}
														>
															Cancel
														</Button>
													{:else}
														<Button
															variant="destructive"
															size="sm"
															onclick={() => (confirmAction = `agent:${grant.id}`)}
														>
															Revoke
														</Button>
													{/if}
												</div>
											{/if}
										</TableCell>
									</TableRow>
								{/each}
							</TableBody>
						</Table>
					</div>
				{/if}
			</CardContent>
		</Card>
	{/if}
</div>

<SlideDrawer
	open={keyDrawerOpen}
	title="Issue API Key"
	subtitle="Generate a personal or service key (plaintext shown once)"
	error={drawerError}
	onClose={() => {
		drawerError = null;
		keyDrawerOpen = false;
	}}
>
	<form onsubmit={handleCreateKey} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="api-key-name">Key Label</Label>
			<Input
				id="api-key-name"
				type="text"
				required
				bind:value={keyName}
				placeholder="e.g. deploy-cli"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="api-key-scopes">Scopes (space separated)</Label>
			<Input id="api-key-scopes" type="text" bind:value={keyScopes} placeholder="e.g. read write" />
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button variant="outline" onclick={() => (keyDrawerOpen = false)}>Cancel</Button>
			<Button type="submit" disabled={busy}>
				{busy ? 'Issuing...' : 'Issue Key'}
			</Button>
		</div>
	</form>
</SlideDrawer>
