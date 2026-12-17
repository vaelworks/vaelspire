<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import {
		approveOidcAuthorization,
		getCurrentSession,
		initRuntimeRoutes,
		isSafeHttpUrl,
		type SessionInfo
	} from '$lib/api';
	import { Alert, AlertDescription, AlertTitle } from '$lib/components/ui/alert/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card, CardContent, CardDescription, CardHeader } from '$lib/components/ui/card/index.js';

	let session = $state<SessionInfo | null>(null);
	let loading = $state(true);
	let submitting = $state(false);
	let error = $state<string | null>(null);

	const clientId = $derived(page.url.searchParams.get('client_id') ?? '');
	const redirectUri = $derived(page.url.searchParams.get('redirect_uri') ?? '');
	const scopeParam = $derived(page.url.searchParams.get('scope') ?? 'openid email profile');
	const scopes = $derived(scopeParam.split(/\s+/).filter(Boolean));
	const stateParam = $derived(page.url.searchParams.get('state') ?? '');
	const codeChallenge = $derived(page.url.searchParams.get('code_challenge') ?? '');
	const codeChallengeMethod = $derived(
		page.url.searchParams.get('code_challenge_method') ?? 'S256'
	);
	const nonce = $derived(page.url.searchParams.get('nonce') ?? '');
	const resource = $derived(page.url.searchParams.get('resource') ?? '');
	const dpopJkt = $derived(page.url.searchParams.get('dpop_jkt') ?? '');

	onMount(async () => {
		await initRuntimeRoutes();
		session = await getCurrentSession().catch(() => null);
		loading = false;
	});

	async function approveAuthorization() {
		submitting = true;
		error = null;
		try {
			const res = await approveOidcAuthorization({
				client_id: clientId,
				redirect_uri: redirectUri,
				scope: scopes.join(' '),
				nonce: nonce || undefined,
				code_challenge: codeChallenge || undefined,
				code_challenge_method: codeChallenge ? codeChallengeMethod : undefined,
				state: stateParam || undefined,
				resource: resource || undefined,
				dpop_jkt: dpopJkt || undefined
			});
			const safeTarget = isSafeHttpUrl(res.redirect_to);
			if (!safeTarget) {
				error = 'Refused unsafe authorization redirect URL.';
				return;
			}
			window.location.href = safeTarget;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Authorization failed';
		} finally {
			submitting = false;
		}
	}

	function denyAuthorization() {
		const safeRedirect = isSafeHttpUrl(redirectUri);
		if (!safeRedirect) {
			window.location.href = resolve('/');
			return;
		}
		const target = new URL(safeRedirect);
		target.searchParams.set('error', 'access_denied');
		if (stateParam) target.searchParams.set('state', stateParam);
		window.location.href = target.toString();
	}
</script>

<div class="mx-auto max-w-lg pt-6">
	<Card class="gap-6 p-6 sm:p-8">
		<CardHeader class="space-y-1.5">
			<h1 class="text-2xl font-bold text-foreground">Approve Application Access</h1>
			<CardDescription>
				Review the requested permissions before granting access to this application.
			</CardDescription>
		</CardHeader>

		<CardContent>
			{#if !clientId || !redirectUri}
				<Alert variant="warning">
					<AlertTitle>No OIDC authorization request parameters supplied.</AlertTitle>
					<AlertDescription>
						Launch sign-in from a configured OIDC client to review application consent.
					</AlertDescription>
				</Alert>
			{:else if loading}
				<div role="status" aria-busy="true" class="text-sm text-muted-foreground">
					Checking active session...
				</div>
			{:else if !session}
				<Alert variant="destructive">
					<AlertDescription class="space-y-3">
						<p>Sign in first to authorize <strong>{clientId}</strong>.</p>
						<Button
							href={`${resolve('/login')}?next=${encodeURIComponent(page.url.pathname + page.url.search)}`}
							size="sm"
						>
							Sign In to Continue
						</Button>
					</AlertDescription>
				</Alert>
			{:else}
				<div class="space-y-4">
					<div
						class="space-y-2 rounded-lg border border-border bg-[var(--vael-bg-sunken)] p-4 text-sm"
					>
						<div class="flex justify-between gap-4">
							<span class="text-muted-foreground">Application</span>
							<span class="font-mono font-semibold text-[var(--vael-accent-text)]">{clientId}</span>
						</div>
						<div class="flex justify-between gap-4">
							<span class="text-muted-foreground">Callback URI</span>
							<span class="min-w-0 truncate font-mono text-xs text-foreground">{redirectUri}</span>
						</div>
						<div class="flex justify-between gap-4">
							<span class="text-muted-foreground">PKCE Protection</span>
							<span
								class="text-xs font-medium {codeChallenge
									? 'text-[var(--vael-status-success)]'
									: 'text-[var(--vael-status-warn)]'}"
							>
								{codeChallenge ? `Enabled (${codeChallengeMethod})` : 'Not supplied'}
							</span>
						</div>
					</div>

					<div>
						<div class="mb-2 text-xs font-medium text-muted-foreground">Requested Scopes</div>
						<div class="flex flex-wrap gap-2">
							{#each scopes as scope (scope)}
								<Badge variant="outline" class="bg-muted font-mono text-[var(--vael-accent-text)]">
									{scope}
								</Badge>
							{/each}
						</div>
					</div>

					{#if error}
						<Alert variant="destructive">
							<AlertDescription>{error}</AlertDescription>
						</Alert>
					{/if}

					<div class="flex items-center gap-3 pt-2">
						<Button disabled={submitting} onclick={approveAuthorization} class="flex-1">
							{submitting ? 'Authorizing...' : 'Approve & Continue'}
						</Button>
						<Button variant="outline" disabled={submitting} onclick={denyAuthorization}>
							Deny
						</Button>
					</div>
				</div>
			{/if}
		</CardContent>
	</Card>
</div>
