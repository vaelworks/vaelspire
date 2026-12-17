<script lang="ts">
	import { resolve } from '$app/paths';
	import { onDestroy, onMount } from 'svelte';
	import RefreshCwIcon from '@lucide/svelte/icons/refresh-cw';
	import { getAdminDashboard, type DashboardSummary } from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card, CardContent, CardHeader, CardTitle } from '$lib/components/ui/card/index.js';

	let summary = $state<DashboardSummary | null>(null);
	let loading = $state(true);
	let error = $state<string | null>(null);

	async function loadDashboard() {
		loading = true;
		error = null;
		try {
			summary = await getAdminDashboard();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load dashboard counts';
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadDashboard();
		window.addEventListener('vaelspire-tenant-change', loadDashboard);
	});

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('vaelspire-tenant-change', loadDashboard);
		}
	});
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Admin Overview</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				{#if summary}
					Directory and access summary for tenant
					<span class="font-medium text-[var(--vael-accent-text)]">{summary.tenant_slug}</span>.
				{:else}
					Directory and access summary for the active tenant.
				{/if}
			</p>
		</div>
		<Button variant="outline" size="sm" onclick={loadDashboard}>
			<RefreshCwIcon class="size-3.5" aria-hidden="true" />
			<span>Refresh</span>
		</Button>
	</div>

	{#if error}
		<Alert variant="destructive">
			<AlertDescription>{error}</AlertDescription>
		</Alert>
	{/if}

	{#if loading}
		<div
			role="status"
			aria-busy="true"
			aria-label="Loading overview metrics"
			class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
		>
			{#each [1, 2, 3, 4] as idx (idx)}
				<Card class="h-28 animate-pulse" />
			{/each}
			<span class="sr-only">Loading dashboard summary...</span>
		</div>
	{:else if summary}
		<section class="grid gap-4 tabular-nums sm:grid-cols-2 lg:grid-cols-4">
			<a href={resolve('/admin/users')} class="group block">
				<Card class="gap-2 p-5 transition-colors group-hover:border-primary/60">
					<div class="text-xs font-medium text-muted-foreground">Total Users</div>
					<div class="text-2xl font-bold text-foreground">{summary.user_count}</div>
					<div class="text-xs text-muted-foreground">
						{summary.active_user_count} active accounts
					</div>
				</Card>
			</a>

			<a href={resolve('/admin/bots')} class="group block">
				<Card class="gap-2 p-5 transition-colors group-hover:border-primary/60">
					<div class="text-xs font-medium text-muted-foreground">Bots &amp; Service Accounts</div>
					<div class="text-2xl font-bold text-[var(--vael-accent-text)]">
						{summary.bot_count + summary.service_account_count}
					</div>
					<div class="text-xs text-muted-foreground">
						{summary.bot_count} bots, {summary.service_account_count} service
					</div>
				</Card>
			</a>

			<a href={resolve('/rbac')} class="group block">
				<Card class="gap-2 p-5 transition-colors group-hover:border-primary/60">
					<div class="text-xs font-medium text-muted-foreground">Roles &amp; Permissions</div>
					<div class="text-2xl font-bold text-foreground">
						{summary.role_count} / {summary.permission_count}
					</div>
					<div class="text-xs text-muted-foreground">{summary.group_count} groups configured</div>
				</Card>
			</a>

			<a href={resolve('/admin/apps')} class="group block">
				<Card class="gap-2 p-5 transition-colors group-hover:border-primary/60">
					<div class="text-xs font-medium text-muted-foreground">Applications</div>
					<div class="text-2xl font-bold text-foreground">
						{summary.oidc_client_count + summary.proxy_app_count}
					</div>
					<div class="text-xs text-muted-foreground">
						{summary.app_managed_count} with app-managed RBAC
					</div>
				</Card>
			</a>
		</section>

		<Card class="gap-3 p-5">
			<CardHeader>
				<CardTitle class="text-[var(--vael-accent-text)]">Quick Navigation</CardTitle>
			</CardHeader>
			<CardContent class="flex-row flex-wrap gap-2.5">
				<Button href={resolve('/admin/users')} variant="outline" size="sm">Search Users</Button>
				<Button href={resolve('/admin/groups')} variant="outline" size="sm">Manage Groups</Button>
				<Button href={resolve('/rbac')} variant="outline" size="sm">Roles &amp; Permissions</Button>
				<Button href={resolve('/admin/apps')} variant="outline" size="sm">
					OIDC &amp; App Registry
				</Button>
				<Button href={resolve('/org')} variant="outline" size="sm">Domains &amp; SSO</Button>
				{#if summary.tenant_count !== null && summary.tenant_count !== undefined}
					<Button href={resolve('/super/tenants')} size="sm">
						Manage All Tenants ({summary.tenant_count})
					</Button>
				{/if}
			</CardContent>
		</Card>
	{/if}
</div>
