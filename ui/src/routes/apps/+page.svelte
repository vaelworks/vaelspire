<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import ExternalLinkIcon from '@lucide/svelte/icons/external-link';
	import DataTableControls from '$lib/components/DataTableControls.svelte';
	import { isSafeHttpUrl, isSafeRelativePath, listPortalAppsPaged, type PortalApp } from '$lib/api';
	import { formatAppKind } from '$lib/format';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card } from '$lib/components/ui/card/index.js';

	let apps = $state<PortalApp[]>([]);
	let total = $state(0);
	let limit = $state(25);
	let offset = $state(0);
	let search = $state('');
	let loading = $state(true);
	let error = $state<string | null>(null);

	async function loadApps() {
		loading = true;
		error = null;
		try {
			const res = await listPortalAppsPaged({
				q: search,
				limit,
				offset
			});
			apps = res.items;
			total = res.total;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load assigned applications';
		} finally {
			loading = false;
		}
	}

	function resolveLaunch(url?: string | null): string | null {
		if (!url) return null;
		if (isSafeRelativePath(url)) return url;
		return isSafeHttpUrl(url);
	}

	function onTenantChanged() {
		offset = 0;
		loadApps();
	}

	onMount(() => {
		loadApps();
		window.addEventListener('vaelspire-tenant-change', onTenantChanged);
	});

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('vaelspire-tenant-change', onTenantChanged);
		}
	});

	const showControls = $derived(total > 0 || search.trim() !== '');
</script>

<div class="space-y-6">
	<div>
		<h1 class="text-2xl font-bold text-foreground">My Applications</h1>
		<p class="mt-1 text-sm text-muted-foreground">
			Applications available to your account in the active tenant.
		</p>
	</div>

	{#if error}
		<Alert variant="destructive">
			<AlertDescription>{error}</AlertDescription>
		</Alert>
	{/if}

	{#if showControls}
		<DataTableControls
			idPrefix="portal-apps"
			{search}
			searchPlaceholder="Filter applications by name or URL"
			onSearchChange={(val) => {
				search = val;
				offset = 0;
				loadApps();
			}}
			{total}
			{limit}
			{offset}
			onLimitChange={(next) => {
				limit = next;
				offset = 0;
				loadApps();
			}}
			onPageChange={() => {}}
			showControlsOnly={true}
		/>
	{/if}

	{#if loading}
		<div
			role="status"
			aria-busy="true"
			aria-label="Loading applications"
			class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3"
		>
			{#each [1, 2, 3] as idx (idx)}
				<Card class="h-28 animate-pulse" />
			{/each}
			<span class="sr-only">Loading applications...</span>
		</div>
	{:else if apps.length === 0}
		<Card class="items-center gap-1.5 px-6 py-10 text-center">
			<p class="text-sm font-medium text-foreground">
				{search.trim() ? 'No matching applications found' : 'No accessible applications found'}
			</p>
			<p class="text-xs text-muted-foreground">
				{search.trim()
					? 'Clear the search filter to see all applications.'
					: 'Ask a tenant administrator if you expect access to a registered application.'}
			</p>
		</Card>
	{:else}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
			{#each apps as app (app.id)}
				{@const href = resolveLaunch(app.launch_url)}
				<Card class="justify-between gap-4 p-5">
					<div class="min-w-0 space-y-1.5">
						<div class="flex items-start justify-between gap-2">
							<div class="flex min-w-0 items-center gap-2.5">
								{#if app.icon_url}
									<img
										src={app.icon_url}
										alt=""
										class="h-10 w-10 shrink-0 rounded-lg border border-border object-cover"
									/>
								{/if}
								<h2 class="truncate text-base font-semibold text-foreground">{app.name}</h2>
							</div>
							<Badge variant="secondary" class="shrink-0">
								{formatAppKind(app.kind)}
							</Badge>
						</div>
						{#if app.launch_url}
							<p class="truncate text-xs text-muted-foreground" title={app.launch_url}>
								{app.launch_url}
							</p>
						{:else}
							<p class="truncate text-xs text-muted-foreground">Client: {app.app_id ?? app.id}</p>
						{/if}
					</div>

					<div class="flex items-center justify-between gap-2">
						{#if app.managed_rbac}
							<Badge variant="warning">App-managed roles</Badge>
						{:else}
							<span></span>
						{/if}
						{#if href}
							<Button {href} target="_blank" rel="noopener noreferrer" size="sm">
								<span>Open App</span>
								<ExternalLinkIcon class="size-3.5" aria-hidden="true" />
							</Button>
						{:else}
							<span class="text-xs text-muted-foreground">CLI / OAuth only</span>
						{/if}
					</div>
				</Card>
			{/each}
		</div>
	{/if}

	{#if total > limit}
		<DataTableControls
			idPrefix="portal-apps"
			{search}
			onSearchChange={() => {}}
			{total}
			{limit}
			{offset}
			onLimitChange={() => {}}
			onPageChange={(nextOffset) => {
				offset = nextOffset;
				loadApps();
			}}
			showPaginationOnly={true}
		/>
	{/if}
</div>
