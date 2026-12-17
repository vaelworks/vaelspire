<script lang="ts">
	import { resolve } from '$app/paths';
	import { onMount } from 'svelte';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import DataTableControls from '$lib/components/DataTableControls.svelte';
	import SlideDrawer from '$lib/components/SlideDrawer.svelte';
	import {
		createTenant,
		getPortalMe,
		listTenantsPaged,
		setActiveAdminTenant,
		updateTenantStatus,
		type PortalMe,
		type TenantSummary
	} from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card } from '$lib/components/ui/card/index.js';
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

	let me = $state<PortalMe | null>(null);
	let tenants = $state<TenantSummary[]>([]);
	let total = $state(0);
	let limit = $state(25);
	let offset = $state(0);
	let search = $state('');
	let statusFilter = $state('all');
	let sort = $state('name');
	let order = $state<'asc' | 'desc'>('asc');

	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let drawerError = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let confirmSuspendId = $state<string | null>(null);

	let drawerOpen = $state(false);
	let newSlug = $state('');

	async function loadTenants() {
		loading = true;
		error = null;
		try {
			const [profile, pageRes] = await Promise.all([
				getPortalMe(),
				listTenantsPaged({
					q: search,
					status: statusFilter,
					sort,
					order,
					limit,
					offset
				})
			]);
			me = profile;
			tenants = pageRes.items;
			total = pageRes.total;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load platform tenants';
		} finally {
			loading = false;
		}
	}

	onMount(loadTenants);

	async function handleCreateTenant(event: SubmitEvent) {
		event.preventDefault();
		busy = true;
		drawerError = null;
		notice = null;
		try {
			const created = await createTenant(newSlug.trim().toLowerCase());
			newSlug = '';
			drawerOpen = false;
			notice = `Tenant '${created.slug}' created.`;
			await loadTenants();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to create tenant';
		} finally {
			busy = false;
		}
	}

	async function handleToggleStatus(t: TenantSummary) {
		if (t.status === 'active' && confirmSuspendId !== t.id) {
			confirmSuspendId = t.id;
			return;
		}
		confirmSuspendId = null;
		error = null;
		notice = null;
		const nextStatus = t.status === 'active' ? 'suspended' : 'active';
		try {
			await updateTenantStatus(t.id, nextStatus);
			notice = `Tenant '${t.slug}' set to ${nextStatus}.`;
			await loadTenants();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to update tenant status';
		}
	}

	function handleManageTenant(t: TenantSummary) {
		const isHome = me && t.slug === me.home_tenant.slug;
		setActiveAdminTenant(isHome ? '' : t.slug);
		window.location.href = resolve('/dashboard');
	}
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Platform Tenants</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Manage all tenant organizations across this Vaelspire deployment.
			</p>
		</div>
		<Button
			onclick={() => {
				drawerError = null;
				drawerOpen = true;
			}}
		>
			<PlusIcon class="size-4" aria-hidden="true" />
			<span>Create Tenant</span>
		</Button>
	</div>

	{#if error}
		<Alert variant="destructive">
			<AlertDescription>{error}</AlertDescription>
		</Alert>
	{/if}
	{#if notice}
		<Alert variant="success" role="status" aria-live="polite">
			<AlertDescription>{notice}</AlertDescription>
		</Alert>
	{/if}

	<Card class="gap-4 p-5">
		<DataTableControls
			idPrefix="tenants"
			{search}
			searchPlaceholder="Filter by tenant slug"
			onSearchChange={(val) => {
				search = val;
				offset = 0;
				loadTenants();
			}}
			filters={[
				{
					id: 'tenant-status-filter',
					label: 'Status',
					value: statusFilter,
					options: [
						{ value: 'all', label: 'All statuses' },
						{ value: 'active', label: 'Active' },
						{ value: 'suspended', label: 'Suspended' }
					],
					onChange: (val) => {
						statusFilter = val;
						offset = 0;
						loadTenants();
					}
				}
			]}
			sortOptions={[
				{ value: 'name', label: 'Slug' },
				{ value: 'status', label: 'Status' },
				{ value: 'created_at', label: 'Created' }
			]}
			sortValue={sort}
			orderValue={order}
			onSortChange={(s, o) => {
				sort = s;
				order = o;
				offset = 0;
				loadTenants();
			}}
			{total}
			{limit}
			{offset}
			onLimitChange={(next) => {
				limit = next;
				offset = 0;
				loadTenants();
			}}
			onPageChange={() => {}}
			showControlsOnly={true}
		/>

		{#if loading}
			<div role="status" aria-busy="true" class="py-8 text-sm text-muted-foreground">
				Loading tenants...
			</div>
		{:else if tenants.length === 0}
			<div class="py-10 text-center text-sm text-muted-foreground">
				No tenants match the current filter.
			</div>
		{:else}
			<div class="hidden md:block">
				<Table>
					<TableHeader>
						<TableRow>
							<TableHead>Tenant Slug</TableHead>
							<TableHead>Status</TableHead>
							<TableHead>Users</TableHead>
							<TableHead class="text-right">Actions</TableHead>
						</TableRow>
					</TableHeader>
					<TableBody>
						{#each tenants as t (t.id)}
							{@const isHome = me?.home_tenant.slug === t.slug}
							<TableRow>
								<TableCell class="font-medium text-foreground">
									{t.slug}
									{#if isHome}
										<Badge variant="warning" class="ml-2">Home</Badge>
									{/if}
								</TableCell>
								<TableCell class="text-xs">
									<Badge variant={t.status === 'active' ? 'success' : 'destructive'}>
										{t.status}
									</Badge>
								</TableCell>
								<TableCell class="text-secondary-foreground">{t.user_count}</TableCell>
								<TableCell class="space-x-2 text-right">
									<Button variant="outline" size="sm" onclick={() => handleManageTenant(t)}>
										Manage Tenant
									</Button>
									{#if !isHome}
										<Button
											variant={t.status === 'active' ? 'destructive' : 'outline'}
											size="sm"
											onclick={() => handleToggleStatus(t)}
										>
											{#if t.status === 'active'}
												{confirmSuspendId === t.id ? 'Confirm Suspend' : 'Suspend'}
											{:else}
												Activate
											{/if}
										</Button>
										{#if confirmSuspendId === t.id}
											<Button variant="outline" size="sm" onclick={() => (confirmSuspendId = null)}>
												Cancel
											</Button>
										{/if}
									{/if}
								</TableCell>
							</TableRow>
						{/each}
					</TableBody>
				</Table>
			</div>

			<div class="divide-y divide-border md:hidden">
				{#each tenants as t (t.id)}
					{@const isHome = me?.home_tenant.slug === t.slug}
					<div class="space-y-2.5 py-3.5">
						<div class="flex items-start justify-between gap-2">
							<div class="min-w-0 font-medium break-all text-foreground">
								{t.slug}
								{#if isHome}
									<Badge variant="warning" class="ml-1.5">Home</Badge>
								{/if}
							</div>
							<Badge variant={t.status === 'active' ? 'success' : 'destructive'} class="shrink-0">
								{t.status}
							</Badge>
						</div>
						<div class="text-xs text-muted-foreground tabular-nums">{t.user_count} users</div>
						<div class="flex flex-wrap gap-2">
							<Button variant="outline" size="sm" onclick={() => handleManageTenant(t)}>
								Manage Tenant
							</Button>
							{#if !isHome}
								<Button
									variant={t.status === 'active' ? 'destructive' : 'outline'}
									size="sm"
									onclick={() => handleToggleStatus(t)}
								>
									{#if t.status === 'active'}
										{confirmSuspendId === t.id ? 'Confirm Suspend' : 'Suspend'}
									{:else}
										Activate
									{/if}
								</Button>
							{/if}
						</div>
					</div>
				{/each}
			</div>
		{/if}

		<DataTableControls
			idPrefix="tenants"
			{search}
			onSearchChange={() => {}}
			{total}
			{limit}
			{offset}
			onLimitChange={() => {}}
			onPageChange={(nextOffset) => {
				offset = nextOffset;
				loadTenants();
			}}
			showPaginationOnly={true}
		/>
	</Card>
</div>

<SlideDrawer
	open={drawerOpen}
	title="Create Tenant"
	subtitle="Register a new isolated tenant workspace"
	error={drawerError}
	onClose={() => (drawerOpen = false)}
>
	<form onsubmit={handleCreateTenant} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="new-tenant-slug">Tenant Slug</Label>
			<Input
				id="new-tenant-slug"
				type="text"
				required
				pattern="[a-zA-Z0-9_-]+"
				bind:value={newSlug}
				placeholder="e.g. acme-corp"
			/>
			<p class="text-xs text-muted-foreground">
				Lowercase letters, digits, hyphens, or underscores (1–64 characters).
			</p>
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button variant="outline" onclick={() => (drawerOpen = false)}>Cancel</Button>
			<Button type="submit" disabled={busy}>
				{busy ? 'Creating...' : 'Create Tenant'}
			</Button>
		</div>
	</form>
</SlideDrawer>
