<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { Lock, Plus } from '@lucide/svelte';
	import DataTableControls from '$lib/components/DataTableControls.svelte';
	import SlideDrawer from '$lib/components/SlideDrawer.svelte';
	import {
		createRbacPermission,
		createRbacRole,
		deleteRbacPermission,
		deleteRbacRole,
		grantPermissionToRole,
		listAppRegistryPaged,
		listRbacPermissionsPaged,
		listRbacRolesPaged,
		listRolePermissions,
		revokePermissionFromRole,
		type AppPermission,
		type AppRegistryEntry,
		type AppRole
	} from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card, CardContent } from '$lib/components/ui/card/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import { NativeSelect } from '$lib/components/ui/native-select/index.js';
	import {
		Table,
		TableBody,
		TableCell,
		TableHead,
		TableHeader,
		TableRow
	} from '$lib/components/ui/table/index.js';
	import { Tabs, TabsList, TabsTrigger } from '$lib/components/ui/tabs/index.js';

	let tab = $state<'roles' | 'permissions'>('roles');
	let roles = $state<AppRole[]>([]);
	let permissions = $state<AppPermission[]>([]);
	let registry = $state<AppRegistryEntry[]>([]);

	let total = $state(0);
	let limit = $state(25);
	let offset = $state(0);
	let search = $state('');
	let appFilter = $state('');
	let managedFilter = $state('all');
	let sort = $state('name');
	let order = $state<'asc' | 'desc'>('asc');

	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let drawerError = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let confirmDeleteId = $state<string | null>(null);

	let createOpen = $state(false);
	let createName = $state('');
	let createAppId = $state('');
	let createDesc = $state('');

	let grantOpen = $state(false);
	let grantLoading = $state(false);
	let selectedRole = $state<AppRole | null>(null);
	let currentRolePerms = $state<AppPermission[]>([]);
	let allPerms = $state<AppPermission[]>([]);
	let grantPermId = $state('');

	const lockedAppsByPerms = $derived(
		new Set(registry.filter((a) => a.permissions_managed_by_app).map((a) => a.app_id))
	);
	const lockedAppsByRoles = $derived(
		new Set(registry.filter((a) => a.roles_managed_by_app).map((a) => a.app_id))
	);

	function isRoleLocked(r: AppRole): boolean {
		return Boolean(r.managed_by_app || (r.app_id && lockedAppsByRoles.has(r.app_id)));
	}

	function isPermLocked(p: AppPermission): boolean {
		return Boolean(p.managed_by_app || (p.app_id && lockedAppsByPerms.has(p.app_id)));
	}

	async function loadData() {
		loading = true;
		error = null;
		confirmDeleteId = null;
		try {
			const regRes = await listAppRegistryPaged({ limit: 100 });
			registry = regRes.items;
			const params = {
				q: search,
				app_id: appFilter || undefined,
				managed_by: managedFilter,
				sort,
				order,
				limit,
				offset
			};
			if (tab === 'roles') {
				const res = await listRbacRolesPaged(params);
				roles = res.items;
				total = res.total;
			} else {
				const res = await listRbacPermissionsPaged(params);
				permissions = res.items;
				total = res.total;
			}
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load RBAC definitions';
		} finally {
			loading = false;
		}
	}

	function onTenantChanged() {
		offset = 0;
		createOpen = false;
		grantOpen = false;
		loadData();
	}

	onMount(() => {
		loadData();
		window.addEventListener('vaelspire-tenant-change', onTenantChanged);
	});

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('vaelspire-tenant-change', onTenantChanged);
		}
	});

	function switchTab(next: string) {
		if (next !== 'roles' && next !== 'permissions') return;
		if (tab === next) return;
		tab = next;
		offset = 0;
		error = null;
		notice = null;
		confirmDeleteId = null;
		loadData();
	}

	async function handleCreate(event: SubmitEvent) {
		event.preventDefault();
		busy = true;
		drawerError = null;
		notice = null;
		try {
			if (tab === 'roles') {
				await createRbacRole(createName.trim(), createAppId.trim() || undefined, createDesc.trim());
				notice = `Role '${createName.trim()}' created.`;
			} else {
				await createRbacPermission(
					createName.trim(),
					createAppId.trim() || undefined,
					createDesc.trim()
				);
				notice = `Permission '${createName.trim()}' created.`;
			}
			createName = '';
			createAppId = '';
			createDesc = '';
			createOpen = false;
			await loadData();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Create failed';
		} finally {
			busy = false;
		}
	}

	async function handleDeleteRole(r: AppRole) {
		if (confirmDeleteId !== r.id) {
			confirmDeleteId = r.id;
			return;
		}
		confirmDeleteId = null;
		busy = true;
		error = null;
		notice = null;
		try {
			await deleteRbacRole(r.id);
			notice = `Deleted role '${r.name}'.`;
			await loadData();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Delete failed';
		} finally {
			busy = false;
		}
	}

	async function handleDeletePerm(p: AppPermission) {
		if (confirmDeleteId !== p.id) {
			confirmDeleteId = p.id;
			return;
		}
		confirmDeleteId = null;
		busy = true;
		error = null;
		notice = null;
		try {
			await deleteRbacPermission(p.id);
			notice = `Deleted permission '${p.name}'.`;
			await loadData();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Delete failed';
		} finally {
			busy = false;
		}
	}

	async function openGrantDrawer(role: AppRole) {
		selectedRole = role;
		grantPermId = '';
		drawerError = null;
		grantLoading = true;
		grantOpen = true;
		try {
			const [current, permsPage] = await Promise.all([
				listRolePermissions(role.id),
				listRbacPermissionsPaged({ limit: 100 })
			]);
			currentRolePerms = current;
			allPerms = permsPage.items;
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to load permissions';
		} finally {
			grantLoading = false;
		}
	}

	async function handleGrant(event: SubmitEvent) {
		event.preventDefault();
		if (!selectedRole || !grantPermId) return;
		busy = true;
		drawerError = null;
		try {
			await grantPermissionToRole(selectedRole.id, grantPermId);
			currentRolePerms = await listRolePermissions(selectedRole.id);
			grantPermId = '';
			notice = `Granted permission to '${selectedRole.name}'.`;
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to grant permission';
		} finally {
			busy = false;
		}
	}

	async function handleRevoke(permId: string) {
		if (!selectedRole || !permId) return;
		busy = true;
		drawerError = null;
		try {
			await revokePermissionFromRole(selectedRole.id, permId);
			currentRolePerms = await listRolePermissions(selectedRole.id);
			notice = `Revoked permission from '${selectedRole.name}'.`;
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to revoke permission';
		} finally {
			busy = false;
		}
	}

	const appOptions = $derived([
		{ value: '', label: 'All scopes' },
		{ value: '__org__', label: 'Org-wide only' },
		...registry.map((a) => ({ value: a.app_id, label: a.display_name || a.app_id }))
	]);

	const hasAnyLocked = $derived(roles.some(isRoleLocked) || permissions.some(isPermLocked));
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Roles &amp; Permissions</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Manage RBAC definitions or inspect read-only scopes synced directly by applications.
			</p>
		</div>
		<Button
			onclick={() => {
				drawerError = null;
				createOpen = true;
			}}
		>
			<Plus class="size-4" />
			{tab === 'roles' ? 'Create Role' : 'Create Permission'}
		</Button>
	</div>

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

	{#if hasAnyLocked}
		<p class="text-xs text-muted-foreground">
			Entries badged <Badge variant="warning">Managed by app</Badge> are controlled by their application
			sync feed; you can assign locked roles to users and groups, while manual edits remain locked.
		</p>
	{/if}

	<Tabs value={tab} onValueChange={switchTab}>
		<TabsList>
			<TabsTrigger value="roles">Roles</TabsTrigger>
			<TabsTrigger value="permissions">Permissions</TabsTrigger>
		</TabsList>
	</Tabs>

	<Card>
		<CardContent class="space-y-4">
			<DataTableControls
				idPrefix="rbac"
				{search}
				searchPlaceholder={tab === 'roles'
					? 'Filter role name or app ID'
					: 'Filter permission name or app ID'}
				onSearchChange={(val) => {
					search = val;
					offset = 0;
					loadData();
				}}
				filters={[
					{
						id: 'rbac-app-filter',
						label: 'Application',
						value: appFilter,
						options: appOptions,
						onChange: (val) => {
							appFilter = val;
							offset = 0;
							loadData();
						}
					},
					{
						id: 'rbac-managed-filter',
						label: 'Ownership',
						value: managedFilter,
						options: [
							{ value: 'all', label: 'All' },
							{ value: 'app', label: 'App-managed' },
							{ value: 'admin', label: 'Admin-defined' }
						],
						onChange: (val) => {
							managedFilter = val;
							offset = 0;
							loadData();
						}
					}
				]}
				sortOptions={[
					{ value: 'name', label: 'Name' },
					{ value: 'app_id', label: 'Application' },
					{ value: 'managed_by_app', label: 'Ownership' }
				]}
				sortValue={sort}
				orderValue={order}
				onSortChange={(s, o) => {
					sort = s;
					order = o;
					offset = 0;
					loadData();
				}}
				{total}
				{limit}
				{offset}
				onLimitChange={(next) => {
					limit = next;
					offset = 0;
					loadData();
				}}
				onPageChange={() => {}}
				showControlsOnly={true}
			/>

			{#if loading}
				<div role="status" aria-busy="true" class="py-8 text-sm text-muted-foreground">
					Loading RBAC definitions...
				</div>
			{:else if tab === 'roles'}
				{#if roles.length === 0}
					<div class="py-10 text-center text-sm text-muted-foreground">
						No roles match the filter.
					</div>
				{:else}
					<div class="hidden md:block">
						<Table>
							<TableHeader>
								<TableRow>
									<TableHead>Role</TableHead>
									<TableHead>Scope</TableHead>
									<TableHead>Ownership</TableHead>
									<TableHead class="text-right">Actions</TableHead>
								</TableRow>
							</TableHeader>
							<TableBody>
								{#each roles as r (r.id)}
									{@const locked = isRoleLocked(r)}
									<TableRow>
										<TableCell>
											<div class="font-medium text-foreground">{r.name}</div>
											{#if r.description}
												<div class="text-xs text-muted-foreground">{r.description}</div>
											{/if}
										</TableCell>
										<TableCell class="text-xs text-muted-foreground">
											{r.app_id ?? 'org-wide'}
										</TableCell>
										<TableCell>
											{#if locked}
												<Badge variant="warning">
													<Lock class="size-3" />
													Managed by {r.app_id ?? 'app'}
												</Badge>
											{:else}
												<span class="text-xs text-muted-foreground">Admin</span>
											{/if}
										</TableCell>
										<TableCell class="space-x-2 text-right">
											<Button
												variant="outline"
												size="sm"
												disabled={locked || busy}
												onclick={() => openGrantDrawer(r)}
												title={locked
													? 'Permissions on app-managed roles are synced by the app'
													: 'Attach or detach permissions'}
											>
												Permissions
											</Button>
											<Button
												variant="destructive"
												size="sm"
												disabled={locked || busy}
												onclick={() => handleDeleteRole(r)}
												title={locked
													? 'App-managed roles cannot be removed manually'
													: 'Delete role'}
											>
												{confirmDeleteId === r.id ? 'Confirm Delete' : 'Delete'}
											</Button>
										</TableCell>
									</TableRow>
								{/each}
							</TableBody>
						</Table>
					</div>

					<div class="divide-y divide-border md:hidden">
						{#each roles as r (r.id)}
							{@const locked = isRoleLocked(r)}
							<div class="space-y-2 py-3.5">
								<div class="flex items-start justify-between gap-2">
									<div class="min-w-0">
										<div class="font-medium break-all text-foreground">{r.name}</div>
										<div class="text-xs text-muted-foreground">{r.app_id ?? 'org-wide'}</div>
									</div>
									{#if locked}
										<Badge variant="warning" class="shrink-0">
											Managed by {r.app_id ?? 'app'}
										</Badge>
									{/if}
								</div>
								<div class="flex flex-wrap gap-2">
									<Button
										variant="outline"
										size="sm"
										disabled={locked || busy}
										onclick={() => openGrantDrawer(r)}
									>
										Permissions
									</Button>
									<Button
										variant="destructive"
										size="sm"
										disabled={locked || busy}
										onclick={() => handleDeleteRole(r)}
									>
										{confirmDeleteId === r.id ? 'Confirm Delete' : 'Delete'}
									</Button>
								</div>
							</div>
						{/each}
					</div>
				{/if}
			{:else if permissions.length === 0}
				<div class="py-10 text-center text-sm text-muted-foreground">
					No permissions match the filter.
				</div>
			{:else}
				<div class="hidden md:block">
					<Table>
						<TableHeader>
							<TableRow>
								<TableHead>Permission</TableHead>
								<TableHead>Scope</TableHead>
								<TableHead>Ownership</TableHead>
								<TableHead class="text-right">Actions</TableHead>
							</TableRow>
						</TableHeader>
						<TableBody>
							{#each permissions as p (p.id)}
								{@const locked = isPermLocked(p)}
								<TableRow>
									<TableCell>
										<div class="font-medium text-foreground">{p.name}</div>
										{#if p.description}
											<div class="text-xs text-muted-foreground">{p.description}</div>
										{/if}
									</TableCell>
									<TableCell class="text-xs text-muted-foreground">
										{p.app_id ?? 'org-wide'}
									</TableCell>
									<TableCell>
										{#if locked}
											<Badge variant="warning">
												<Lock class="size-3" />
												Managed by {p.app_id ?? 'app'}
											</Badge>
										{:else}
											<span class="text-xs text-muted-foreground">Admin</span>
										{/if}
									</TableCell>
									<TableCell class="text-right">
										<Button
											variant="destructive"
											size="sm"
											disabled={locked || busy}
											onclick={() => handleDeletePerm(p)}
											title={locked
												? 'App-managed permissions cannot be deleted manually'
												: 'Delete permission'}
										>
											{confirmDeleteId === p.id ? 'Confirm Delete' : 'Delete'}
										</Button>
									</TableCell>
								</TableRow>
							{/each}
						</TableBody>
					</Table>
				</div>

				<div class="divide-y divide-border md:hidden">
					{#each permissions as p (p.id)}
						{@const locked = isPermLocked(p)}
						<div class="space-y-2 py-3.5">
							<div class="flex items-start justify-between gap-2">
								<div class="min-w-0">
									<div class="font-medium break-all text-foreground">{p.name}</div>
									<div class="text-xs text-muted-foreground">{p.app_id ?? 'org-wide'}</div>
								</div>
								{#if locked}
									<Badge variant="warning" class="shrink-0">
										Managed by {p.app_id ?? 'app'}
									</Badge>
								{/if}
							</div>
							<Button
								variant="destructive"
								size="sm"
								disabled={locked || busy}
								onclick={() => handleDeletePerm(p)}
							>
								{confirmDeleteId === p.id ? 'Confirm Delete' : 'Delete'}
							</Button>
						</div>
					{/each}
				</div>
			{/if}

			<DataTableControls
				idPrefix="rbac"
				{search}
				onSearchChange={() => {}}
				{total}
				{limit}
				{offset}
				onLimitChange={() => {}}
				onPageChange={(nextOffset) => {
					offset = nextOffset;
					loadData();
				}}
				showPaginationOnly={true}
			/>
		</CardContent>
	</Card>
</div>

<SlideDrawer
	open={createOpen}
	title={tab === 'roles' ? 'Create Role' : 'Create Permission'}
	subtitle="Scopes unlocked for manual admin control"
	error={drawerError}
	onClose={() => (createOpen = false)}
>
	<form onsubmit={handleCreate} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="rbac-create-name">Name</Label>
			<Input
				id="rbac-create-name"
				type="text"
				required
				bind:value={createName}
				placeholder={tab === 'roles' ? 'e.g. billing-editor' : 'e.g. invoices:write'}
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="rbac-create-appid">Application ID (optional)</Label>
			<Input
				id="rbac-create-appid"
				type="text"
				bind:value={createAppId}
				placeholder="Leave empty for org-wide"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="rbac-create-desc">Description (optional)</Label>
			<Input
				id="rbac-create-desc"
				type="text"
				bind:value={createDesc}
				placeholder="Brief purpose"
			/>
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button type="button" variant="outline" onclick={() => (createOpen = false)}>Cancel</Button>
			<Button type="submit" disabled={busy}>{busy ? 'Saving...' : 'Create'}</Button>
		</div>
	</form>
</SlideDrawer>

<SlideDrawer
	open={grantOpen}
	title={selectedRole ? `Permissions for ${selectedRole.name}` : 'Role Permissions'}
	subtitle="Attach or detach permissions on this role"
	error={drawerError}
	onClose={() => (grantOpen = false)}
>
	{#if grantLoading}
		<p role="status" aria-busy="true" class="text-sm text-muted-foreground">
			Loading role permissions...
		</p>
	{:else}
		<div class="space-y-6">
			<div class="space-y-2 border-b border-border pb-4">
				<div class="text-xs font-medium text-muted-foreground">
					Current Permissions ({currentRolePerms.length})
				</div>
				{#if currentRolePerms.length === 0}
					<p class="text-xs text-muted-foreground">No permissions granted to this role yet.</p>
				{:else}
					<ul class="divide-y divide-border">
						{#each currentRolePerms as cp (cp.id)}
							<li class="flex items-center justify-between gap-2 py-2 text-xs">
								<span class="truncate text-foreground">
									{cp.app_id ? `${cp.app_id}: ` : ''}{cp.name}
								</span>
								<Button
									variant="destructive"
									size="sm"
									disabled={busy}
									onclick={() => handleRevoke(cp.id)}
									class="shrink-0"
								>
									Revoke
								</Button>
							</li>
						{/each}
					</ul>
				{/if}
			</div>

			<form onsubmit={handleGrant} class="space-y-4">
				<div class="space-y-1.5">
					<Label for="grant-perm-select">Grant Permission</Label>
					<NativeSelect id="grant-perm-select" bind:value={grantPermId}>
						<option value="">Select permission...</option>
						{#each allPerms as p (p.id)}
							<option value={p.id}>{p.app_id ? `${p.app_id}: ` : ''}{p.name}</option>
						{/each}
					</NativeSelect>
				</div>
				<div class="flex justify-end gap-2">
					<Button type="submit" size="sm" disabled={busy || !grantPermId}>Grant Permission</Button>
				</div>
			</form>
		</div>
	{/if}
</SlideDrawer>
