<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import DataTableControls from '$lib/components/DataTableControls.svelte';
	import SlideDrawer from '$lib/components/SlideDrawer.svelte';
	import { formatAccountKind } from '$lib/format';
	import {
		assignRoleToUser,
		createScimUser,
		getAdminUserDetail,
		listAdminUsersPaged,
		listRbacRolesPaged,
		setUserAccountKind,
		updateAdminUserStatus,
		type AdminUserDetail,
		type AdminUserRow,
		type AppRole
	} from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card } from '$lib/components/ui/card/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import { NativeSelect } from '$lib/components/ui/native-select/index.js';
	import { Separator } from '$lib/components/ui/separator/index.js';
	import {
		Table,
		TableBody,
		TableCell,
		TableHead,
		TableHeader,
		TableRow
	} from '$lib/components/ui/table/index.js';

	let users = $state<AdminUserRow[]>([]);
	let total = $state(0);
	let limit = $state(25);
	let offset = $state(0);
	let search = $state('');
	let statusFilter = $state('all');
	let kindFilter = $state('all');
	let sort = $state('email');
	let order = $state<'asc' | 'desc'>('asc');

	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let drawerError = $state<string | null>(null);
	let notice = $state<string | null>(null);

	let createOpen = $state(false);
	let newEmail = $state('');
	let newPassword = $state('');

	let inspectOpen = $state(false);
	let detail = $state<AdminUserDetail | null>(null);
	let detailLoading = $state(false);
	let roles = $state<AppRole[]>([]);
	let selectedRoleId = $state('');
	let confirmDisable = $state(false);

	async function loadUsers() {
		loading = true;
		error = null;
		try {
			const res = await listAdminUsersPaged({
				q: search,
				status: statusFilter,
				kind: kindFilter,
				sort,
				order,
				limit,
				offset
			});
			users = res.items;
			total = res.total;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load user directory';
		} finally {
			loading = false;
		}
	}

	function onTenantChanged() {
		offset = 0;
		inspectOpen = false;
		createOpen = false;
		loadUsers();
	}

	onMount(() => {
		loadUsers();
		window.addEventListener('vaelspire-tenant-change', onTenantChanged);
	});

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('vaelspire-tenant-change', onTenantChanged);
		}
	});

	async function handleCreateUser(event: SubmitEvent) {
		event.preventDefault();
		busy = true;
		drawerError = null;
		notice = null;
		try {
			await createScimUser(newEmail.trim(), newPassword);
			newEmail = '';
			newPassword = '';
			createOpen = false;
			notice = 'User account created.';
			await loadUsers();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to create user';
		} finally {
			busy = false;
		}
	}

	async function openInspect(user: AdminUserRow) {
		inspectOpen = true;
		detailLoading = true;
		drawerError = null;
		confirmDisable = false;
		selectedRoleId = '';
		try {
			const [d, r] = await Promise.all([
				getAdminUserDetail(user.id),
				listRbacRolesPaged({ limit: 100 })
			]);
			detail = d;
			roles = r.items;
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to load user details';
		} finally {
			detailLoading = false;
		}
	}

	async function handleToggleUserStatus() {
		if (!detail) return;
		if (detail.status === 'active' && !confirmDisable) {
			confirmDisable = true;
			return;
		}
		confirmDisable = false;
		const next = detail.status === 'active' ? 'disabled' : 'active';
		busy = true;
		drawerError = null;
		try {
			await updateAdminUserStatus(detail.id, next);
			detail = await getAdminUserDetail(detail.id);
			notice = `Updated ${detail.email} to ${next}.`;
			await loadUsers();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to update status';
		} finally {
			busy = false;
		}
	}

	async function handleChangeKind(event: Event) {
		if (!detail) return;
		const kind = (event.currentTarget as HTMLSelectElement).value as
			'human' | 'bot' | 'service_account';
		busy = true;
		drawerError = null;
		try {
			await setUserAccountKind(detail.id, kind);
			detail = await getAdminUserDetail(detail.id);
			notice = `Account kind updated to ${formatAccountKind(kind)}.`;
			await loadUsers();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to update account kind';
		} finally {
			busy = false;
		}
	}

	async function handleAssignRole(event: SubmitEvent) {
		event.preventDefault();
		if (!detail || !selectedRoleId) return;
		busy = true;
		drawerError = null;
		try {
			await assignRoleToUser(detail.id, selectedRoleId);
			detail = await getAdminUserDetail(detail.id);
			selectedRoleId = '';
			notice = 'Role assigned to user.';
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to assign role';
		} finally {
			busy = false;
		}
	}
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Users</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Search, filter, inspect effective access, and manage accounts in the active tenant.
			</p>
		</div>
		<Button
			onclick={() => {
				drawerError = null;
				createOpen = true;
			}}
		>
			<PlusIcon class="size-4" aria-hidden="true" />
			<span>Create User</span>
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
			idPrefix="users"
			{search}
			searchPlaceholder="Search email or display name"
			onSearchChange={(val) => {
				search = val;
				offset = 0;
				loadUsers();
			}}
			filters={[
				{
					id: 'user-status-filter',
					label: 'Status',
					value: statusFilter,
					options: [
						{ value: 'all', label: 'All statuses' },
						{ value: 'active', label: 'Active' },
						{ value: 'disabled', label: 'Disabled' }
					],
					onChange: (val) => {
						statusFilter = val;
						offset = 0;
						loadUsers();
					}
				},
				{
					id: 'user-kind-filter',
					label: 'Kind',
					value: kindFilter,
					options: [
						{ value: 'all', label: 'All kinds' },
						{ value: 'human', label: 'Human' },
						{ value: 'bot', label: 'Bot' },
						{ value: 'service_account', label: 'Service Account' }
					],
					onChange: (val) => {
						kindFilter = val;
						offset = 0;
						loadUsers();
					}
				}
			]}
			sortOptions={[
				{ value: 'email', label: 'Email' },
				{ value: 'created_at', label: 'Created' },
				{ value: 'status', label: 'Status' }
			]}
			sortValue={sort}
			orderValue={order}
			onSortChange={(s, o) => {
				sort = s;
				order = o;
				offset = 0;
				loadUsers();
			}}
			{total}
			{limit}
			{offset}
			onLimitChange={(next) => {
				limit = next;
				offset = 0;
				loadUsers();
			}}
			onPageChange={() => {}}
			showControlsOnly={true}
		/>

		{#if loading}
			<div role="status" aria-busy="true" class="py-8 text-sm text-muted-foreground">
				Loading users...
			</div>
		{:else if users.length === 0}
			<div class="py-10 text-center text-sm text-muted-foreground">
				No users match the current filter.
			</div>
		{:else}
			<div class="hidden md:block">
				<Table>
					<TableHeader>
						<TableRow>
							<TableHead>Email</TableHead>
							<TableHead>Kind</TableHead>
							<TableHead>Status</TableHead>
							<TableHead class="text-right">Actions</TableHead>
						</TableRow>
					</TableHeader>
					<TableBody>
						{#each users as u (u.id)}
							<TableRow>
								<TableCell>
									<div class="font-medium text-foreground">{u.email}</div>
									{#if u.display_name}
										<div class="text-xs text-muted-foreground">{u.display_name}</div>
									{/if}
								</TableCell>
								<TableCell class="text-xs text-secondary-foreground">
									{formatAccountKind(u.account_kind)}
								</TableCell>
								<TableCell class="text-xs">
									<Badge variant={u.status === 'active' ? 'success' : 'destructive'}>
										{u.status}
									</Badge>
								</TableCell>
								<TableCell class="text-right">
									<Button variant="outline" size="sm" onclick={() => openInspect(u)}>Manage</Button>
								</TableCell>
							</TableRow>
						{/each}
					</TableBody>
				</Table>
			</div>

			<div class="divide-y divide-border md:hidden">
				{#each users as u (u.id)}
					<div class="space-y-2.5 py-3.5">
						<div class="flex items-start justify-between gap-2">
							<div class="min-w-0">
								<div class="text-sm font-medium break-all text-foreground">{u.email}</div>
								{#if u.display_name}
									<div class="text-xs text-muted-foreground">{u.display_name}</div>
								{/if}
							</div>
							<Badge variant={u.status === 'active' ? 'success' : 'destructive'} class="shrink-0">
								{u.status}
							</Badge>
						</div>
						<div class="flex items-center justify-between gap-2">
							<span class="text-xs text-muted-foreground">{formatAccountKind(u.account_kind)}</span>
							<Button variant="outline" size="sm" onclick={() => openInspect(u)}>Manage</Button>
						</div>
					</div>
				{/each}
			</div>
		{/if}

		<DataTableControls
			idPrefix="users"
			{search}
			onSearchChange={() => {}}
			{total}
			{limit}
			{offset}
			onLimitChange={() => {}}
			onPageChange={(nextOffset) => {
				offset = nextOffset;
				loadUsers();
			}}
			showPaginationOnly={true}
		/>
	</Card>
</div>

<SlideDrawer
	open={createOpen}
	title="Create User"
	subtitle="Provision an account in the active tenant"
	error={drawerError}
	onClose={() => (createOpen = false)}
>
	<form onsubmit={handleCreateUser} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="create-user-email">Email Address</Label>
			<Input
				id="create-user-email"
				type="email"
				required
				bind:value={newEmail}
				placeholder="e.g. alice@example.com"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="create-user-password">Initial Password</Label>
			<Input
				id="create-user-password"
				type="password"
				required
				minlength={12}
				bind:value={newPassword}
				placeholder="Minimum 12 characters"
			/>
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button variant="outline" onclick={() => (createOpen = false)}>Cancel</Button>
			<Button type="submit" disabled={busy}>
				{busy ? 'Creating...' : 'Create User'}
			</Button>
		</div>
	</form>
</SlideDrawer>

<SlideDrawer
	open={inspectOpen}
	title={detail ? detail.email : 'User Details'}
	subtitle="Inspect effective roles, classification, and account status"
	error={drawerError}
	onClose={() => (inspectOpen = false)}
>
	{#if detailLoading}
		<p role="status" aria-busy="true" class="text-sm text-muted-foreground">
			Loading account details...
		</p>
	{:else if detail}
		<div class="space-y-5">
			<div class="flex flex-wrap items-center justify-between gap-3">
				<div>
					<div class="text-xs text-muted-foreground">Status</div>
					<div class="mt-0.5 text-sm font-medium text-foreground">{detail.status}</div>
				</div>
				<div class="flex gap-2">
					<Button
						variant={detail.status === 'active' ? 'destructive' : 'outline'}
						size="sm"
						disabled={busy}
						onclick={handleToggleUserStatus}
					>
						{#if detail.status === 'active'}
							{confirmDisable ? 'Confirm Disable' : 'Disable Account'}
						{:else}
							Enable Account
						{/if}
					</Button>
					{#if confirmDisable}
						<Button variant="outline" size="sm" onclick={() => (confirmDisable = false)}>
							Cancel
						</Button>
					{/if}
				</div>
			</div>

			<Separator />

			<div class="space-y-1.5">
				<Label for="detail-account-kind">Account Kind</Label>
				<NativeSelect
					id="detail-account-kind"
					value={detail.account_kind}
					onchange={handleChangeKind}
					disabled={busy}
				>
					<option value="human">Human</option>
					<option value="bot">Bot</option>
					<option value="service_account">Service Account</option>
				</NativeSelect>
			</div>

			<Separator />

			<form onsubmit={handleAssignRole} class="space-y-2.5">
				<Label for="assign-user-role">Assign Role</Label>
				<div class="flex gap-2">
					<NativeSelect id="assign-user-role" bind:value={selectedRoleId}>
						<option value="">Select role...</option>
						{#each roles as r (r.id)}
							<option value={r.id}>
								{r.app_id ? `${r.app_id}: ` : ''}{r.name}{r.managed_by_app ? ' (app-managed)' : ''}
							</option>
						{/each}
					</NativeSelect>
					<Button type="submit" size="sm" disabled={busy || !selectedRoleId} class="shrink-0">
						Assign
					</Button>
				</div>
			</form>

			<Separator />

			<div class="space-y-3 text-xs">
				<div>
					<div class="mb-1 font-medium text-secondary-foreground">Effective Roles</div>
					<p class="text-muted-foreground">
						{detail.roles.length ? detail.roles.join(', ') : 'None'}
					</p>
				</div>
				<div>
					<div class="mb-1 font-medium text-secondary-foreground">Effective Permissions</div>
					<p class="text-muted-foreground">
						{detail.permissions.length ? detail.permissions.join(', ') : 'None'}
					</p>
				</div>
				<div>
					<div class="mb-1 font-medium text-secondary-foreground">Groups</div>
					<p class="text-muted-foreground">
						{detail.groups.length ? detail.groups.join(', ') : 'None'}
					</p>
				</div>
			</div>
		</div>
	{/if}
</SlideDrawer>
