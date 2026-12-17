<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import DataTableControls from '$lib/components/DataTableControls.svelte';
	import SlideDrawer from '$lib/components/SlideDrawer.svelte';
	import {
		addGroupMember,
		assignRoleToGroup,
		createRbacGroup,
		listAdminUsersPaged,
		listGroupMembersPaged,
		listGroupRoles,
		listRbacGroupsPaged,
		listRbacRolesPaged,
		removeGroupMember,
		type AdminUserRow,
		type AppRole,
		type GroupMemberRow,
		type RbacGroup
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

	let groups = $state<RbacGroup[]>([]);
	let total = $state(0);
	let limit = $state(25);
	let offset = $state(0);
	let search = $state('');
	let sort = $state('name');
	let order = $state<'asc' | 'desc'>('asc');

	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let drawerError = $state<string | null>(null);
	let notice = $state<string | null>(null);

	let createOpen = $state(false);
	let groupName = $state('');
	let externalId = $state('');

	let manageOpen = $state(false);
	let manageLoading = $state(false);
	let activeGroup = $state<RbacGroup | null>(null);
	let members = $state<GroupMemberRow[]>([]);
	let memberTotal = $state(0);
	let memberOffset = $state(0);
	let memberLimit = $state(10);
	let assignedRoles = $state<AppRole[]>([]);
	let roles = $state<AppRole[]>([]);
	let selectedRoleId = $state('');
	let userSearch = $state('');
	let matchingUsers = $state<AdminUserRow[]>([]);
	let selectedUserId = $state('');
	let confirmRemoveId = $state<string | null>(null);

	async function loadGroups() {
		loading = true;
		error = null;
		try {
			const res = await listRbacGroupsPaged({ q: search, sort, order, limit, offset });
			groups = res.items;
			total = res.total;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load groups';
		} finally {
			loading = false;
		}
	}

	async function loadMembers() {
		if (!activeGroup) return;
		const res = await listGroupMembersPaged(activeGroup.id, {
			limit: memberLimit,
			offset: memberOffset
		});
		members = res.items;
		memberTotal = res.total;
	}

	async function searchUsersToAdd() {
		drawerError = null;
		try {
			const res = await listAdminUsersPaged({ q: userSearch, limit: 25 });
			matchingUsers = res.items;
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to search users';
		}
	}

	async function openManage(group: RbacGroup) {
		activeGroup = group;
		memberOffset = 0;
		selectedRoleId = '';
		selectedUserId = '';
		confirmRemoveId = null;
		drawerError = null;
		manageLoading = true;
		manageOpen = true;
		try {
			const [, groupRoles, roleRes, userRes] = await Promise.all([
				loadMembers(),
				listGroupRoles(group.id),
				listRbacRolesPaged({ limit: 100 }),
				listAdminUsersPaged({ limit: 25 })
			]);
			assignedRoles = groupRoles;
			roles = roleRes.items;
			matchingUsers = userRes.items;
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to load group details';
		} finally {
			manageLoading = false;
		}
	}

	function onTenantChanged() {
		offset = 0;
		manageOpen = false;
		createOpen = false;
		loadGroups();
	}

	onMount(() => {
		loadGroups();
		window.addEventListener('vaelspire-tenant-change', onTenantChanged);
	});

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('vaelspire-tenant-change', onTenantChanged);
		}
	});

	async function handleCreateGroup(event: SubmitEvent) {
		event.preventDefault();
		busy = true;
		drawerError = null;
		notice = null;
		try {
			await createRbacGroup(groupName.trim(), externalId.trim() || undefined);
			groupName = '';
			externalId = '';
			createOpen = false;
			notice = 'Group created.';
			await loadGroups();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to create group';
		} finally {
			busy = false;
		}
	}

	async function handleAssignRole(event: SubmitEvent) {
		event.preventDefault();
		if (!activeGroup || !selectedRoleId) return;
		busy = true;
		drawerError = null;
		try {
			await assignRoleToGroup(activeGroup.id, selectedRoleId);
			assignedRoles = await listGroupRoles(activeGroup.id);
			selectedRoleId = '';
			notice = `Role assigned to group '${activeGroup.name}'.`;
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to assign role to group';
		} finally {
			busy = false;
		}
	}

	async function handleAddMember(event: SubmitEvent) {
		event.preventDefault();
		if (!activeGroup || !selectedUserId) return;
		busy = true;
		drawerError = null;
		try {
			await addGroupMember(activeGroup.id, selectedUserId);
			selectedUserId = '';
			notice = 'Member added.';
			await loadMembers();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to add member';
		} finally {
			busy = false;
		}
	}

	async function handleRemoveMember(userId: string) {
		if (!activeGroup) return;
		if (confirmRemoveId !== userId) {
			confirmRemoveId = userId;
			return;
		}
		confirmRemoveId = null;
		busy = true;
		drawerError = null;
		try {
			await removeGroupMember(activeGroup.id, userId);
			await loadMembers();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to remove member';
		} finally {
			busy = false;
		}
	}
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Groups</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Organize users into groups and attach roles inherited by all members.
			</p>
		</div>
		<Button
			onclick={() => {
				drawerError = null;
				createOpen = true;
			}}
		>
			<PlusIcon class="size-4" aria-hidden="true" />
			<span>Create Group</span>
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
			idPrefix="groups"
			{search}
			searchPlaceholder="Search group name or external ID"
			onSearchChange={(val) => {
				search = val;
				offset = 0;
				loadGroups();
			}}
			sortOptions={[
				{ value: 'name', label: 'Name' },
				{ value: 'created_at', label: 'Created' }
			]}
			sortValue={sort}
			orderValue={order}
			onSortChange={(s, o) => {
				sort = s;
				order = o;
				offset = 0;
				loadGroups();
			}}
			{total}
			{limit}
			{offset}
			onLimitChange={(next) => {
				limit = next;
				offset = 0;
				loadGroups();
			}}
			onPageChange={() => {}}
			showControlsOnly={true}
		/>

		{#if loading}
			<div role="status" aria-busy="true" class="py-8 text-sm text-muted-foreground">
				Loading groups...
			</div>
		{:else if groups.length === 0}
			<div class="py-10 text-center text-sm text-muted-foreground">No groups found.</div>
		{:else}
			<div class="hidden md:block">
				<Table>
					<TableHeader>
						<TableRow>
							<TableHead>Name</TableHead>
							<TableHead>External ID</TableHead>
							<TableHead class="text-right">Actions</TableHead>
						</TableRow>
					</TableHeader>
					<TableBody>
						{#each groups as g (g.id)}
							<TableRow>
								<TableCell class="font-medium text-foreground">{g.name}</TableCell>
								<TableCell class="text-xs text-muted-foreground">
									{g.external_id ?? 'None'}
								</TableCell>
								<TableCell class="text-right">
									<Button variant="outline" size="sm" onclick={() => openManage(g)}>Manage</Button>
								</TableCell>
							</TableRow>
						{/each}
					</TableBody>
				</Table>
			</div>

			<div class="divide-y divide-border md:hidden">
				{#each groups as g (g.id)}
					<div class="flex items-center justify-between gap-3 py-3.5">
						<div class="min-w-0">
							<div class="font-medium break-all text-foreground">{g.name}</div>
							<div class="text-xs text-muted-foreground">{g.external_id ?? 'No external ID'}</div>
						</div>
						<Button variant="outline" size="sm" class="shrink-0" onclick={() => openManage(g)}>
							Manage
						</Button>
					</div>
				{/each}
			</div>
		{/if}

		<DataTableControls
			idPrefix="groups"
			{search}
			onSearchChange={() => {}}
			{total}
			{limit}
			{offset}
			onLimitChange={() => {}}
			onPageChange={(nextOffset) => {
				offset = nextOffset;
				loadGroups();
			}}
			showPaginationOnly={true}
		/>
	</Card>
</div>

<SlideDrawer
	open={createOpen}
	title="Create Group"
	subtitle="Create a tenant RBAC or SCIM group"
	error={drawerError}
	onClose={() => (createOpen = false)}
>
	<form onsubmit={handleCreateGroup} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="group-name">Group Name</Label>
			<Input
				id="group-name"
				type="text"
				required
				bind:value={groupName}
				placeholder="e.g. platform-engineers"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="group-ext-id">External ID (optional)</Label>
			<Input
				id="group-ext-id"
				type="text"
				bind:value={externalId}
				placeholder="Optional directory mapping ID"
			/>
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button variant="outline" onclick={() => (createOpen = false)}>Cancel</Button>
			<Button type="submit" disabled={busy}>
				{busy ? 'Creating...' : 'Create Group'}
			</Button>
		</div>
	</form>
</SlideDrawer>

<SlideDrawer
	open={manageOpen}
	title={activeGroup ? `Group: ${activeGroup.name}` : 'Manage Group'}
	subtitle="Inspect assigned roles and paginate members"
	error={drawerError}
	onClose={() => (manageOpen = false)}
>
	{#if manageLoading}
		<p role="status" aria-busy="true" class="text-sm text-muted-foreground">
			Loading group details...
		</p>
	{:else}
		<div class="space-y-5">
			<div class="space-y-2">
				<div class="text-xs font-medium text-secondary-foreground">
					Assigned Roles ({assignedRoles.length})
				</div>
				{#if assignedRoles.length === 0}
					<p class="text-xs text-muted-foreground">No roles assigned to this group yet.</p>
				{:else}
					<div class="flex flex-wrap gap-1.5">
						{#each assignedRoles as ar (ar.id)}
							<Badge variant="outline" class="text-[var(--vael-accent-text)]">
								{ar.app_id ? `${ar.app_id}: ` : ''}{ar.name}
							</Badge>
						{/each}
					</div>
				{/if}
			</div>

			<Separator />

			<form onsubmit={handleAssignRole} class="space-y-2.5">
				<Label for="group-role-select">Assign Role to Group</Label>
				<div class="flex gap-2">
					<NativeSelect id="group-role-select" bind:value={selectedRoleId}>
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

			<form onsubmit={handleAddMember} class="space-y-2.5">
				<Label for="group-user-search">Add User to Group</Label>
				<div class="flex gap-2">
					<Input
						id="group-user-search"
						type="search"
						bind:value={userSearch}
						placeholder="Filter users by email"
					/>
					<Button variant="outline" size="sm" class="shrink-0" onclick={searchUsersToAdd}>
						Find
					</Button>
				</div>
				<div class="flex gap-2">
					<NativeSelect aria-label="Select user to add" bind:value={selectedUserId}>
						<option value="">Choose user...</option>
						{#each matchingUsers as u (u.id)}
							<option value={u.id}>{u.email}</option>
						{/each}
					</NativeSelect>
					<Button type="submit" size="sm" disabled={busy || !selectedUserId} class="shrink-0">
						Add
					</Button>
				</div>
			</form>

			<Separator />

			<div class="space-y-3">
				<div class="text-xs font-medium text-secondary-foreground tabular-nums">
					Members ({memberTotal})
				</div>
				{#if members.length === 0}
					<p class="text-xs text-muted-foreground">No members in this group yet.</p>
				{:else}
					<ul class="divide-y divide-border">
						{#each members as m (m.user_id)}
							<li class="flex items-center justify-between gap-2 py-2 text-xs">
								<span class="truncate text-foreground">{m.email}</span>
								<Button
									variant="destructive"
									size="sm"
									disabled={busy}
									class="h-7 shrink-0 px-2"
									onclick={() => handleRemoveMember(m.user_id)}
								>
									{confirmRemoveId === m.user_id ? 'Confirm' : 'Remove'}
								</Button>
							</li>
						{/each}
					</ul>
					{#if memberTotal > memberLimit}
						<div class="flex justify-between pt-2 text-xs text-muted-foreground">
							<Button
								variant="outline"
								size="sm"
								disabled={memberOffset === 0}
								onclick={() => {
									memberOffset = Math.max(0, memberOffset - memberLimit);
									loadMembers();
								}}
							>
								Prev
							</Button>
							<Button
								variant="outline"
								size="sm"
								disabled={memberOffset + memberLimit >= memberTotal}
								onclick={() => {
									memberOffset += memberLimit;
									loadMembers();
								}}
							>
								Next
							</Button>
						</div>
					{/if}
				{/if}
			</div>
		</div>
	{/if}
</SlideDrawer>
