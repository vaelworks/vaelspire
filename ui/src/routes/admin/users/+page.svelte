<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import SearchIcon from '@lucide/svelte/icons/search';
	import ShieldAlertIcon from '@lucide/svelte/icons/shield-alert';
	import DataTableControls from '$lib/components/DataTableControls.svelte';
	import SlideDrawer from '$lib/components/SlideDrawer.svelte';
	import { formatAccountKind } from '$lib/format';
	import {
		adminForensicLookup,
		assignRoleToUser,
		createScimUser,
		deleteAdminUser,
		getAdminUserDetail,
		listAdminUsersPaged,
		listRbacRolesPaged,
		restoreAdminUser,
		runAdminInactivitySweep,
		setUserAccountKind,
		updateAdminUserStatus,
		type AdminUserDetail,
		type AdminUserRow,
		type AppRole,
		type ForensicMatch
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
	let lifecycleReason = $state('');
	let lockMinutes = $state('');
	let confirmHardDelete = $state(false);

	// Forensic Lookup Drawer
	let forensicOpen = $state(false);
	let forensicKind = $state<'email' | 'phone' | 'pseudonym'>('email');
	let forensicQuery = $state('');
	let forensicComputedHash = $state<string | null>(null);
	let forensicMatches = $state<ForensicMatch[] | null>(null);

	function effectiveStatus(row: { lifecycle_status?: string; status: string }): string {
		return row.lifecycle_status || row.status || 'active';
	}

	function lifecycleVariant(
		st: string
	): 'success' | 'warning' | 'destructive' | 'secondary' | 'outline' {
		switch (st) {
			case 'active':
				return 'success';
			case 'locked':
				return 'warning';
			case 'banned':
			case 'disabled':
			case 'soft_deleted':
			case 'forgotten':
				return 'destructive';
			default:
				return 'outline';
		}
	}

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
		forensicOpen = false;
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
		lifecycleReason = user.status_reason ?? '';
		lockMinutes = '';
		confirmHardDelete = false;
		selectedRoleId = '';
		try {
			const [d, r] = await Promise.all([
				getAdminUserDetail(user.id),
				listRbacRolesPaged({ limit: 100 })
			]);
			detail = d;
			lifecycleReason = d.status_reason ?? '';
			roles = r.items;
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to load user details';
		} finally {
			detailLoading = false;
		}
	}

	async function handleSetLifecycle(next: 'active' | 'locked' | 'banned' | 'disabled') {
		if (!detail) return;
		confirmHardDelete = false;
		busy = true;
		drawerError = null;
		try {
			const parsedMins = Number(lockMinutes.trim());
			await updateAdminUserStatus(detail.id, next, {
				reason: lifecycleReason.trim(),
				...(next === 'locked' && parsedMins > 0 ? { lock_minutes: parsedMins } : {})
			});
			detail = await getAdminUserDetail(detail.id);
			notice = `Updated ${detail.email} to ${next}.`;
			await loadUsers();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to update lifecycle status';
		} finally {
			busy = false;
		}
	}

	async function handleRestoreUser() {
		if (!detail) return;
		busy = true;
		drawerError = null;
		try {
			await restoreAdminUser(detail.id);
			detail = await getAdminUserDetail(detail.id);
			notice = `Restored ${detail.email} to active.`;
			await loadUsers();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to restore user';
		} finally {
			busy = false;
		}
	}

	async function handleDeleteUser(mode: 'soft' | 'hard') {
		if (!detail) return;
		if (mode === 'hard' && !confirmHardDelete) {
			confirmHardDelete = true;
			return;
		}
		confirmHardDelete = false;
		busy = true;
		drawerError = null;
		try {
			const res = await deleteAdminUser(detail.id, mode, lifecycleReason.trim());
			detail = await getAdminUserDetail(detail.id);
			notice =
				mode === 'hard'
					? `PII forgotten for ${res.id} (status: ${res.status}).`
					: `Soft-deleted user ${res.id}.`;
			await loadUsers();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : `Failed to ${mode}-delete user`;
		} finally {
			busy = false;
		}
	}

	async function handleInactivitySweep() {
		busy = true;
		error = null;
		notice = null;
		try {
			const res = await runAdminInactivitySweep();
			notice = `Inactivity sweep completed (${res.disabled_count} account(s) disabled).`;
			await loadUsers();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to run inactivity sweep';
		} finally {
			busy = false;
		}
	}

	async function handleForensicLookup(event: SubmitEvent) {
		event.preventDefault();
		if (!forensicQuery.trim()) return;
		busy = true;
		drawerError = null;
		try {
			const trimmed = forensicQuery.trim();
			const isRawHex = /^[0-9a-f]{64}$/i.test(trimmed);
			const payload = isRawHex
				? { kind: forensicKind, hash: trimmed }
				: { kind: forensicKind, value: trimmed };
			const res = await adminForensicLookup(payload);
			forensicComputedHash = res.query_hash;
			forensicMatches = res.matches ?? [];
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Forensic lookup failed';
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
				Search, filter, manage lifecycle &amp; inactivity policies, and perform forensic hash
				lookups.
			</p>
		</div>
		<div class="flex flex-wrap gap-2">
			<Button
				variant="outline"
				onclick={() => {
					drawerError = null;
					forensicComputedHash = null;
					forensicMatches = null;
					forensicOpen = true;
				}}
			>
				<SearchIcon class="size-4" aria-hidden="true" />
				<span>Forensic Lookup</span>
			</Button>
			<Button variant="outline" disabled={busy} onclick={handleInactivitySweep}>
				<ShieldAlertIcon class="size-4" aria-hidden="true" />
				<span>Run Inactivity Sweep</span>
			</Button>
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
			searchPlaceholder="Search email, pseudonym, or name"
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
						{ value: 'all', label: 'All (non-erased)' },
						{ value: 'active', label: 'Active' },
						{ value: 'locked', label: 'Locked' },
						{ value: 'banned', label: 'Banned' },
						{ value: 'disabled', label: 'Disabled' },
						{ value: 'soft_deleted', label: 'Soft Deleted' },
						{ value: 'forgotten', label: 'Forgotten (GDPR)' }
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
							<TableHead>Identity</TableHead>
							<TableHead>Kind</TableHead>
							<TableHead>Lifecycle</TableHead>
							<TableHead>Last Activity</TableHead>
							<TableHead class="text-right">Actions</TableHead>
						</TableRow>
					</TableHeader>
					<TableBody>
						{#each users as u (u.id)}
							{@const st = effectiveStatus(u)}
							<TableRow>
								<TableCell>
									<div class="flex items-center gap-2.5">
										{#if u.avatar_url}
											<img
												src={u.avatar_url}
												alt=""
												class="h-8 w-8 shrink-0 rounded-lg border border-border object-cover"
											/>
										{/if}
										<div class="min-w-0">
											<div class="font-medium text-foreground">{u.email}</div>
											<div class="flex flex-wrap gap-2 text-xs text-muted-foreground">
												{#if u.pseudonym}
													<span class="font-mono">@{u.pseudonym}</span>
												{/if}
												{#if u.first_name || u.last_name}
													<span>{`${u.first_name ?? ''} ${u.last_name ?? ''}`.trim()}</span>
												{:else if u.display_name}
													<span>{u.display_name}</span>
												{/if}
											</div>
										</div>
									</div>
								</TableCell>
								<TableCell class="text-xs text-secondary-foreground">
									{formatAccountKind(u.account_kind)}
								</TableCell>
								<TableCell class="text-xs">
									<Badge variant={lifecycleVariant(st)}>
										{st}
									</Badge>
								</TableCell>
								<TableCell class="text-xs text-muted-foreground">
									{u.last_activity_at ?? u.last_login_at ?? u.created_at}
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
					{@const st = effectiveStatus(u)}
					<div class="space-y-2.5 py-3.5">
						<div class="flex items-start justify-between gap-2">
							<div class="min-w-0">
								<div class="text-sm font-medium break-all text-foreground">{u.email}</div>
								{#if u.pseudonym}
									<div class="font-mono text-xs text-muted-foreground">@{u.pseudonym}</div>
								{/if}
								{#if u.display_name}
									<div class="text-xs text-muted-foreground">{u.display_name}</div>
								{/if}
							</div>
							<Badge variant={lifecycleVariant(st)} class="shrink-0">
								{st}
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
	open={forensicOpen}
	title="Forensic Identity Lookup"
	subtitle="Match forgotten/deleted emails, E.164 phones, or pseudonyms using UPPERCASE SHA-256 hashes"
	error={drawerError}
	onClose={() => (forensicOpen = false)}
>
	<form onsubmit={handleForensicLookup} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="forensic-kind">Identifier Type</Label>
			<NativeSelect id="forensic-kind" bind:value={forensicKind}>
				<option value="email">Email address (or 64-hex SHA-256)</option>
				<option value="phone">Phone (E.164 or 64-hex SHA-256)</option>
				<option value="pseudonym">Pseudonym / Username (or 64-hex SHA-256)</option>
			</NativeSelect>
		</div>
		<div class="space-y-1.5">
			<Label for="forensic-query">Identifier or 64-hex SHA-256 Hash</Label>
			<Input
				id="forensic-query"
				required
				bind:value={forensicQuery}
				placeholder={forensicKind === 'phone' ? '+14155552671' : 'you@example.com or 64-hex hash'}
				class="font-mono"
			/>
		</div>
		<Button type="submit" disabled={busy} class="w-full">
			{busy ? 'Searching...' : 'Search Forensic Registry'}
		</Button>
	</form>

	{#if forensicComputedHash}
		<div class="mt-4 space-y-3">
			<Separator />
			<div class="text-xs">
				<div class="font-medium text-muted-foreground">Queried UPPERCASE SHA-256</div>
				<div class="mt-1 font-mono break-all text-foreground">{forensicComputedHash}</div>
			</div>
			{#if forensicMatches && forensicMatches.length === 0}
				<p class="text-xs text-muted-foreground">No forgotten or soft-deleted accounts match.</p>
			{:else if forensicMatches}
				<div class="space-y-2">
					{#each forensicMatches as m (m.id)}
						<div class="space-y-1 rounded-lg border border-border p-3 text-xs">
							<div class="flex items-center justify-between gap-2">
								<Badge variant="outline">{m.identity_kind}</Badge>
								<Badge variant={m.deletion_mode === 'hard' ? 'destructive' : 'warning'}>
									{m.deletion_mode}
								</Badge>
							</div>
							<div class="font-mono text-foreground">user_id: {m.user_id}</div>
							{#if m.reason}
								<div class="text-muted-foreground">reason: {m.reason}</div>
							{/if}
							<div class="text-muted-foreground">recorded: {m.recorded_at}</div>
						</div>
					{/each}
				</div>
			{/if}
		</div>
	{/if}
</SlideDrawer>

<SlideDrawer
	open={inspectOpen}
	title={detail ? detail.email : 'User Details'}
	subtitle="Inspect profile, lifecycle controls, deletion, and effective RBAC access"
	error={drawerError}
	onClose={() => (inspectOpen = false)}
>
	{#if detailLoading}
		<p role="status" aria-busy="true" class="text-sm text-muted-foreground">
			Loading account details...
		</p>
	{:else if detail}
		{@const st = effectiveStatus(detail)}
		{@const isForgotten =
			st === 'forgotten' || Boolean(detail.deleted_at && detail.deletion_mode === 'hard')}
		<div class="space-y-5">
			<div class="flex items-start justify-between gap-3">
				<div class="flex items-center gap-3">
					{#if detail.avatar_url}
						<img
							src={detail.avatar_url}
							alt=""
							class="h-12 w-12 shrink-0 rounded-xl border border-border object-cover"
						/>
					{/if}
					<div class="space-y-0.5 text-xs">
						<div class="font-medium text-foreground">
							{[detail.first_name, detail.middle_name, detail.last_name]
								.filter(Boolean)
								.join(' ') ||
								detail.display_name ||
								detail.email}
						</div>
						{#if detail.pseudonym}
							<div class="font-mono text-muted-foreground">@{detail.pseudonym}</div>
						{/if}
						<div class="text-muted-foreground">
							DOB: {detail.date_of_birth ?? 'n/a'} · Country: {detail.country ?? 'n/a'}
						</div>
					</div>
				</div>
				<Badge variant={lifecycleVariant(st)}>{st}</Badge>
			</div>

			{#if detail.status_reason || detail.locked_until || detail.last_activity_at}
				<div class="space-y-1 rounded-lg border border-border bg-muted/40 p-3 text-xs">
					{#if detail.status_reason}
						<div><span class="text-muted-foreground">Reason:</span> {detail.status_reason}</div>
					{/if}
					{#if detail.locked_until}
						<div>
							<span class="text-muted-foreground">Locked until:</span>
							{detail.locked_until}
						</div>
					{/if}
					{#if detail.last_activity_at}
						<div>
							<span class="text-muted-foreground">Last activity:</span>
							{detail.last_activity_at}
						</div>
					{/if}
				</div>
			{/if}

			<Separator />

			<div class="space-y-3">
				<div class="grid gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<Label for="lifecycle-reason">Lifecycle / Audit Reason</Label>
						<Input
							id="lifecycle-reason"
							bind:value={lifecycleReason}
							placeholder="Optional reason"
							disabled={busy || isForgotten}
						/>
					</div>
					<div class="space-y-1.5">
						<Label for="lock-minutes">Lock Duration (minutes, blank = indefinite)</Label>
						<Input
							id="lock-minutes"
							type="number"
							min={1}
							bind:value={lockMinutes}
							placeholder="e.g. 60"
							disabled={busy || isForgotten}
						/>
					</div>
				</div>

				<div class="flex flex-wrap gap-2">
					{#if st === 'soft_deleted'}
						<Button size="sm" variant="outline" disabled={busy} onclick={handleRestoreUser}>
							Restore Soft-Deleted Account
						</Button>
					{:else if !isForgotten}
						{#if st !== 'active'}
							<Button
								size="sm"
								variant="outline"
								disabled={busy}
								onclick={() => handleSetLifecycle('active')}
							>
								Activate
							</Button>
						{/if}
						<Button
							size="sm"
							variant="outline"
							disabled={busy}
							onclick={() => handleSetLifecycle('locked')}
						>
							Lock
						</Button>
						<Button
							size="sm"
							variant="outline"
							disabled={busy}
							onclick={() => handleSetLifecycle('disabled')}
						>
							Disable
						</Button>
						<Button
							size="sm"
							variant="destructive"
							disabled={busy}
							onclick={() => handleSetLifecycle('banned')}
						>
							Ban
						</Button>
					{/if}
				</div>

				{#if !isForgotten}
					<div class="flex flex-wrap gap-2 pt-1">
						{#if st !== 'soft_deleted'}
							<Button
								size="sm"
								variant="outline"
								disabled={busy}
								onclick={() => handleDeleteUser('soft')}
							>
								Soft Delete
							</Button>
						{/if}
						<Button
							size="sm"
							variant="destructive"
							disabled={busy}
							onclick={() => handleDeleteUser('hard')}
						>
							{confirmHardDelete
								? 'Confirm Hard Delete (GDPR Forget)'
								: 'Hard Delete (GDPR Forget)'}
						</Button>
						{#if confirmHardDelete}
							<Button
								size="sm"
								variant="outline"
								disabled={busy}
								onclick={() => (confirmHardDelete = false)}
							>
								Cancel
							</Button>
						{/if}
					</div>
				{/if}
			</div>

			<Separator />

			<div class="space-y-1.5">
				<Label for="detail-account-kind">Account Kind</Label>
				<NativeSelect
					id="detail-account-kind"
					value={detail.account_kind}
					onchange={handleChangeKind}
					disabled={busy || isForgotten}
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
					<div class="mb-1 font-medium text-secondary-foreground">
						Emails ({detail.emails?.length ?? 0})
					</div>
					<p class="text-muted-foreground">
						{detail.emails?.length ? detail.emails.map((e) => e.email).join(', ') : detail.email}
					</p>
				</div>
				<div>
					<div class="mb-1 font-medium text-secondary-foreground">
						Phones ({detail.phones?.length ?? 0})
					</div>
					<p class="text-muted-foreground">
						{detail.phones?.length ? detail.phones.map((p) => p.phone_e164).join(', ') : 'None'}
					</p>
				</div>
				<div>
					<div class="mb-1 font-medium text-secondary-foreground">
						Addresses ({detail.addresses?.length ?? 0})
					</div>
					<p class="text-muted-foreground">
						{detail.addresses?.length
							? detail.addresses.map((a) => `${a.label || a.city} (${a.tags.join('/')})`).join('; ')
							: 'None'}
					</p>
				</div>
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
