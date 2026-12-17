<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { Copy, ImageIcon, Lock, Plus, RefreshCw, Upload } from '@lucide/svelte';
	import DataTableControls from '$lib/components/DataTableControls.svelte';
	import SlideDrawer from '$lib/components/SlideDrawer.svelte';
	import {
		createOidcClient,
		createProxyApp,
		deleteAdminAppIcon,
		deleteOidcClient,
		deleteProxyApp,
		listAppRegistryPaged,
		listOidcClientsPaged,
		listProxyAppsPaged,
		syncAppRbac,
		updateOidcClientLifecycle,
		uploadAdminAppIcon,
		type AppRegistryEntry,
		type OidcClientSummary,
		type ProxyApp
	} from '$lib/api';
	import { Alert, AlertDescription, AlertTitle } from '$lib/components/ui/alert/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card, CardContent } from '$lib/components/ui/card/index.js';
	import { Checkbox } from '$lib/components/ui/checkbox/index.js';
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
	import { Tabs, TabsList, TabsTrigger } from '$lib/components/ui/tabs/index.js';
	import { Textarea } from '$lib/components/ui/textarea/index.js';

	let tab = $state<'oidc' | 'proxy' | 'registry'>('oidc');
	let clients = $state<OidcClientSummary[]>([]);
	let proxyApps = $state<ProxyApp[]>([]);
	let registry = $state<AppRegistryEntry[]>([]);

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
	let issuedSecret = $state<{ clientId: string; secret: string } | null>(null);
	let confirmDeleteId = $state<string | null>(null);

	let oidcDrawerOpen = $state(false);
	let clientId = $state('');
	let clientName = $state('');
	let confidential = $state(true);
	let redirectUrisText = $state('');
	let scopesText = $state('openid email profile');
	let requirePkce = $state(true);

	let proxyDrawerOpen = $state(false);
	let proxySlug = $state('');
	let proxyName = $state('');
	let proxyHost = $state('');
	let proxyPrefix = $state('/');
	let proxyAppId = $state('');
	let proxyRoles = $state('');
	let proxyGroups = $state('');
	let proxySkipPaths = $state('');
	let proxyUpstreamUrl = $state('');
	let proxyAllowBots = $state(true);

	let syncDrawerOpen = $state(false);
	let syncAppId = $state('');
	let syncDisplayName = $state('');
	let syncLaunchUrl = $state('');
	let syncManagePerms = $state(true);
	let syncManageRoles = $state(false);
	let syncPermsText = $state('');
	let syncRolesText = $state('');

	let iconDrawerOpen = $state(false);
	let iconAppId = $state('');
	let iconAppName = $state('');
	let iconCurrentUrl = $state<string | null>(null);

	function openIconDrawer(id: string, name: string, currentUrl?: string | null) {
		drawerError = null;
		iconAppId = id;
		iconAppName = name || id;
		iconCurrentUrl = currentUrl ?? null;
		iconDrawerOpen = true;
	}

	async function handleUploadAppIcon(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		if (!file || !iconAppId) return;
		busy = true;
		drawerError = null;
		notice = null;
		try {
			const res = await uploadAdminAppIcon(iconAppId, file);
			iconCurrentUrl = res.icon_url;
			notice = `Updated 256×256 PNG icon for '${iconAppId}'.`;
			await loadData();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to upload app icon';
		} finally {
			input.value = '';
			busy = false;
		}
	}

	async function handleRemoveAppIcon() {
		if (!iconAppId) return;
		busy = true;
		drawerError = null;
		notice = null;
		try {
			await deleteAdminAppIcon(iconAppId);
			iconCurrentUrl = null;
			notice = `Removed custom icon for '${iconAppId}'.`;
			await loadData();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to remove app icon';
		} finally {
			busy = false;
		}
	}

	async function loadData() {
		loading = true;
		error = null;
		confirmDeleteId = null;
		try {
			if (tab === 'oidc') {
				const res = await listOidcClientsPaged({ q: search, sort, order, limit, offset });
				clients = res.items;
				total = res.total;
			} else if (tab === 'proxy') {
				const res = await listProxyAppsPaged({ q: search, sort, order, limit, offset });
				proxyApps = res.items;
				total = res.total;
			} else {
				const res = await listAppRegistryPaged({ q: search, limit, offset });
				registry = res.items;
				total = res.total;
			}
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load applications';
		} finally {
			loading = false;
		}
	}

	function onTenantChanged() {
		offset = 0;
		oidcDrawerOpen = false;
		proxyDrawerOpen = false;
		syncDrawerOpen = false;
		iconDrawerOpen = false;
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
		if (next !== 'oidc' && next !== 'proxy' && next !== 'registry') return;
		if (tab === next) return;
		tab = next;
		offset = 0;
		search = '';
		error = null;
		notice = null;
		issuedSecret = null;
		confirmDeleteId = null;
		sort = next === 'registry' ? 'app_id' : 'name';
		loadData();
	}

	function splitCsv(raw: string): string[] {
		return raw
			.split(',')
			.map((s) => s.trim())
			.filter(Boolean);
	}

	async function handleCreateOidc(event: SubmitEvent) {
		event.preventDefault();
		busy = true;
		drawerError = null;
		notice = null;
		issuedSecret = null;
		try {
			const res = await createOidcClient({
				client_id: clientId.trim(),
				name: clientName.trim(),
				confidential,
				redirect_uris: splitCsv(redirectUrisText),
				allowed_scopes: scopesText
					.split(/\s+/)
					.map((s) => s.trim())
					.filter(Boolean),
				require_pkce: requirePkce
			});
			if (res.client_secret) {
				issuedSecret = { clientId: res.client_id, secret: res.client_secret };
			}
			clientId = '';
			clientName = '';
			redirectUrisText = '';
			oidcDrawerOpen = false;
			notice = `Registered OIDC client '${res.client_id}'.`;
			await loadData();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to create OIDC client';
		} finally {
			busy = false;
		}
	}

	async function handleToggleSuspend(c: OidcClientSummary) {
		busy = true;
		error = null;
		try {
			await updateOidcClientLifecycle(c.client_id, { suspended: !c.suspended });
			notice = `${c.client_id} ${c.suspended ? 'activated' : 'suspended'}.`;
			await loadData();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to update client';
		} finally {
			busy = false;
		}
	}

	async function handleDeleteClient(id: string) {
		if (confirmDeleteId !== id) {
			confirmDeleteId = id;
			return;
		}
		confirmDeleteId = null;
		busy = true;
		error = null;
		try {
			await deleteOidcClient(id);
			notice = `Deleted OIDC client '${id}'.`;
			await loadData();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to delete client';
		} finally {
			busy = false;
		}
	}

	async function handleCreateProxy(event: SubmitEvent) {
		event.preventDefault();
		busy = true;
		drawerError = null;
		notice = null;
		try {
			await createProxyApp({
				slug: proxySlug.trim().toLowerCase(),
				name: proxyName.trim(),
				external_host: proxyHost.trim().toLowerCase(),
				path_prefix: proxyPrefix.trim() || '/',
				app_id: proxyAppId.trim() || null,
				required_roles: splitCsv(proxyRoles),
				required_groups: splitCsv(proxyGroups),
				skip_paths: splitCsv(proxySkipPaths),
				upstream_url: proxyUpstreamUrl.trim(),
				enabled: true,
				allow_bots: proxyAllowBots
			});
			proxySlug = '';
			proxyName = '';
			proxyHost = '';
			proxyUpstreamUrl = '';
			proxyAppId = '';
			proxyDrawerOpen = false;
			notice = 'Protected site created.';
			await loadData();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to create protected site';
		} finally {
			busy = false;
		}
	}

	async function handleDeleteProxy(id: string) {
		if (confirmDeleteId !== id) {
			confirmDeleteId = id;
			return;
		}
		confirmDeleteId = null;
		busy = true;
		error = null;
		try {
			await deleteProxyApp(id);
			notice = 'Protected site deleted.';
			await loadData();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to delete protected site';
		} finally {
			busy = false;
		}
	}

	function openSyncFor(entry?: AppRegistryEntry) {
		drawerError = null;
		syncAppId = entry?.app_id ?? '';
		syncDisplayName = entry?.display_name ?? '';
		syncLaunchUrl = entry?.launch_url ?? '';
		syncManagePerms = entry?.permissions_managed_by_app ?? true;
		syncManageRoles = entry?.roles_managed_by_app ?? false;
		syncDrawerOpen = true;
	}

	async function handleRunSync(event: SubmitEvent) {
		event.preventDefault();
		busy = true;
		drawerError = null;
		notice = null;
		try {
			const perms = syncPermsText
				.split(',')
				.map((s) => s.trim())
				.filter(Boolean)
				.map((name) => ({ name }));
			const roles = syncRolesText
				.split('\n')
				.map((line) => line.trim())
				.filter(Boolean)
				.map((line) => {
					const [namePart, permsPart] = line.split('=');
					return {
						name: (namePart ?? '').trim(),
						permissions: (permsPart ?? '')
							.split(',')
							.map((p) => p.trim())
							.filter(Boolean)
					};
				});
			const res = await syncAppRbac(syncAppId.trim(), {
				display_name: syncDisplayName.trim() || undefined,
				launch_url: syncLaunchUrl.trim() || undefined,
				manage_permissions: syncManagePerms,
				manage_roles: syncManageRoles,
				permissions: perms,
				roles
			});
			syncDrawerOpen = false;
			notice = `Synced ${res.synced_permissions} permissions and ${res.synced_roles} roles for '${syncAppId.trim()}'.`;
			await loadData();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to sync app RBAC';
		} finally {
			busy = false;
		}
	}

	async function copySecret() {
		if (!issuedSecret) return;
		await navigator.clipboard?.writeText(issuedSecret.secret).catch(() => {});
		notice = 'Client secret copied to clipboard.';
	}
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Applications</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Manage OIDC clients, protected sites, and declarative app RBAC synchronization.
			</p>
		</div>
		<div class="flex flex-wrap gap-2">
			{#if tab === 'oidc'}
				<Button
					onclick={() => {
						drawerError = null;
						oidcDrawerOpen = true;
					}}
				>
					<Plus class="size-4" />
					Register OIDC Client
				</Button>
			{:else if tab === 'proxy'}
				<Button
					onclick={() => {
						drawerError = null;
						proxyDrawerOpen = true;
					}}
				>
					<Plus class="size-4" />
					Add Protected Site
				</Button>
			{:else}
				<Button onclick={() => openSyncFor()}>
					<RefreshCw class="size-4" />
					Sync App RBAC
				</Button>
			{/if}
		</div>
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
	{#if issuedSecret}
		<Alert variant="warning">
			<AlertTitle>Client Secret for {issuedSecret.clientId} (shown once)</AlertTitle>
			<AlertDescription class="space-y-2 pt-1">
				<div class="flex flex-wrap gap-2">
					<Button variant="outline" size="sm" onclick={copySecret}>
						<Copy class="size-3.5" />
						Copy
					</Button>
					<Button variant="outline" size="sm" onclick={() => (issuedSecret = null)}>Dismiss</Button>
				</div>
				<code
					class="block rounded border border-border bg-muted p-2.5 font-mono text-xs break-all text-foreground"
				>
					{issuedSecret.secret}
				</code>
			</AlertDescription>
		</Alert>
	{/if}

	<Tabs value={tab} onValueChange={switchTab}>
		<TabsList>
			<TabsTrigger value="oidc">OIDC Clients</TabsTrigger>
			<TabsTrigger value="proxy">Protected Sites</TabsTrigger>
			<TabsTrigger value="registry">App Sync Registry</TabsTrigger>
		</TabsList>
	</Tabs>

	<Card>
		<CardContent class="space-y-4">
			<DataTableControls
				idPrefix="apps"
				{search}
				searchPlaceholder={tab === 'oidc'
					? 'Filter client ID or name'
					: tab === 'proxy'
						? 'Filter slug, host, or name'
						: 'Filter app ID or display name'}
				onSearchChange={(val) => {
					search = val;
					offset = 0;
					loadData();
				}}
				sortOptions={tab === 'oidc'
					? [
							{ value: 'name', label: 'Name' },
							{ value: 'client_id', label: 'Client ID' }
						]
					: tab === 'proxy'
						? [
								{ value: 'name', label: 'Name' },
								{ value: 'slug', label: 'Slug' },
								{ value: 'external_host', label: 'Host' }
							]
						: []}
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
					Loading applications...
				</div>
			{:else if tab === 'oidc'}
				{#if clients.length === 0}
					<div class="py-10 text-center text-sm text-muted-foreground">
						No OIDC clients registered.
					</div>
				{:else}
					<div class="hidden md:block">
						<Table>
							<TableHeader>
								<TableRow>
									<TableHead>Application</TableHead>
									<TableHead>Type</TableHead>
									<TableHead>Redirect URIs</TableHead>
									<TableHead class="text-right">Actions</TableHead>
								</TableRow>
							</TableHeader>
							<TableBody>
								{#each clients as c (c.client_id)}
									<TableRow>
										<TableCell>
											<div class="flex items-center gap-2.5">
												{#if c.icon_url}
													<img
														src={c.icon_url}
														alt=""
														class="h-8 w-8 shrink-0 rounded-md border border-border object-cover"
													/>
												{/if}
												<div class="min-w-0">
													<div class="font-medium text-foreground">{c.name}</div>
													<div class="font-mono text-xs text-muted-foreground">{c.client_id}</div>
												</div>
											</div>
										</TableCell>
										<TableCell>
											<div class="flex flex-wrap items-center gap-1.5">
												<Badge variant="outline">
													{c.confidential ? 'Confidential' : 'Public'}
												</Badge>
												<Badge variant={c.suspended ? 'destructive' : 'success'}>
													{c.suspended ? 'Suspended' : 'Active'}
												</Badge>
											</div>
										</TableCell>
										<TableCell
											class="max-w-xs truncate text-xs text-muted-foreground"
											title={c.redirect_uris.join(', ')}
										>
											{c.redirect_uris.join(', ') || 'None'}
										</TableCell>
										<TableCell class="space-x-2 text-right">
											<Button
												variant="outline"
												size="sm"
												disabled={busy}
												onclick={() => openIconDrawer(c.client_id, c.name, c.icon_url)}
											>
												Icon
											</Button>
											<Button
												variant="outline"
												size="sm"
												disabled={busy}
												onclick={() => handleToggleSuspend(c)}
											>
												{c.suspended ? 'Activate' : 'Suspend'}
											</Button>
											<Button
												variant="destructive"
												size="sm"
												disabled={busy}
												onclick={() => handleDeleteClient(c.client_id)}
											>
												{confirmDeleteId === c.client_id ? 'Confirm Delete' : 'Delete'}
											</Button>
										</TableCell>
									</TableRow>
								{/each}
							</TableBody>
						</Table>
					</div>

					<div class="divide-y divide-border md:hidden">
						{#each clients as c (c.client_id)}
							<div class="space-y-2 py-3.5">
								<div class="flex min-w-0 items-center gap-2.5">
									{#if c.icon_url}
										<img
											src={c.icon_url}
											alt=""
											class="h-8 w-8 shrink-0 rounded-md border border-border object-cover"
										/>
									{/if}
									<div class="min-w-0">
										<div class="font-medium break-all text-foreground">{c.name}</div>
										<div class="font-mono text-xs break-all text-muted-foreground">
											{c.client_id}
										</div>
									</div>
								</div>
								<div class="text-xs text-muted-foreground">
									{c.confidential ? 'Confidential' : 'Public'} · {c.suspended
										? 'Suspended'
										: 'Active'}
								</div>
								<div class="flex flex-wrap gap-2">
									<Button
										variant="outline"
										size="sm"
										disabled={busy}
										onclick={() => openIconDrawer(c.client_id, c.name, c.icon_url)}
									>
										Icon
									</Button>
									<Button
										variant="outline"
										size="sm"
										disabled={busy}
										onclick={() => handleToggleSuspend(c)}
									>
										{c.suspended ? 'Activate' : 'Suspend'}
									</Button>
									<Button
										variant="destructive"
										size="sm"
										disabled={busy}
										onclick={() => handleDeleteClient(c.client_id)}
									>
										{confirmDeleteId === c.client_id ? 'Confirm Delete' : 'Delete'}
									</Button>
								</div>
							</div>
						{/each}
					</div>
				{/if}
			{:else if tab === 'proxy'}
				{#if proxyApps.length === 0}
					<div class="py-10 text-center text-sm text-muted-foreground">
						No protected sites configured.
					</div>
				{:else}
					<div class="hidden md:block">
						<Table>
							<TableHeader>
								<TableRow>
									<TableHead>Site</TableHead>
									<TableHead>Host &amp; Prefix</TableHead>
									<TableHead>Required Roles / Groups</TableHead>
									<TableHead class="text-right">Actions</TableHead>
								</TableRow>
							</TableHeader>
							<TableBody>
								{#each proxyApps as app (app.id)}
									{@const iconKey = app.app_id || app.slug}
									<TableRow>
										<TableCell>
											<div class="flex items-center gap-2.5">
												{#if app.icon_url}
													<img
														src={app.icon_url}
														alt=""
														class="h-8 w-8 shrink-0 rounded-md border border-border object-cover"
													/>
												{/if}
												<div class="min-w-0">
													<div class="font-medium text-foreground">{app.name}</div>
													<div class="font-mono text-xs text-muted-foreground">
														/outpost/{app.slug}
													</div>
												</div>
											</div>
										</TableCell>
										<TableCell class="text-xs text-muted-foreground">
											{app.external_host || 'Path only'}{app.path_prefix}
										</TableCell>
										<TableCell class="text-xs text-muted-foreground">
											{[...app.required_roles, ...app.required_groups].join(', ') ||
												'Any signed-in user'}
										</TableCell>
										<TableCell class="space-x-2 text-right">
											<Button
												variant="outline"
												size="sm"
												disabled={busy}
												onclick={() => openIconDrawer(iconKey, app.name, app.icon_url)}
											>
												Icon
											</Button>
											<Button
												variant="destructive"
												size="sm"
												disabled={busy}
												onclick={() => handleDeleteProxy(app.id)}
											>
												{confirmDeleteId === app.id ? 'Confirm Delete' : 'Delete'}
											</Button>
										</TableCell>
									</TableRow>
								{/each}
							</TableBody>
						</Table>
					</div>

					<div class="divide-y divide-border md:hidden">
						{#each proxyApps as app (app.id)}
							{@const iconKey = app.app_id || app.slug}
							<div class="space-y-2 py-3.5">
								<div class="flex items-center gap-2.5">
									{#if app.icon_url}
										<img
											src={app.icon_url}
											alt=""
											class="h-8 w-8 shrink-0 rounded-md border border-border object-cover"
										/>
									{/if}
									<div class="font-medium break-all text-foreground">{app.name}</div>
								</div>
								<div class="text-xs break-all text-muted-foreground">
									{app.external_host || 'Path only'}{app.path_prefix}
								</div>
								<div class="flex flex-wrap gap-2">
									<Button
										variant="outline"
										size="sm"
										disabled={busy}
										onclick={() => openIconDrawer(iconKey, app.name, app.icon_url)}
									>
										Icon
									</Button>
									<Button
										variant="destructive"
										size="sm"
										disabled={busy}
										onclick={() => handleDeleteProxy(app.id)}
									>
										{confirmDeleteId === app.id ? 'Confirm Delete' : 'Delete'}
									</Button>
								</div>
							</div>
						{/each}
					</div>
				{/if}
			{:else if registry.length === 0}
				<div class="py-10 text-center text-sm text-muted-foreground">
					No applications have pushed declarative RBAC definitions yet.
				</div>
			{:else}
				<div class="hidden md:block">
					<Table>
						<TableHeader>
							<TableRow>
								<TableHead>Application</TableHead>
								<TableHead>Permissions Lock</TableHead>
								<TableHead>Roles Lock</TableHead>
								<TableHead>Last Synced</TableHead>
								<TableHead class="text-right">Action</TableHead>
							</TableRow>
						</TableHeader>
						<TableBody>
							{#each registry as entry (entry.app_id)}
								<TableRow>
									<TableCell>
										<div class="font-medium text-foreground">
											{entry.display_name || entry.app_id}
										</div>
										<div class="font-mono text-xs text-muted-foreground">{entry.app_id}</div>
									</TableCell>
									<TableCell>
										{#if entry.permissions_managed_by_app}
											<Badge variant="warning">
												<Lock class="size-3" />
												App-managed
											</Badge>
										{:else}
											<span class="text-xs text-muted-foreground">Manual</span>
										{/if}
									</TableCell>
									<TableCell>
										{#if entry.roles_managed_by_app}
											<Badge variant="warning">
												<Lock class="size-3" />
												App-managed
											</Badge>
										{:else}
											<span class="text-xs text-muted-foreground">Manual</span>
										{/if}
									</TableCell>
									<TableCell class="text-xs text-muted-foreground">
										{entry.last_synced_at ?? entry.updated_at}
									</TableCell>
									<TableCell class="space-x-2 text-right">
										<Button
											variant="outline"
											size="sm"
											disabled={busy}
											onclick={() => openIconDrawer(entry.app_id, entry.display_name)}
										>
											Icon
										</Button>
										<Button variant="outline" size="sm" onclick={() => openSyncFor(entry)}>
											Sync
										</Button>
									</TableCell>
								</TableRow>
							{/each}
						</TableBody>
					</Table>
				</div>

				<div class="divide-y divide-border md:hidden">
					{#each registry as entry (entry.app_id)}
						<div class="space-y-2 py-3.5">
							<div class="flex items-start justify-between gap-2">
								<div class="min-w-0">
									<div class="font-medium break-all text-foreground">
										{entry.display_name || entry.app_id}
									</div>
									<div class="font-mono text-xs break-all text-muted-foreground">
										{entry.app_id}
									</div>
								</div>
								<Button
									variant="outline"
									size="sm"
									onclick={() => openSyncFor(entry)}
									class="shrink-0"
								>
									Sync
								</Button>
							</div>
						</div>
					{/each}
				</div>
			{/if}

			<DataTableControls
				idPrefix="apps"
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
	open={oidcDrawerOpen}
	title="Register OIDC Client"
	subtitle="Create an OpenID Connect application in the active tenant"
	error={drawerError}
	onClose={() => (oidcDrawerOpen = false)}
>
	<form onsubmit={handleCreateOidc} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="oidc-client-id">Client ID</Label>
			<Input id="oidc-client-id" required bind:value={clientId} placeholder="e.g. billing-portal" />
		</div>
		<div class="space-y-1.5">
			<Label for="oidc-client-name">Display Name</Label>
			<Input
				id="oidc-client-name"
				required
				bind:value={clientName}
				placeholder="e.g. Billing Portal"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="oidc-redirects">Redirect URIs (comma separated)</Label>
			<Input
				id="oidc-redirects"
				required
				bind:value={redirectUrisText}
				placeholder="e.g. https://billing.example.com/auth/callback"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="oidc-scopes">Allowed Scopes (space separated)</Label>
			<Input id="oidc-scopes" bind:value={scopesText} placeholder="openid email profile" />
		</div>
		<div class="flex flex-col gap-2.5 text-xs">
			<div class="flex items-center gap-2">
				<Checkbox id="oidc-confidential" bind:checked={confidential} />
				<Label for="oidc-confidential" class="cursor-pointer font-normal">
					Confidential client (issues secret)
				</Label>
			</div>
			<div class="flex items-center gap-2">
				<Checkbox id="oidc-require-pkce" bind:checked={requirePkce} />
				<Label for="oidc-require-pkce" class="cursor-pointer font-normal">Require PKCE S256</Label>
			</div>
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button type="button" variant="outline" onclick={() => (oidcDrawerOpen = false)}>
				Cancel
			</Button>
			<Button type="submit" disabled={busy}>
				{busy ? 'Registering...' : 'Register OIDC Client'}
			</Button>
		</div>
	</form>
</SlideDrawer>

<SlideDrawer
	open={proxyDrawerOpen}
	title="Add Protected Site"
	subtitle="Configure forward-auth or reverse-proxy outpost routing"
	error={drawerError}
	onClose={() => (proxyDrawerOpen = false)}
>
	<form onsubmit={handleCreateProxy} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="proxy-slug">Outpost Slug</Label>
			<Input id="proxy-slug" required bind:value={proxySlug} placeholder="e.g. grafana" />
		</div>
		<div class="space-y-1.5">
			<Label for="proxy-name">Application Name</Label>
			<Input id="proxy-name" required bind:value={proxyName} placeholder="e.g. Grafana" />
		</div>
		<div class="space-y-1.5">
			<Label for="proxy-host">External Host</Label>
			<Input
				id="proxy-host"
				required
				bind:value={proxyHost}
				placeholder="e.g. grafana.example.com"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="proxy-prefix">Path Prefix</Label>
			<Input id="proxy-prefix" bind:value={proxyPrefix} placeholder="/" />
		</div>
		<div class="space-y-1.5">
			<Label for="proxy-upstream">Upstream URL (optional, enables outpost)</Label>
			<Input
				id="proxy-upstream"
				bind:value={proxyUpstreamUrl}
				placeholder="e.g. http://127.0.0.1:3000"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="proxy-roles">Required Roles (comma separated)</Label>
			<Input
				id="proxy-roles"
				bind:value={proxyRoles}
				placeholder="Leave empty for any signed-in user"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="proxy-groups">Required Groups (comma separated)</Label>
			<Input id="proxy-groups" bind:value={proxyGroups} placeholder="Optional group filter" />
		</div>
		<div class="space-y-1.5">
			<Label for="proxy-skip">Skip Auth Paths (comma separated)</Label>
			<Input id="proxy-skip" bind:value={proxySkipPaths} placeholder="e.g. /healthz" />
		</div>
		<div class="space-y-1.5">
			<Label for="proxy-appid">Linked OIDC App ID (optional)</Label>
			<Input id="proxy-appid" bind:value={proxyAppId} placeholder="Optional client_id" />
		</div>
		<div class="flex items-center gap-2">
			<Checkbox id="proxy-allow-bots" bind:checked={proxyAllowBots} />
			<Label for="proxy-allow-bots" class="cursor-pointer text-xs font-normal">
				Allow bot/agent accounts
			</Label>
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button type="button" variant="outline" onclick={() => (proxyDrawerOpen = false)}>
				Cancel
			</Button>
			<Button type="submit" disabled={busy}>Save Protected Site</Button>
		</div>
	</form>
</SlideDrawer>

<SlideDrawer
	open={syncDrawerOpen}
	title="Sync App RBAC"
	subtitle="Push declarative permissions and optionally roles from an application"
	error={drawerError}
	onClose={() => (syncDrawerOpen = false)}
>
	<form onsubmit={handleRunSync} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="sync-app-id">Application ID</Label>
			<Input id="sync-app-id" required bind:value={syncAppId} placeholder="e.g. crm-app" />
		</div>
		<div class="space-y-1.5">
			<Label for="sync-display-name">Display Name (optional)</Label>
			<Input id="sync-display-name" bind:value={syncDisplayName} placeholder="e.g. CRM Console" />
		</div>
		<div class="space-y-1.5">
			<Label for="sync-launch-url">Launch URL (optional)</Label>
			<Input
				id="sync-launch-url"
				bind:value={syncLaunchUrl}
				placeholder="e.g. https://crm.example.com"
			/>
		</div>
		<div class="flex flex-col gap-2.5 text-xs">
			<div class="flex items-center gap-2">
				<Checkbox id="sync-manage-perms" bind:checked={syncManagePerms} />
				<Label for="sync-manage-perms" class="cursor-pointer font-normal">
					Lock permissions as app-managed
				</Label>
			</div>
			<div class="flex items-center gap-2">
				<Checkbox id="sync-manage-roles" bind:checked={syncManageRoles} />
				<Label for="sync-manage-roles" class="cursor-pointer font-normal">
					Lock roles as app-managed
				</Label>
			</div>
		</div>
		<div class="space-y-1.5">
			<Label for="sync-perms">Permissions (comma separated)</Label>
			<Input
				id="sync-perms"
				bind:value={syncPermsText}
				placeholder="e.g. deals:read, deals:write"
			/>
		</div>
		{#if syncManageRoles}
			<div class="space-y-1.5">
				<Label for="sync-roles">Roles (one per line: role=perm1,perm2)</Label>
				<Textarea
					id="sync-roles"
					rows={3}
					bind:value={syncRolesText}
					placeholder="e.g. viewer=deals:read"
				/>
			</div>
		{/if}
		<div class="flex justify-end gap-2 pt-2">
			<Button type="button" variant="outline" onclick={() => (syncDrawerOpen = false)}>
				Cancel
			</Button>
			<Button type="submit" disabled={busy}>{busy ? 'Syncing...' : 'Run Sync'}</Button>
		</div>
	</form>
</SlideDrawer>

<SlideDrawer
	open={iconDrawerOpen}
	title="Application Icon (256×256)"
	subtitle={iconAppName ? `${iconAppName} (${iconAppId})` : iconAppId}
	error={drawerError}
	onClose={() => (iconDrawerOpen = false)}
>
	<div class="space-y-5">
		<div class="flex items-center gap-4">
			{#if iconCurrentUrl}
				<img
					src={iconCurrentUrl}
					alt="{iconAppName} icon"
					class="h-24 w-24 rounded-xl border border-border object-cover"
				/>
			{:else}
				<div
					class="flex h-24 w-24 items-center justify-center rounded-xl border border-dashed border-border bg-muted text-muted-foreground"
				>
					<ImageIcon class="size-7" aria-hidden="true" />
				</div>
			{/if}
			<div class="space-y-1 text-xs">
				<div class="font-medium text-foreground">PNG / JPEG / WebP / GIF</div>
				<p class="text-muted-foreground">
					Server-resized cleanly into an exact 256×256 PNG stored per tenant and displayed on user
					app launcher cards.
				</p>
			</div>
		</div>

		<div class="flex flex-wrap gap-2">
			<label
				class="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium text-foreground hover:bg-muted"
			>
				<Upload class="size-3.5" aria-hidden="true" />
				<span>Upload Icon</span>
				<input
					type="file"
					accept="image/png,image/jpeg,image/webp,image/gif"
					class="sr-only"
					disabled={busy}
					onchange={handleUploadAppIcon}
				/>
			</label>
			{#if iconCurrentUrl}
				<Button variant="destructive" size="sm" disabled={busy} onclick={handleRemoveAppIcon}>
					Remove Icon
				</Button>
			{/if}
		</div>
	</div>
</SlideDrawer>
