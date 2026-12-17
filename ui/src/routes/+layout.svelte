<script lang="ts">
	import '../app.css';
	import { asset, resolve } from '$app/paths';
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import type { Component } from 'svelte';
	import AppWindowIcon from '@lucide/svelte/icons/app-window';
	import BellIcon from '@lucide/svelte/icons/bell';
	import BotIcon from '@lucide/svelte/icons/bot';
	import Building2Icon from '@lucide/svelte/icons/building-2';
	import CircleHelpIcon from '@lucide/svelte/icons/circle-help';
	import GlobeIcon from '@lucide/svelte/icons/globe';
	import KeyRoundIcon from '@lucide/svelte/icons/key-round';
	import LayoutDashboardIcon from '@lucide/svelte/icons/layout-dashboard';
	import LockIcon from '@lucide/svelte/icons/lock';
	import LogOutIcon from '@lucide/svelte/icons/log-out';
	import MailIcon from '@lucide/svelte/icons/mail';
	import MenuIcon from '@lucide/svelte/icons/menu';
	import PaintbrushIcon from '@lucide/svelte/icons/paintbrush';
	import ShieldAlertIcon from '@lucide/svelte/icons/shield-alert';
	import ShieldCheckIcon from '@lucide/svelte/icons/shield-check';
	import UsersIcon from '@lucide/svelte/icons/users';
	import UsersRoundIcon from '@lucide/svelte/icons/users-round';
	import HelpDrawer from '$lib/components/HelpDrawer.svelte';
	import ThemePicker from '$lib/components/ThemePicker.svelte';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import { NativeSelect } from '$lib/components/ui/native-select/index.js';
	import { Separator } from '$lib/components/ui/separator/index.js';
	import { Sheet, SheetContent, SheetHeader, SheetTitle } from '$lib/components/ui/sheet/index.js';
	import {
		getActiveAdminTenant,
		getPortalMe,
		initRuntimeRoutes,
		isSafeRelativePath,
		listTenantsPaged,
		setActiveAdminTenant,
		signOut,
		type PortalMe,
		type RuntimeRoutes,
		type TenantSummary
	} from '$lib/api';

	let { children } = $props();
	let me = $state<PortalMe | null>(null);
	let loaded = $state(false);
	let mobileNavOpen = $state(false);
	let helpOpen = $state(false);
	let routes = $state<RuntimeRoutes>({ authPrefix: '', apiPrefix: '', oidcPrefix: '' });
	let tenants = $state<TenantSummary[]>([]);
	let selectedTenant = $state('');

	function normalizePath(pathname: string): string {
		return pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname;
	}

	const isAuthPage = $derived.by(() => {
		const p = normalizePath(page.url.pathname);
		return p === normalizePath(resolve('/login')) || p === normalizePath(resolve('/register'));
	});

	const isCenteredFlowRoute = $derived.by(() => {
		const p = normalizePath(page.url.pathname);
		return (
			p === normalizePath(resolve('/login')) ||
			p === normalizePath(resolve('/register')) ||
			p === normalizePath(resolve('/consent')) ||
			p === normalizePath(resolve('/device'))
		);
	});

	async function loadShellState() {
		routes = await initRuntimeRoutes();
		selectedTenant = getActiveAdminTenant();
		try {
			me = await getPortalMe();
			if (me?.is_super_admin) {
				const res = await listTenantsPaged({ limit: 100 }).catch(() => null);
				if (res) tenants = res.items;
			} else {
				tenants = [];
				if (selectedTenant) setActiveAdminTenant('');
			}
		} catch {
			me = null;
			tenants = [];
		} finally {
			loaded = true;
		}
	}

	function handleTenantChangeEvent() {
		loadShellState();
	}

	onMount(() => {
		loadShellState();
		window.addEventListener('vaelspire-tenant-change', handleTenantChangeEvent);
	});

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('vaelspire-tenant-change', handleTenantChangeEvent);
		}
	});

	$effect(() => {
		if (!loaded) return;
		if (!me && !isCenteredFlowRoute) {
			const target = `${page.url.pathname}${page.url.search}`;
			const rootPath = normalizePath(resolve('/'));
			const nextParam =
				target && normalizePath(target) !== rootPath ? `?next=${encodeURIComponent(target)}` : '';
			window.location.replace(`${resolve('/login')}${nextParam}`);
		} else if (me && isAuthPage) {
			const next = page.url.searchParams.get('next');
			if (isSafeRelativePath(next)) {
				window.location.replace(next);
			} else {
				window.location.replace(resolve('/'));
			}
		}
	});

	async function handleSignOut() {
		await signOut().catch(() => {});
		setActiveAdminTenant('');
		me = null;
		mobileNavOpen = false;
		window.location.replace(resolve('/login'));
	}

	function handleTenantSelect(event: Event) {
		const slug = (event.currentTarget as HTMLSelectElement).value;
		const homeSlug = me?.home_tenant.slug ?? '';
		const override = slug === homeSlug ? '' : slug;
		selectedTenant = override;
		setActiveAdminTenant(override);
	}

	function isNavActive(href: string): boolean {
		const current = normalizePath(page.url.pathname);
		const target = normalizePath(href);
		const rootPath = normalizePath(resolve('/'));
		if (target === normalizePath(resolve('/account'))) {
			return current === target;
		}
		return current === target || (target !== rootPath && current.startsWith(`${target}/`));
	}

	interface NavItem {
		href: string;
		label: string;
		icon: Component<{ class?: string; 'aria-hidden'?: boolean | 'true' | 'false' }>;
	}

	interface NavSection {
		heading: string;
		items: NavItem[];
	}

	const navSections = $derived.by<NavSection[]>(() => {
		if (!me) return [];
		const sections: NavSection[] = [
			{
				heading: 'Portal',
				items: [{ href: resolve('/apps'), label: 'My Apps', icon: AppWindowIcon }]
			},
			{
				heading: 'Account',
				items: [
					{ href: resolve('/account'), label: 'Security & Passkeys', icon: ShieldCheckIcon },
					{ href: resolve('/account/sessions'), label: 'Sessions & Keys', icon: KeyRoundIcon },
					{ href: resolve('/account/privacy'), label: 'Privacy & Data', icon: LockIcon }
				]
			}
		];
		if (me.is_admin) {
			sections.push({
				heading: 'Tenant Admin',
				items: [
					{ href: resolve('/dashboard'), label: 'Overview', icon: LayoutDashboardIcon },
					{ href: resolve('/admin/users'), label: 'Users', icon: UsersIcon },
					{ href: resolve('/admin/groups'), label: 'Groups', icon: UsersRoundIcon },
					{ href: resolve('/rbac'), label: 'Roles & Permissions', icon: ShieldAlertIcon },
					{ href: resolve('/admin/apps'), label: 'Applications', icon: AppWindowIcon },
					{ href: resolve('/admin/bots'), label: 'Bot Controls', icon: BotIcon },
					{ href: resolve('/org'), label: 'Organization & SSO', icon: GlobeIcon },
					{ href: resolve('/admin/branding'), label: 'Universal Login', icon: PaintbrushIcon },
					{ href: resolve('/admin/mail'), label: 'Mail Providers', icon: MailIcon },
					{ href: resolve('/alerts'), label: 'Alerts & Metrics', icon: BellIcon }
				]
			});
		}
		if (me.is_super_admin) {
			sections.push({
				heading: 'Platform',
				items: [{ href: resolve('/super/tenants'), label: 'All Tenants', icon: Building2Icon }]
			});
		}
		return sections;
	});

	const currentTenantSelectValue = $derived(
		me ? selectedTenant || me.active_tenant.slug || me.home_tenant.slug : ''
	);
</script>

<a
	href="#main-content"
	class="sr-only rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus-visible:ring-ring"
>
	Skip to main content
</a>

{#if isCenteredFlowRoute || !me}
	<div class="flex min-h-screen flex-col">
		<header class="border-b border-border bg-card px-4 py-3 sm:px-6">
			<div class="mx-auto flex max-w-5xl items-center justify-between gap-4">
				<a href={me ? resolve('/') : resolve('/login')} class="flex items-center gap-3">
					<img
						src={asset('logo-256.png')}
						alt="Vaelspire Spire and Dragon Emblem"
						class="h-9 w-9 shrink-0 object-contain"
						width="36"
						height="36"
					/>
					<div class="flex flex-col leading-tight">
						<span class="text-base font-bold tracking-tight text-foreground">Vaelspire</span>
						<span class="text-[11px] font-medium text-muted-foreground">
							by <span style="color: var(--vael-house-purple)">Neotales</span>
						</span>
					</div>
				</a>

				<div class="flex items-center gap-2">
					{#if me}
						<Button href={resolve('/')} variant="outline" size="sm">Back to Console</Button>
					{:else if loaded}
						<Button href={resolve('/login')} variant="outline" size="sm">Sign In</Button>
						<Button href={resolve('/register')} size="sm">Create Account</Button>
					{/if}
				</div>
			</div>
		</header>

		<main id="main-content" class="mx-auto w-full max-w-5xl flex-1 px-4 py-8 sm:px-6">
			{#if !loaded}
				<div role="status" class="mx-auto max-w-sm space-y-3 pt-20 text-center">
					<div
						class="mx-auto h-8 w-8 animate-spin rounded-full border-2 border-primary border-t-transparent"
					></div>
					<p class="text-xs text-muted-foreground">Checking session...</p>
				</div>
			{:else if me || isCenteredFlowRoute}
				{@render children()}
			{:else}
				<div class="mx-auto max-w-sm space-y-3 pt-20 text-center">
					<p class="text-sm text-secondary-foreground">
						Authentication required. Redirecting to sign in...
					</p>
					<Button href={resolve('/login')} size="sm">Go to Sign In</Button>
				</div>
			{/if}
		</main>
	</div>
{:else}
	<div class="flex min-h-screen">
		<aside
			aria-label="Primary sidebar navigation"
			class="hidden w-60 shrink-0 flex-col border-r border-border bg-card lg:flex"
		>
			<div class="flex h-14 items-center justify-between border-b border-border px-4">
				<a href={resolve('/')} class="flex items-center gap-2.5">
					<img
						src={asset('logo-256.png')}
						alt="Vaelspire Spire and Dragon Emblem"
						class="h-8 w-8 shrink-0 object-contain"
						width="32"
						height="32"
					/>
					<div class="flex flex-col leading-tight">
						<span class="text-base font-bold tracking-tight text-foreground">Vaelspire</span>
						<span class="text-[10px] text-muted-foreground">
							by <span style="color: var(--vael-house-purple)">Neotales</span>
						</span>
					</div>
				</a>
			</div>

			<nav aria-label="Console sections" class="flex-1 space-y-5 overflow-y-auto px-3 py-4">
				{#each navSections as section (section.heading)}
					<div>
						<div class="px-2.5 pb-1.5 text-xs font-semibold text-muted-foreground">
							{section.heading}
						</div>
						<ul class="space-y-0.5">
							{#each section.items as item (item.href)}
								{@const active = isNavActive(item.href)}
								{@const NavIcon = item.icon}
								<li>
									<a
										href={item.href}
										aria-current={active ? 'page' : undefined}
										class="flex items-center gap-2.5 rounded-md border px-2.5 py-2 text-sm font-medium transition-colors {active
											? 'border-primary/40 bg-accent text-accent-foreground'
											: 'border-transparent text-secondary-foreground hover:bg-muted hover:text-foreground'}"
									>
										<NavIcon class="size-4 shrink-0" aria-hidden="true" />
										<span>{item.label}</span>
									</a>
								</li>
							{/each}
						</ul>
					</div>
				{/each}
			</nav>

			<div class="space-y-3 border-t border-border px-3.5 py-3">
				<ThemePicker />
				<Separator />
				<div class="flex flex-wrap gap-3 text-xs text-muted-foreground">
					<a
						href={`${routes.oidcPrefix}/.well-known/openid-configuration`}
						target="_blank"
						rel="noopener noreferrer"
						class="hover:text-[var(--vael-accent-text)]"
					>
						OIDC
					</a>
					<a
						href={`${routes.oidcPrefix}/.well-known/jwks.json`}
						target="_blank"
						rel="noopener noreferrer"
						class="hover:text-[var(--vael-accent-text)]"
					>
						JWKS
					</a>
					<a
						href={`${routes.apiPrefix}/saml/metadata`}
						target="_blank"
						rel="noopener noreferrer"
						class="hover:text-[var(--vael-accent-text)]"
					>
						SAML
					</a>
					<a href={resolve('/device')} class="hover:text-[var(--vael-accent-text)]">Device</a>
				</div>
			</div>
		</aside>

		<Sheet bind:open={mobileNavOpen}>
			<SheetContent side="left" class="w-64 max-w-[82vw] gap-0 p-0">
				<SheetHeader class="flex-row items-center justify-between pr-12">
					<a
						href={resolve('/')}
						onclick={() => (mobileNavOpen = false)}
						class="flex items-center gap-2"
					>
						<img
							src={asset('logo-256.png')}
							alt="Vaelspire Spire and Dragon Emblem"
							class="h-7 w-7 shrink-0 object-contain"
							width="28"
							height="28"
						/>
						<SheetTitle>Vaelspire</SheetTitle>
					</a>
				</SheetHeader>
				<nav
					aria-label="Mobile console sections"
					class="flex-1 space-y-5 overflow-y-auto px-3 py-4"
				>
					{#each navSections as section (section.heading)}
						<div>
							<div class="px-2.5 pb-1.5 text-xs font-semibold text-muted-foreground">
								{section.heading}
							</div>
							<ul class="space-y-0.5">
								{#each section.items as item (item.href)}
									{@const active = isNavActive(item.href)}
									{@const NavIcon = item.icon}
									<li>
										<a
											href={item.href}
											aria-current={active ? 'page' : undefined}
											onclick={() => (mobileNavOpen = false)}
											class="flex items-center gap-2.5 rounded-md border px-2.5 py-2 text-sm font-medium {active
												? 'border-primary/40 bg-accent text-accent-foreground'
												: 'border-transparent text-secondary-foreground hover:bg-muted'}"
										>
											<NavIcon class="size-4 shrink-0" aria-hidden="true" />
											<span>{item.label}</span>
										</a>
									</li>
								{/each}
							</ul>
						</div>
					{/each}
				</nav>
				<div class="space-y-3 border-t border-border px-4 py-3">
					<ThemePicker />
					<div class="flex flex-wrap gap-3 text-xs text-muted-foreground">
						<a
							href={`${routes.oidcPrefix}/.well-known/openid-configuration`}
							target="_blank"
							rel="noopener noreferrer"
							class="hover:text-[var(--vael-accent-text)]"
						>
							OIDC
						</a>
						<a
							href={`${routes.oidcPrefix}/.well-known/jwks.json`}
							target="_blank"
							rel="noopener noreferrer"
							class="hover:text-[var(--vael-accent-text)]"
						>
							JWKS
						</a>
						<a
							href={`${routes.apiPrefix}/saml/metadata`}
							target="_blank"
							rel="noopener noreferrer"
							class="hover:text-[var(--vael-accent-text)]"
						>
							SAML
						</a>
						<a
							href={resolve('/device')}
							onclick={() => (mobileNavOpen = false)}
							class="hover:text-[var(--vael-accent-text)]"
						>
							Device
						</a>
					</div>
				</div>
			</SheetContent>
		</Sheet>

		<div class="flex min-w-0 flex-1 flex-col">
			<header
				class="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-border bg-card/95 px-4 sm:px-6"
			>
				<div class="flex min-w-0 items-center gap-3">
					<Button
						variant="outline"
						size="sm"
						class="lg:hidden"
						onclick={() => (mobileNavOpen = true)}
						aria-label="Open navigation menu"
						aria-expanded={mobileNavOpen}
					>
						<MenuIcon class="size-4" aria-hidden="true" />
						<span>Menu</span>
					</Button>

					{#if me.is_super_admin}
						<div class="flex min-w-0 items-center gap-2">
							<Label for="super-tenant-switcher" class="shrink-0 text-muted-foreground">
								Tenant:
							</Label>
							<NativeSelect
								id="super-tenant-switcher"
								aria-label="Active tenant"
								value={currentTenantSelectValue}
								onchange={handleTenantSelect}
								class="h-8 max-w-[180px] text-xs sm:max-w-[210px]"
							>
								{#if tenants.length === 0}
									<option value={me.home_tenant.slug}>{me.home_tenant.slug} (Home)</option>
								{:else}
									{#each tenants as t (t.id)}
										<option value={t.slug}>
											{t.slug}{t.slug === me.home_tenant.slug ? ' (Home)' : ''}
										</option>
									{/each}
								{/if}
							</NativeSelect>
						</div>
					{:else}
						<span class="truncate text-xs text-muted-foreground">
							Tenant: <span class="font-medium text-foreground">{me.active_tenant.slug}</span>
						</span>
					{/if}
				</div>

				<div class="flex shrink-0 items-center gap-2.5">
					<Button
						variant="outline"
						size="sm"
						onclick={() => (helpOpen = true)}
						aria-label="Open Help"
					>
						<CircleHelpIcon class="size-3.5" aria-hidden="true" />
						<span>Help</span>
					</Button>
					<span
						class="hidden max-w-[200px] truncate text-xs text-secondary-foreground md:inline"
						title={me.user.email}
					>
						{me.user.email}
					</span>
					<Button variant="outline" size="sm" onclick={handleSignOut}>
						<LogOutIcon class="size-3.5" aria-hidden="true" />
						<span>Sign Out</span>
					</Button>
				</div>
			</header>

			<main id="main-content" class="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6">
				{@render children()}
			</main>
		</div>
	</div>

	<HelpDrawer open={helpOpen} pathname={page.url.pathname} onClose={() => (helpOpen = false)} />
{/if}
