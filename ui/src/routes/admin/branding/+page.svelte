<script lang="ts">
	import { asset } from '$app/paths';
	import { onDestroy, onMount } from 'svelte';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import RotateCcwIcon from '@lucide/svelte/icons/rotate-ccw';
	import {
		getAdminBranding,
		resetAdminBranding,
		updateAdminBranding,
		type OrgBranding
	} from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card, CardContent, CardHeader, CardTitle } from '$lib/components/ui/card/index.js';
	import { Checkbox } from '$lib/components/ui/checkbox/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import { NativeSelect } from '$lib/components/ui/native-select/index.js';
	import { Separator } from '$lib/components/ui/separator/index.js';

	const DEFAULT_BRANDING: OrgBranding = {
		brand_name: '',
		tagline: '',
		logo_url: '',
		favicon_url: '',
		background_color: '',
		surface_color: '',
		accent_color: '',
		button_color: '',
		button_text_color: '',
		text_color: '',
		layout: 'centered',
		welcome_banner: '',
		footer_text: '',
		privacy_url: '',
		terms_url: '',
		support_url: '',
		custom_css_vars: {},
		login_methods: {
			show_password: true,
			show_passkey: true,
			show_register: true,
			provider_order: []
		},
		customized: false
	};

	let branding = $state<OrgBranding>(structuredClone(DEFAULT_BRANDING));
	let cssVarRows = $state<Array<{ key: string; value: string }>>([]);
	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let confirmReset = $state(false);

	function syncRowsFromMap(vars: Record<string, string>) {
		cssVarRows = Object.entries(vars).map(([key, value]) => ({ key, value }));
	}

	async function loadBranding() {
		loading = true;
		error = null;
		confirmReset = false;
		try {
			const res = await getAdminBranding();
			branding = res;
			syncRowsFromMap(res.custom_css_vars ?? {});
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load Universal Login branding';
		} finally {
			loading = false;
		}
	}

	function onTenantChanged() {
		loadBranding();
	}

	onMount(() => {
		loadBranding();
		window.addEventListener('vaelspire-tenant-change', onTenantChanged);
	});

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('vaelspire-tenant-change', onTenantChanged);
		}
	});

	function addCssVarRow() {
		cssVarRows = [...cssVarRows, { key: '--vs-', value: '' }];
	}

	function removeCssVarRow(idx: number) {
		cssVarRows = cssVarRows.filter((_, i) => i !== idx);
	}

	async function handleSave(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = null;
		notice = null;
		confirmReset = false;
		try {
			const custom_css_vars: Record<string, string> = {};
			for (const row of cssVarRows) {
				const k = row.key.trim();
				const v = row.value.trim();
				if (k && k !== '--vs-' && v) {
					custom_css_vars[k] = v;
				}
			}
			const saved = await updateAdminBranding({
				brand_name: branding.brand_name,
				tagline: branding.tagline,
				logo_url: branding.logo_url,
				favicon_url: branding.favicon_url,
				background_color: branding.background_color,
				surface_color: branding.surface_color,
				accent_color: branding.accent_color,
				button_color: branding.button_color,
				button_text_color: branding.button_text_color,
				text_color: branding.text_color,
				layout: branding.layout,
				welcome_banner: branding.welcome_banner,
				footer_text: branding.footer_text,
				privacy_url: branding.privacy_url,
				terms_url: branding.terms_url,
				support_url: branding.support_url,
				custom_css_vars,
				login_methods: branding.login_methods
			});
			branding = saved;
			syncRowsFromMap(saved.custom_css_vars ?? {});
			notice = 'Universal Login branding saved.';
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to save branding';
		} finally {
			busy = false;
		}
	}

	async function handleReset() {
		confirmReset = false;
		busy = true;
		error = null;
		notice = null;
		try {
			await resetAdminBranding();
			branding = structuredClone(DEFAULT_BRANDING);
			cssVarRows = [];
			notice = 'Reset to Obsidian Forge defaults.';
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to reset branding';
		} finally {
			busy = false;
		}
	}

	const previewBrand = $derived(branding.brand_name.trim() || 'Vaelspire');
	const previewTagline = $derived(
		branding.tagline.trim() || 'Use your password, passkey, or organization single sign-on.'
	);
	const previewBg = $derived(branding.background_color || 'var(--vael-bg-canvas)');
	const previewSurface = $derived(branding.surface_color || 'var(--vael-bg-surface)');
	const previewBtn = $derived(branding.button_color || 'var(--vael-accent-solid)');
	const previewBtnText = $derived(branding.button_text_color || 'var(--vael-text-on-accent)');
	const previewText = $derived(branding.text_color || 'var(--vael-text-primary)');
	const previewAccent = $derived(branding.accent_color || 'var(--vael-focus-ring)');
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Universal Login Branding</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Customize the organization sign-in theme, layout, messaging, and available login methods.
			</p>
		</div>
		<div class="flex items-center gap-2">
			{#if confirmReset}
				<Button variant="destructive" size="sm" disabled={busy} onclick={handleReset}>
					Confirm Reset
				</Button>
				<Button variant="outline" size="sm" disabled={busy} onclick={() => (confirmReset = false)}>
					Cancel
				</Button>
			{:else}
				<Button variant="outline" size="sm" disabled={busy} onclick={() => (confirmReset = true)}>
					<RotateCcwIcon class="size-3.5" aria-hidden="true" />
					<span>Reset to Default</span>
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

	{#if loading}
		<Card role="status" aria-busy="true">
			<CardContent class="text-sm text-muted-foreground">
				Loading branding configuration...
			</CardContent>
		</Card>
	{:else}
		<div class="grid items-start gap-6 lg:grid-cols-5">
			<Card class="lg:col-span-3">
				<CardContent>
					<form onsubmit={handleSave} class="space-y-5">
						<div class="grid gap-4 sm:grid-cols-2">
							<div class="space-y-1.5">
								<Label for="brand-name">Organization Brand Name</Label>
								<Input
									id="brand-name"
									type="text"
									bind:value={branding.brand_name}
									placeholder="e.g. Acme Identity"
								/>
							</div>
							<div class="space-y-1.5">
								<Label for="brand-layout">Layout Style</Label>
								<NativeSelect id="brand-layout" bind:value={branding.layout}>
									<option value="centered">Centered Card</option>
									<option value="split">Split Brand Panel</option>
									<option value="minimal">Minimal Compact</option>
								</NativeSelect>
							</div>
						</div>

						<div class="space-y-1.5">
							<Label for="brand-tagline">Tagline / Subtitle</Label>
							<Input
								id="brand-tagline"
								type="text"
								bind:value={branding.tagline}
								placeholder="Sign in to access internal apps and workspaces."
							/>
						</div>

						<div class="grid gap-4 sm:grid-cols-2">
							<div class="space-y-1.5">
								<Label for="brand-logo">Logo URL (HTTPS or /path)</Label>
								<Input
									id="brand-logo"
									type="text"
									bind:value={branding.logo_url}
									placeholder="https://cdn.example.com/logo.png"
								/>
							</div>
							<div class="space-y-1.5">
								<Label for="brand-favicon">Favicon URL (HTTPS or /path)</Label>
								<Input
									id="brand-favicon"
									type="text"
									bind:value={branding.favicon_url}
									placeholder="https://cdn.example.com/favicon.ico"
								/>
							</div>
						</div>

						<div class="space-y-2">
							<div class="text-xs font-medium text-secondary-foreground">
								Palette Overrides (#RRGGBB)
							</div>
							<div class="grid gap-3 sm:grid-cols-3">
								{#each [{ id: 'c-bg', label: 'Background', key: 'background_color' as const, fallback: '#0c0a09' }, { id: 'c-surf', label: 'Card Surface', key: 'surface_color' as const, fallback: '#141110' }, { id: 'c-acc', label: 'Accent', key: 'accent_color' as const, fallback: '#f59e0b' }, { id: 'c-btn', label: 'Primary Button', key: 'button_color' as const, fallback: '#b91c1c' }, { id: 'c-btntxt', label: 'Button Text', key: 'button_text_color' as const, fallback: '#fffbeb' }, { id: 'c-txt', label: 'Body Text', key: 'text_color' as const, fallback: '#fafaf9' }] as field (field.id)}
									<div class="space-y-1">
										<Label for={field.id}>{field.label}</Label>
										<div class="flex items-center gap-2">
											<input
												type="color"
												aria-label="{field.label} color picker"
												value={branding[field.key] || field.fallback}
												oninput={(e) =>
													(branding[field.key] = (e.currentTarget as HTMLInputElement).value)}
												class="h-9 w-10 shrink-0 cursor-pointer rounded-md border border-border bg-[var(--vael-bg-sunken)] p-0.5"
											/>
											<Input
												id={field.id}
												type="text"
												bind:value={branding[field.key]}
												placeholder={field.fallback}
												class="font-mono text-xs"
											/>
										</div>
									</div>
								{/each}
							</div>
						</div>

						<div class="space-y-1.5">
							<Label for="brand-banner">Welcome Banner</Label>
							<Input
								id="brand-banner"
								type="text"
								bind:value={branding.welcome_banner}
								placeholder="e.g. Authorized employees only - passkey encouraged."
							/>
						</div>

						<div class="grid gap-4 sm:grid-cols-3">
							<div class="space-y-1.5">
								<Label for="brand-privacy">Privacy URL</Label>
								<Input
									id="brand-privacy"
									type="text"
									bind:value={branding.privacy_url}
									placeholder="https://example.com/privacy"
								/>
							</div>
							<div class="space-y-1.5">
								<Label for="brand-terms">Terms URL</Label>
								<Input
									id="brand-terms"
									type="text"
									bind:value={branding.terms_url}
									placeholder="https://example.com/terms"
								/>
							</div>
							<div class="space-y-1.5">
								<Label for="brand-support">Support URL</Label>
								<Input
									id="brand-support"
									type="text"
									bind:value={branding.support_url}
									placeholder="https://example.com/help"
								/>
							</div>
						</div>

						<div class="space-y-1.5">
							<Label for="brand-footer">Footer Notice</Label>
							<Input
								id="brand-footer"
								type="text"
								bind:value={branding.footer_text}
								placeholder="e.g. Secured by Vaelspire Identity"
							/>
						</div>

						<div class="space-y-2">
							<div class="text-xs font-medium text-secondary-foreground">
								Visible Sign-In Methods
							</div>
							<div class="flex flex-wrap gap-4 text-xs">
								<div class="flex items-center gap-2">
									<Checkbox
										id="brand-show-pw"
										bind:checked={branding.login_methods.show_password}
									/>
									<Label for="brand-show-pw" class="cursor-pointer font-normal">
										Email &amp; Password
									</Label>
								</div>
								<div class="flex items-center gap-2">
									<Checkbox id="brand-show-pk" bind:checked={branding.login_methods.show_passkey} />
									<Label for="brand-show-pk" class="cursor-pointer font-normal">
										Passkeys (WebAuthn)
									</Label>
								</div>
								<div class="flex items-center gap-2">
									<Checkbox
										id="brand-show-reg"
										bind:checked={branding.login_methods.show_register}
									/>
									<Label for="brand-show-reg" class="cursor-pointer font-normal">
										Show Create Account link
									</Label>
								</div>
							</div>
						</div>

						<Separator />

						<div class="space-y-2">
							<div class="flex items-center justify-between">
								<span class="text-xs font-medium text-secondary-foreground">
									Safe CSS Tokens (--vs-*)
								</span>
								<Button variant="outline" size="sm" onclick={addCssVarRow}>
									<PlusIcon class="size-3.5" aria-hidden="true" />
									<span>Add Token</span>
								</Button>
							</div>
							{#if cssVarRows.length === 0}
								<p class="text-xs text-muted-foreground">
									Optional CSS variables prefixed with --vs- (e.g. --vs-radius: 12px).
								</p>
							{:else}
								<div class="space-y-2">
									{#each cssVarRows as row, idx (idx)}
										<div class="flex items-center gap-2">
											<Input
												type="text"
												aria-label="CSS variable name"
												bind:value={row.key}
												placeholder="--vs-radius"
												class="font-mono text-xs"
											/>
											<Input
												type="text"
												aria-label="CSS variable value"
												bind:value={row.value}
												placeholder="12px"
												class="font-mono text-xs"
											/>
											<Button
												variant="destructive"
												size="sm"
												class="shrink-0"
												onclick={() => removeCssVarRow(idx)}
											>
												Remove
											</Button>
										</div>
									{/each}
								</div>
							{/if}
						</div>

						<div class="flex justify-end pt-2">
							<Button type="submit" disabled={busy}>
								{busy ? 'Saving...' : 'Save Branding'}
							</Button>
						</div>
					</form>
				</CardContent>
			</Card>

			<Card class="p-5 lg:col-span-2">
				<CardHeader class="flex-row items-center justify-between">
					<CardTitle class="text-sm text-[var(--vael-accent-text)]">Live Preview</CardTitle>
					<Badge variant="outline" class="uppercase">{branding.layout || 'centered'}</Badge>
				</CardHeader>
				<CardContent>
					<div
						style="background: {previewBg}; color: {previewText};"
						class="rounded-xl border border-border p-4"
					>
						<div
							style="background: {previewSurface};"
							class="overflow-hidden rounded-lg border border-border {branding.layout === 'split'
								? 'grid grid-cols-2'
								: 'space-y-3 p-4'}"
						>
							{#if branding.layout === 'split'}
								<div style="background: {previewBg};" class="space-y-2 border-r border-border p-3">
									<img
										src={branding.logo_url || asset('logo-256.png')}
										alt="Preview logo"
										class="h-7 w-7 rounded object-contain"
									/>
									<div class="text-sm font-bold">{previewBrand}</div>
									<div class="text-[11px] leading-snug text-muted-foreground">{previewTagline}</div>
								</div>
							{/if}

							<div class={branding.layout === 'split' ? 'space-y-2.5 p-3' : 'space-y-2.5'}>
								{#if branding.layout !== 'split'}
									<div class="flex items-center gap-2">
										<img
											src={branding.logo_url || asset('logo-256.png')}
											alt="Preview logo"
											class="h-7 w-7 rounded object-contain"
										/>
										<div class="text-sm font-bold">{previewBrand}</div>
									</div>
									{#if branding.layout !== 'minimal'}
										<p class="text-[11px] text-muted-foreground">{previewTagline}</p>
									{/if}
								{/if}

								{#if branding.welcome_banner}
									<div
										style="border-color: {previewAccent};"
										class="rounded border bg-muted px-2.5 py-1.5 text-[11px] text-[var(--vael-accent-text)]"
									>
										{branding.welcome_banner}
									</div>
								{/if}

								{#if branding.login_methods.show_password}
									<div class="space-y-1.5 text-[11px]">
										<div
											class="rounded border border-border bg-[var(--vael-bg-sunken)] px-2.5 py-1.5 text-muted-foreground"
										>
											name@company.com
										</div>
										<div
											class="rounded border border-border bg-[var(--vael-bg-sunken)] px-2.5 py-1.5 text-muted-foreground"
										>
											••••••••••••
										</div>
										<div
											style="background: {previewBtn}; color: {previewBtnText};"
											class="rounded px-3 py-1.5 text-center font-semibold"
										>
											Sign In with Password
										</div>
									</div>
								{/if}

								{#if branding.login_methods.show_passkey}
									<div
										class="rounded border border-border bg-muted px-3 py-1 text-center text-[11px]"
									>
										Sign In with Passkey
									</div>
								{/if}

								{#if branding.footer_text || branding.privacy_url || branding.terms_url}
									<div
										class="border-t border-border pt-2 text-center text-[10px] text-muted-foreground"
									>
										{branding.footer_text || 'Legal links enabled'}
									</div>
								{/if}
							</div>
						</div>
					</div>
				</CardContent>
			</Card>
		</div>
	{/if}
</div>
