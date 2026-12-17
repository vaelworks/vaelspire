<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { KeyRound, Lock, Mail, ShieldCheck } from '@lucide/svelte';
	import {
		apiUrl,
		checkRedirectTarget,
		completeEmailSignIn,
		completePasswordReset,
		discoverHomeRealm,
		getDiscovery,
		getPublicBranding,
		isSafeHttpUrl,
		isSafeRelativePath,
		ldapLogin,
		passkeyLoginBegin,
		passkeyLoginFinish,
		requestEmailSignIn,
		requestPasswordReset,
		signIn,
		type OrgBranding,
		type PublicLoginProvider
	} from '$lib/api';
	import { authenticateBrowserPasskey, isWebAuthnSupported } from '$lib/passkey';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import {
		Card,
		CardContent,
		CardDescription,
		CardFooter,
		CardHeader
	} from '$lib/components/ui/card/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import { Separator } from '$lib/components/ui/separator/index.js';

	type LoginMode = 'password' | 'email-link' | 'reset-request' | 'reset-complete' | 'ldap';

	let mode = $state<LoginMode>('password');
	let email = $state('');
	let password = $state('');
	let magicToken = $state('');
	let resetToken = $state('');
	let newPassword = $state('');
	let confirmNewPassword = $state('');

	let busy = $state(false);
	let passkeyBusy = $state(false);
	let hrdBusy = $state(false);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let passkeySupported = $state(false);
	let passkeyEnabled = $state(true);

	let branding = $state<OrgBranding | null>(null);
	let providers = $state<PublicLoginProvider[]>([]);
	let ssoIdp = $state<{ id: string; name: string; protocol: string; issuer_url: string } | null>(
		null
	);
	let ldapIdp = $state<{ id: string; name: string } | null>(null);
	let ldapUsername = $state('');
	let ldapPassword = $state('');
	let hrdMessage = $state<string | null>(null);
	let nextTarget = $state<string | null>(null);

	onMount(async () => {
		passkeySupported = isWebAuthnSupported();
		const params = page.url.searchParams;
		nextTarget = params.get('next');
		const tenantSlug = params.get('tenant') ?? undefined;
		const urlToken = params.get('token');
		const urlMode = params.get('mode');

		if (urlToken && urlMode === 'reset') {
			resetToken = urlToken;
			mode = 'reset-complete';
		} else if (urlToken && urlMode === 'email-signin') {
			magicToken = urlToken;
			mode = 'email-link';
		}

		const [disc, pub] = await Promise.all([
			getDiscovery().catch(() => null),
			getPublicBranding(tenantSlug).catch(() => null)
		]);
		if (disc?.passkey) {
			passkeyEnabled = disc.passkey.enabled;
		}
		if (pub) {
			branding = pub.branding;
			providers = pub.providers ?? [];
		}
	});

	const displayBrand = $derived(branding?.brand_name?.trim() || 'Vaelspire');
	const showPasswordForm = $derived(branding?.login_methods?.show_password ?? true);
	const showPasskeyButton = $derived(
		(branding?.login_methods?.show_passkey ?? true) && passkeySupported && passkeyEnabled
	);
	const showRegisterLink = $derived(branding?.login_methods?.show_register ?? true);
	const isSplitLayout = $derived(branding?.layout === 'split');

	const visibleProviders = $derived.by(() => {
		const order = branding?.login_methods?.provider_order ?? [];
		if (!order.length) return providers;
		const rank = new Map(order.map((id, i) => [id, i]));
		return [...providers].sort((a, b) => {
			const ra = rank.get(a.id) ?? 9999;
			const rb = rank.get(b.id) ?? 9999;
			return ra !== rb ? ra - rb : a.name.localeCompare(b.name);
		});
	});

	const cssVarStyle = $derived.by(() => {
		if (!branding) return '';
		const vars: string[] = [];
		for (const [k, v] of Object.entries(branding.custom_css_vars ?? {})) {
			if (k.startsWith('--vs-')) {
				vars.push(`${k}:${v}`);
			}
		}
		if (branding.background_color) vars.push(`--vael-brand-bg:${branding.background_color}`);
		if (branding.surface_color) vars.push(`--vael-brand-surface:${branding.surface_color}`);
		if (branding.accent_color) vars.push(`--vael-brand-accent:${branding.accent_color}`);
		if (branding.button_color) vars.push(`--vael-brand-btn:${branding.button_color}`);
		if (branding.button_text_color)
			vars.push(`--vael-brand-btn-text:${branding.button_text_color}`);
		if (branding.text_color) vars.push(`--vael-brand-text:${branding.text_color}`);
		return vars.join(';');
	});

	const privacyHref = $derived(isSafeHttpUrl(branding?.privacy_url));
	const termsHref = $derived(isSafeHttpUrl(branding?.terms_url));
	const supportHref = $derived(isSafeHttpUrl(branding?.support_url));

	async function completePostLoginRedirect() {
		if (nextTarget) {
			if (isSafeRelativePath(nextTarget)) {
				window.location.href = nextTarget;
				return;
			}
			try {
				const checked = await checkRedirectTarget(nextTarget);
				if (checked.allowed && checked.target) {
					const safe = isSafeHttpUrl(checked.target);
					if (safe) {
						window.location.href = safe;
						return;
					}
				}
			} catch {
				// Fallback to console dashboard on validation failure.
			}
		}
		window.location.href = resolve('/dashboard');
	}

	async function runHomeRealmCheck() {
		const trimmed = email.trim();
		if (!trimmed || !trimmed.includes('@')) {
			ssoIdp = null;
			hrdMessage = null;
			return;
		}
		hrdBusy = true;
		try {
			const res = await discoverHomeRealm(trimmed);
			if (!res.allowed) {
				hrdMessage = res.reason ?? 'This email domain is restricted by organization policy.';
				ssoIdp = null;
			} else if (res.mode === 'sso' && res.idp) {
				ssoIdp = res.idp;
				hrdMessage = res.break_glass_enabled
					? `SSO is configured via ${res.idp.name}. Break-glass password login remains available.`
					: `Your organization signs in through ${res.idp.name}.`;
			} else {
				ssoIdp = null;
				hrdMessage = null;
			}
		} catch {
			ssoIdp = null;
			hrdMessage = null;
		} finally {
			hrdBusy = false;
		}
	}

	function providerHref(provider: PublicLoginProvider): string {
		if (provider.protocol === 'ldap') return '#';
		const raw = provider.start_url.startsWith('/')
			? apiUrl(provider.start_url)
			: provider.start_url;
		if (!nextTarget) return raw;
		const sep = raw.includes('?') ? '&' : '?';
		return `${raw}${sep}next=${encodeURIComponent(nextTarget)}`;
	}

	async function handlePasswordSignIn(event: SubmitEvent) {
		event.preventDefault();
		error = null;
		notice = null;
		busy = true;
		try {
			await signIn(email.trim(), password);
			await completePostLoginRedirect();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Sign-in failed';
		} finally {
			busy = false;
		}
	}

	async function handlePasskeySignIn() {
		error = null;
		notice = null;
		if (!email.trim()) {
			error = 'Enter your email address first to sign in with a passkey.';
			return;
		}
		passkeyBusy = true;
		try {
			const challenge = await passkeyLoginBegin(email.trim());
			const credential = await authenticateBrowserPasskey(challenge);
			await passkeyLoginFinish(credential);
			await completePostLoginRedirect();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Passkey sign-in failed';
		} finally {
			passkeyBusy = false;
		}
	}

	async function handleRequestMagicLink(event: SubmitEvent) {
		event.preventDefault();
		error = null;
		notice = null;
		busy = true;
		try {
			await requestEmailSignIn(email.trim());
			notice = 'Sign-in code sent if the address is registered. Enter your token below.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to request email sign-in code';
		} finally {
			busy = false;
		}
	}

	async function handleCompleteMagicLink(event: SubmitEvent) {
		event.preventDefault();
		error = null;
		notice = null;
		busy = true;
		try {
			await completeEmailSignIn(magicToken.trim());
			await completePostLoginRedirect();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Email sign-in token verification failed';
		} finally {
			busy = false;
		}
	}

	async function handleResetRequest(event: SubmitEvent) {
		event.preventDefault();
		error = null;
		notice = null;
		busy = true;
		try {
			await requestPasswordReset(email.trim());
			notice = 'If an account matches that email, reset instructions have been issued.';
			mode = 'reset-complete';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Password reset request failed';
		} finally {
			busy = false;
		}
	}

	async function handleResetComplete(event: SubmitEvent) {
		event.preventDefault();
		error = null;
		notice = null;
		if (newPassword !== confirmNewPassword) {
			error = 'New passwords do not match.';
			return;
		}
		if (newPassword.length < 12) {
			error = 'Password must be at least 12 characters.';
			return;
		}
		busy = true;
		try {
			await completePasswordReset(resetToken.trim(), newPassword);
			notice = 'Password updated. You can now sign in with your new password.';
			password = '';
			newPassword = '';
			confirmNewPassword = '';
			mode = 'password';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to reset password';
		} finally {
			busy = false;
		}
	}

	async function handleLdapSignIn(event: SubmitEvent) {
		event.preventDefault();
		if (!ldapIdp) return;
		error = null;
		notice = null;
		busy = true;
		try {
			await ldapLogin(ldapIdp.id, ldapUsername.trim(), ldapPassword);
			await completePostLoginRedirect();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Directory sign-in failed';
		} finally {
			busy = false;
		}
	}
</script>

<div
	style={cssVarStyle}
	class="mx-auto pt-6 {isSplitLayout
		? 'grid max-w-4xl gap-8 md:grid-cols-2 md:items-start'
		: 'max-w-md'}"
>
	{#if isSplitLayout}
		<div class="hidden space-y-4 rounded-xl border border-border bg-card p-8 md:block">
			{#if branding?.customized && branding.logo_url}
				<img
					src={branding.logo_url}
					alt="{displayBrand} Logo"
					class="h-12 w-12 rounded-lg object-contain"
				/>
			{/if}
			<h2 class="text-2xl font-bold text-foreground">{displayBrand}</h2>
			<p class="text-sm leading-relaxed text-muted-foreground">
				{branding?.tagline || 'Centralized identity, SSO, and access governance.'}
			</p>
			{#if branding?.welcome_banner}
				<Alert>
					<AlertDescription>{branding.welcome_banner}</AlertDescription>
				</Alert>
			{/if}
		</div>
	{/if}

	<Card
		style="background: var(--vael-brand-surface, undefined); color: var(--vael-brand-text, undefined);"
		class="gap-6 p-6 sm:p-8"
	>
		<CardHeader class="space-y-2">
			{#if branding?.customized && branding.logo_url && !isSplitLayout}
				<img
					src={branding.logo_url}
					alt="{displayBrand} Logo"
					class="h-10 w-10 rounded-lg object-contain"
				/>
			{/if}
			<div class="space-y-1.5">
				<h1 class="text-2xl font-bold text-foreground">Sign in to {displayBrand}</h1>
				{#if branding?.tagline && !isSplitLayout}
					<CardDescription>{branding.tagline}</CardDescription>
				{:else}
					<CardDescription>Authenticate to access your identity workspace.</CardDescription>
				{/if}
			</div>
			{#if branding?.welcome_banner && !isSplitLayout}
				<Alert>
					<AlertDescription>{branding.welcome_banner}</AlertDescription>
				</Alert>
			{/if}
		</CardHeader>

		<CardContent class="space-y-5">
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

			{#if hrdMessage}
				<Alert variant={ssoIdp ? 'default' : 'warning'}>
					<AlertDescription>{hrdMessage}</AlertDescription>
				</Alert>
			{/if}

			{#if mode === 'ldap' && ldapIdp}
				<form onsubmit={handleLdapSignIn} class="space-y-4">
					<div class="text-sm font-medium">Directory Sign In — {ldapIdp.name}</div>
					<div class="space-y-1.5">
						<Label for="ldap-username">Username</Label>
						<Input
							id="ldap-username"
							type="text"
							required
							bind:value={ldapUsername}
							placeholder="Directory username or email"
						/>
					</div>
					<div class="space-y-1.5">
						<Label for="ldap-password">Password</Label>
						<Input
							id="ldap-password"
							type="password"
							required
							bind:value={ldapPassword}
							placeholder="Directory password"
						/>
					</div>
					<div class="flex flex-wrap items-center gap-2">
						<Button type="submit" disabled={busy} class="flex-1">
							{busy ? 'Signing in...' : `Sign in with ${ldapIdp.name}`}
						</Button>
						<Button type="button" variant="outline" onclick={() => (mode = 'password')}>
							Back
						</Button>
					</div>
				</form>
			{:else if mode === 'email-link'}
				<div class="space-y-4">
					<form onsubmit={handleRequestMagicLink} class="space-y-3">
						<div class="space-y-1.5">
							<Label for="magic-email">Email</Label>
							<Input
								id="magic-email"
								type="email"
								required
								bind:value={email}
								placeholder="you@example.com"
							/>
						</div>
						<Button type="submit" variant="secondary" disabled={busy} class="w-full">
							{busy ? 'Sending...' : 'Send Sign-In Token'}
						</Button>
					</form>

					<Separator />

					<form onsubmit={handleCompleteMagicLink} class="space-y-3">
						<div class="space-y-1.5">
							<Label for="magic-token">One-time token</Label>
							<Input
								id="magic-token"
								type="text"
								required
								bind:value={magicToken}
								placeholder="Paste one-time sign-in token"
								class="font-mono"
							/>
						</div>
						<Button type="submit" disabled={busy} class="w-full">
							{busy ? 'Verifying...' : 'Complete Email Sign-In'}
						</Button>
					</form>

					<Button
						type="button"
						variant="ghost"
						size="sm"
						onclick={() => (mode = 'password')}
						class="w-full"
					>
						Back to password sign-in
					</Button>
				</div>
			{:else if mode === 'reset-request'}
				<form onsubmit={handleResetRequest} class="space-y-4">
					<div class="space-y-1.5">
						<Label for="reset-email">Account Email</Label>
						<Input
							id="reset-email"
							type="email"
							required
							bind:value={email}
							placeholder="you@example.com"
						/>
					</div>
					<Button type="submit" disabled={busy} class="w-full">
						{busy ? 'Submitting...' : 'Request Password Reset'}
					</Button>
					<Button
						type="button"
						variant="ghost"
						size="sm"
						onclick={() => (mode = 'password')}
						class="w-full"
					>
						Back to password sign-in
					</Button>
				</form>
			{:else if mode === 'reset-complete'}
				<form onsubmit={handleResetComplete} class="space-y-4">
					<div class="space-y-1.5">
						<Label for="reset-token">Reset Token</Label>
						<Input
							id="reset-token"
							type="text"
							required
							bind:value={resetToken}
							placeholder="Paste password reset token"
							class="font-mono"
						/>
					</div>
					<div class="space-y-1.5">
						<Label for="reset-password">New Password</Label>
						<Input
							id="reset-password"
							type="password"
							required
							minlength={12}
							bind:value={newPassword}
							placeholder="Minimum 12 characters"
						/>
					</div>
					<div class="space-y-1.5">
						<Label for="reset-confirm">Confirm New Password</Label>
						<Input
							id="reset-confirm"
							type="password"
							required
							minlength={12}
							bind:value={confirmNewPassword}
							placeholder="Re-enter new password"
						/>
					</div>
					<Button type="submit" disabled={busy} class="w-full">
						{busy ? 'Updating...' : 'Set New Password'}
					</Button>
					<Button
						type="button"
						variant="ghost"
						size="sm"
						onclick={() => (mode = 'password')}
						class="w-full"
					>
						Back to sign in
					</Button>
				</form>
			{:else}
				{#if ssoIdp}
					<div class="space-y-2 rounded-lg border border-primary/40 bg-primary/10 p-3.5">
						<div class="flex items-center gap-2 text-xs font-medium text-foreground">
							<ShieldCheck class="size-4 text-primary" />
							Organization SSO Detected
						</div>
						<Button
							href={apiUrl(`/auth/sso/${encodeURIComponent(ssoIdp.id)}/start`)}
							class="w-full"
						>
							Continue with {ssoIdp.name}
						</Button>
					</div>
				{/if}

				{#if visibleProviders.length > 0}
					<div class="space-y-2">
						{#each visibleProviders as provider (provider.id)}
							{#if provider.protocol === 'ldap'}
								<Button
									type="button"
									variant="outline"
									onclick={() => {
										ldapIdp = { id: provider.id, name: provider.name };
										mode = 'ldap';
									}}
									class="w-full"
								>
									Continue with {provider.name}
								</Button>
							{:else}
								<Button href={providerHref(provider)} variant="outline" class="w-full">
									Continue with {provider.name}
								</Button>
							{/if}
						{/each}
					</div>
				{/if}

				{#if visibleProviders.length > 0 && showPasswordForm}
					<div class="flex items-center gap-3 text-xs text-muted-foreground">
						<Separator class="flex-1" />
						<span>or continue with email</span>
						<Separator class="flex-1" />
					</div>
				{/if}

				{#if showPasswordForm}
					<form onsubmit={handlePasswordSignIn} class="space-y-4">
						<div class="space-y-1.5">
							<Label for="email">Email or Pseudonym</Label>
							<Input
								id="email"
								type="text"
								required
								autocomplete="username"
								bind:value={email}
								onblur={runHomeRealmCheck}
								placeholder="you@example.com or handle"
							/>
							{#if hrdBusy}
								<p class="text-xs text-muted-foreground">Checking organization SSO policy...</p>
							{/if}
						</div>

						<div class="space-y-1.5">
							<div class="flex items-center justify-between">
								<Label for="password">Password</Label>
								<button
									type="button"
									onclick={() => {
										error = null;
										notice = null;
										mode = 'reset-request';
									}}
									class="text-xs text-[var(--vael-accent-text)] hover:underline"
								>
									Forgot password?
								</button>
							</div>
							<Input
								id="password"
								type="password"
								required
								autocomplete="current-password"
								bind:value={password}
								placeholder="Enter your password"
							/>
						</div>

						<Button
							type="submit"
							disabled={busy}
							style="background: var(--vael-brand-btn, undefined); color: var(--vael-brand-btn-text, undefined);"
							class="w-full"
						>
							<Lock class="size-4" />
							{busy ? 'Signing in...' : 'Sign In with Password'}
						</Button>
					</form>
				{/if}

				<div class="grid gap-2 sm:grid-cols-2">
					{#if showPasskeyButton}
						<Button
							type="button"
							variant="secondary"
							disabled={passkeyBusy}
							onclick={handlePasskeySignIn}
							class="w-full"
						>
							<KeyRound class="size-4" />
							{passkeyBusy ? 'Authenticating...' : 'Passkey'}
						</Button>
					{/if}
					<Button
						type="button"
						variant="outline"
						onclick={() => {
							error = null;
							notice = null;
							mode = 'email-link';
						}}
						class={showPasskeyButton ? 'w-full' : 'w-full sm:col-span-2'}
					>
						<Mail class="size-4" />
						Email Code
					</Button>
				</div>
			{/if}
		</CardContent>

		<CardFooter
			class="flex flex-col items-center gap-3 border-t border-border pt-4 text-center text-xs text-muted-foreground"
		>
			{#if showRegisterLink}
				<div>
					Need an account?
					<a href={resolve('/register')} class="text-[var(--vael-accent-text)] hover:underline">
						Create one now
					</a>
				</div>
			{/if}

			{#if branding?.footer_text || privacyHref || termsHref || supportHref}
				<div class="flex flex-wrap items-center justify-center gap-3">
					{#if branding?.footer_text}
						<span>{branding.footer_text}</span>
					{/if}
					{#if privacyHref}
						<a href={privacyHref} target="_blank" rel="noopener noreferrer" class="hover:underline">
							Privacy
						</a>
					{/if}
					{#if termsHref}
						<a href={termsHref} target="_blank" rel="noopener noreferrer" class="hover:underline">
							Terms
						</a>
					{/if}
					{#if supportHref}
						<a href={supportHref} target="_blank" rel="noopener noreferrer" class="hover:underline">
							Support
						</a>
					{/if}
				</div>
			{/if}
		</CardFooter>
	</Card>
</div>
