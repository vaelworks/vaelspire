<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { getPublicBranding, signUp, type OrgBranding } from '$lib/api';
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

	let email = $state('');
	let password = $state('');
	let confirmPassword = $state('');
	let busy = $state(false);
	let error = $state<string | null>(null);
	let success = $state<string | null>(null);
	let branding = $state<OrgBranding | null>(null);

	onMount(async () => {
		const tenantSlug = page.url.searchParams.get('tenant') ?? undefined;
		const pub = await getPublicBranding(tenantSlug).catch(() => null);
		if (pub) branding = pub.branding;
	});

	const displayBrand = $derived(branding?.brand_name?.trim() || 'Vaelspire');

	const cssVarStyle = $derived.by(() => {
		if (!branding) return '';
		const vars: string[] = [];
		if (branding.surface_color) vars.push(`--vael-brand-surface:${branding.surface_color}`);
		if (branding.button_color) vars.push(`--vael-brand-btn:${branding.button_color}`);
		if (branding.button_text_color)
			vars.push(`--vael-brand-btn-text:${branding.button_text_color}`);
		if (branding.text_color) vars.push(`--vael-brand-text:${branding.text_color}`);
		return vars.join(';');
	});

	async function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		error = null;
		success = null;
		if (password !== confirmPassword) {
			error = 'Passwords do not match.';
			return;
		}
		if (password.length < 12) {
			error = 'Password must be at least 12 characters.';
			return;
		}
		busy = true;
		try {
			await signUp(email.trim(), password);
			success = 'Account created. Redirecting to sign in...';
			setTimeout(() => {
				window.location.href = resolve('/login');
			}, 700);
		} catch (e) {
			error = e instanceof Error ? e.message : 'Registration failed';
		} finally {
			busy = false;
		}
	}
</script>

<div style={cssVarStyle} class="mx-auto max-w-md pt-6">
	<Card
		style="background: var(--vael-brand-surface, undefined); color: var(--vael-brand-text, undefined);"
		class="gap-6 p-6 sm:p-8"
	>
		<CardHeader class="space-y-2">
			{#if branding?.customized && branding.logo_url}
				<img
					src={branding.logo_url}
					alt="{displayBrand} Logo"
					class="h-10 w-10 rounded-lg object-contain"
				/>
			{/if}
			<div class="space-y-1.5">
				<h1 class="text-2xl font-bold text-foreground">Create {displayBrand} Account</h1>
				<CardDescription>
					Register a local user account with at least a 12-character password.
				</CardDescription>
			</div>
		</CardHeader>

		<CardContent>
			{#if error}
				<Alert variant="destructive">
					<AlertDescription>{error}</AlertDescription>
				</Alert>
			{/if}

			{#if success}
				<Alert variant="success" role="status">
					<AlertDescription>{success}</AlertDescription>
				</Alert>
			{/if}

			<form onsubmit={handleSubmit} class="space-y-4">
				<div class="space-y-1.5">
					<Label for="email">Email Address</Label>
					<Input
						id="email"
						type="email"
						required
						autocomplete="email"
						bind:value={email}
						placeholder="name@company.com"
					/>
				</div>

				<div class="space-y-1.5">
					<Label for="password">Password</Label>
					<Input
						id="password"
						type="password"
						required
						minlength={12}
						autocomplete="new-password"
						bind:value={password}
						placeholder="At least 12 characters"
					/>
				</div>

				<div class="space-y-1.5">
					<Label for="confirm">Confirm Password</Label>
					<Input
						id="confirm"
						type="password"
						required
						minlength={12}
						autocomplete="new-password"
						bind:value={confirmPassword}
						placeholder="Repeat password"
					/>
				</div>

				<Button
					type="submit"
					disabled={busy}
					style="background: var(--vael-brand-btn, undefined); color: var(--vael-brand-btn-text, undefined);"
					class="w-full"
				>
					{busy ? 'Creating Account...' : 'Create Account'}
				</Button>
			</form>
		</CardContent>

		<CardFooter class="justify-center text-xs text-muted-foreground">
			<span>Already have an account?</span>
			<a
				href={resolve('/login')}
				class="font-medium text-[var(--vael-accent-text)] hover:underline"
			>
				Sign in
			</a>
		</CardFooter>
	</Card>
</div>
