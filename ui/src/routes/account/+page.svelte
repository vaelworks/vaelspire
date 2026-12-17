<script lang="ts">
	import { resolve } from '$app/paths';
	import { onMount } from 'svelte';
	import KeyRoundIcon from '@lucide/svelte/icons/key-round';
	import {
		changeEmail,
		changePassword,
		getDiscovery,
		getPortalMe,
		passkeyRegisterBegin,
		passkeyRegisterFinish,
		requestEmailVerification,
		verifyEmail,
		type DiscoveryDoc,
		type PortalMe
	} from '$lib/api';
	import { createBrowserPasskey, isWebAuthnSupported } from '$lib/passkey';
	import { formatTier } from '$lib/format';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import {
		Card,
		CardContent,
		CardDescription,
		CardFooter,
		CardHeader,
		CardTitle
	} from '$lib/components/ui/card/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import { Separator } from '$lib/components/ui/separator/index.js';

	let me = $state<PortalMe | null>(null);
	let discovery = $state<DiscoveryDoc | null>(null);
	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let currentPassword = $state('');
	let newPassword = $state('');
	let newEmail = $state('');
	let verifyToken = $state('');
	let accountBusy = $state(false);

	async function loadSecurity() {
		loading = true;
		error = null;
		try {
			const [profile, disc] = await Promise.all([getPortalMe(), getDiscovery()]);
			me = profile;
			discovery = disc;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load account security settings';
		} finally {
			loading = false;
		}
	}

	onMount(loadSecurity);

	const passkeyEnabled = $derived(discovery?.passkey?.enabled === true);

	async function handleRegisterPasskey() {
		if (!passkeyEnabled) {
			error = 'Passkeys are disabled on this server.';
			return;
		}
		if (!isWebAuthnSupported()) {
			error = 'WebAuthn / Passkeys are not supported in this browser.';
			return;
		}
		busy = true;
		error = null;
		notice = null;
		try {
			const challenge = await passkeyRegisterBegin();
			const credential = await createBrowserPasskey(challenge);
			await passkeyRegisterFinish(credential);
			notice = 'Passkey registered successfully for this account.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Passkey registration failed';
		} finally {
			busy = false;
		}
	}

	async function handleChangePassword(event: SubmitEvent) {
		event.preventDefault();
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await changePassword(currentPassword, newPassword);
			currentPassword = '';
			newPassword = '';
			notice = 'Password updated successfully.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to update password';
		} finally {
			accountBusy = false;
		}
	}

	async function handleChangeEmail(event: SubmitEvent) {
		event.preventDefault();
		if (!newEmail.trim()) return;
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await changeEmail(newEmail.trim());
			notice = `Account email updated to ${newEmail.trim()}.`;
			newEmail = '';
			await loadSecurity();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to update email';
		} finally {
			accountBusy = false;
		}
	}

	async function handleSendVerification() {
		if (!me?.user.email) return;
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await requestEmailVerification(me.user.email);
			notice = `Verification code sent to ${me.user.email}.`;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to send verification code';
		} finally {
			accountBusy = false;
		}
	}

	async function handleVerifyEmail(event: SubmitEvent) {
		event.preventDefault();
		if (!verifyToken.trim()) return;
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await verifyEmail(verifyToken.trim());
			verifyToken = '';
			notice = 'Email address verified.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Email verification failed';
		} finally {
			accountBusy = false;
		}
	}
</script>

<div class="space-y-6">
	<div>
		<h1 class="text-2xl font-bold text-foreground">Security &amp; Passkeys</h1>
		<p class="mt-1 text-sm text-muted-foreground">
			Manage hardware security keys and inspect your current access posture.
		</p>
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
			<CardContent class="text-sm text-muted-foreground">Loading security settings...</CardContent>
		</Card>
	{:else}
		<Card>
			<CardHeader class="flex-row flex-wrap items-center justify-between gap-4">
				<div class="max-w-xl space-y-1">
					<CardTitle class="text-[var(--vael-accent-text)]">Passkeys (WebAuthn / FIDO2)</CardTitle>
					{#if passkeyEnabled}
						<CardDescription>
							Register Touch ID, Windows Hello, or a hardware security key to sign in without a
							password.
						</CardDescription>
						{#if discovery?.passkey?.rp_id}
							<p class="text-xs text-muted-foreground">
								Relying Party ID: {discovery.passkey.rp_id}
							</p>
						{/if}
					{:else}
						<CardDescription>
							Passkey registration is not enabled for this server. Sign in using your password or
							organization single sign-on.
						</CardDescription>
					{/if}
				</div>

				<Button disabled={busy || !passkeyEnabled} onclick={handleRegisterPasskey}>
					<KeyRoundIcon class="size-4" aria-hidden="true" />
					<span>
						{passkeyEnabled
							? busy
								? 'Registering...'
								: 'Register New Passkey'
							: 'Passkeys Disabled'}
					</span>
				</Button>
			</CardHeader>
		</Card>

		{#if me}
			<Card>
				<CardHeader>
					<CardTitle class="text-[var(--vael-accent-text)]">Account Access Summary</CardTitle>
				</CardHeader>
				<CardContent>
					<div class="grid gap-4 text-sm sm:grid-cols-3">
						<div>
							<div class="text-xs text-muted-foreground">Signed-in Email</div>
							<div class="mt-1 font-medium text-foreground">{me.user.email}</div>
						</div>
						<div>
							<div class="text-xs text-muted-foreground">Privilege Tier</div>
							<div class="mt-1 font-medium text-foreground">{formatTier(me.tier)}</div>
						</div>
						<div>
							<div class="text-xs text-muted-foreground">Home Tenant</div>
							<div class="mt-1 font-medium text-foreground">{me.home_tenant.slug}</div>
						</div>
					</div>
				</CardContent>
				<CardFooter class="flex-wrap gap-2">
					<Button href={resolve('/account/sessions')} variant="outline" size="sm">
						Sessions &amp; API Keys
					</Button>
					<Button href={resolve('/account/privacy')} variant="outline" size="sm">
						GDPR Export &amp; Privacy
					</Button>
				</CardFooter>
			</Card>

			<div class="grid gap-6 lg:grid-cols-2">
				<Card>
					<CardHeader>
						<CardTitle class="text-[var(--vael-accent-text)]">Change Password</CardTitle>
						<CardDescription>Rotate your local account password.</CardDescription>
					</CardHeader>
					<CardContent>
						<form onsubmit={handleChangePassword} class="space-y-3">
							<div class="space-y-1.5">
								<Label for="acct-cur-pw">Current Password</Label>
								<Input
									id="acct-cur-pw"
									type="password"
									required
									autocomplete="current-password"
									bind:value={currentPassword}
									placeholder="Current password"
								/>
							</div>
							<div class="space-y-1.5">
								<Label for="acct-new-pw">New Password</Label>
								<Input
									id="acct-new-pw"
									type="password"
									required
									minlength={8}
									autocomplete="new-password"
									bind:value={newPassword}
									placeholder="At least 8 characters"
								/>
							</div>
							<Button type="submit" size="sm" disabled={accountBusy}>
								{accountBusy ? 'Updating...' : 'Update Password'}
							</Button>
						</form>
					</CardContent>
				</Card>

				<Card>
					<CardHeader>
						<CardTitle class="text-[var(--vael-accent-text)]">
							Email Address &amp; Verification
						</CardTitle>
						<CardDescription>
							Update your email or verify ownership with a mailed code.
						</CardDescription>
					</CardHeader>
					<CardContent class="space-y-4">
						<form onsubmit={handleChangeEmail} class="space-y-2">
							<Label for="acct-new-email">New Email Address</Label>
							<div class="flex gap-2">
								<Input
									id="acct-new-email"
									type="email"
									required
									bind:value={newEmail}
									placeholder={me.user.email}
									class="flex-1"
								/>
								<Button type="submit" variant="outline" size="sm" disabled={accountBusy}>
									Update
								</Button>
							</div>
						</form>
						<Separator />
						<div class="space-y-2">
							<div class="flex items-center justify-between gap-2">
								<span class="text-xs text-muted-foreground">Verify {me.user.email}</span>
								<Button
									variant="outline"
									size="sm"
									disabled={accountBusy}
									onclick={handleSendVerification}
								>
									Send Verification Code
								</Button>
							</div>
							<form onsubmit={handleVerifyEmail} class="flex gap-2">
								<Label for="acct-verify-tok" class="sr-only">Verification code</Label>
								<Input
									id="acct-verify-tok"
									type="text"
									bind:value={verifyToken}
									placeholder="Paste emailed verification code"
									class="flex-1"
								/>
								<Button type="submit" size="sm" disabled={accountBusy}>Verify</Button>
							</form>
						</div>
					</CardContent>
				</Card>
			</div>
		{/if}
	{/if}
</div>
