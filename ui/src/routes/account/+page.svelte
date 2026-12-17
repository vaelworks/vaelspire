<script lang="ts">
	import { resolve } from '$app/paths';
	import { onMount } from 'svelte';
	import KeyRoundIcon from '@lucide/svelte/icons/key-round';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import Trash2Icon from '@lucide/svelte/icons/trash-2';
	import UploadIcon from '@lucide/svelte/icons/upload';
	import {
		addAccountAddress,
		addAccountEmail,
		addAccountPhone,
		changePassword,
		confirmEmailAddressVerification,
		deleteAccountAddress,
		deleteAccountAvatar,
		deleteAccountEmail,
		deleteAccountPhone,
		getAccountProfile,
		getDiscovery,
		getPortalMe,
		passkeyRegisterBegin,
		passkeyRegisterFinish,
		requestEmailAddressVerification,
		setPrimaryAccountEmail,
		updateAccountAddress,
		updateAccountPhone,
		updateAccountProfile,
		uploadAccountAvatar,
		type AccountProfileBundle,
		type AvatarMode,
		type DiscoveryDoc,
		type PortalMe,
		type SocialLink,
		type UserAddressEntry
	} from '$lib/api';
	import { formatTier } from '$lib/format';
	import { createBrowserPasskey, isWebAuthnSupported } from '$lib/passkey';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import {
		Card,
		CardContent,
		CardDescription,
		CardFooter,
		CardHeader,
		CardTitle
	} from '$lib/components/ui/card/index.js';
	import { Checkbox } from '$lib/components/ui/checkbox/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import { NativeSelect } from '$lib/components/ui/native-select/index.js';
	import { Separator } from '$lib/components/ui/separator/index.js';
	import { Tabs, TabsList, TabsTrigger } from '$lib/components/ui/tabs/index.js';

	type AccountTab = 'profile' | 'contacts' | 'addresses' | 'security';

	let tab = $state<AccountTab>('profile');
	let me = $state<PortalMe | null>(null);
	let discovery = $state<DiscoveryDoc | null>(null);
	let bundle = $state<AccountProfileBundle | null>(null);

	let loading = $state(true);
	let busy = $state(false);
	let accountBusy = $state(false);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);

	// Profile form state
	let firstName = $state('');
	let middleName = $state('');
	let lastName = $state('');
	let pseudonym = $state('');
	let dateOfBirth = $state('');
	let country = $state('');
	let avatarMode = $state<AvatarMode>('none');
	let socialLinks = $state<SocialLink[]>([]);
	let newSocialPlatform = $state('');
	let newSocialHandle = $state('');

	// Emails & Phones
	let newEmailAddr = $state('');
	let emailVerifyToken = $state('');
	let devTokenHint = $state<string | null>(null);

	let newPhoneNumber = $state('');
	let newPhoneLabel = $state('mobile');
	let newPhonePrimary = $state(false);

	// Addresses
	let editingAddrId = $state<string | null>(null);
	let addrLabel = $state('');
	let addrTags = $state('billing, shipping');
	let addrRecipient = $state('');
	let addrLine1 = $state('');
	let addrLine2 = $state('');
	let addrCity = $state('');
	let addrRegion = $state('');
	let addrPostal = $state('');
	let addrCountry = $state('');
	let addrDefault = $state(false);

	// Security & Passkeys
	let currentPassword = $state('');
	let newPassword = $state('');

	function hydrateProfileForm(b: AccountProfileBundle) {
		bundle = b;
		firstName = b.profile.first_name ?? '';
		middleName = b.profile.middle_name ?? '';
		lastName = b.profile.last_name ?? '';
		pseudonym = b.profile.pseudonym ?? '';
		dateOfBirth = b.profile.date_of_birth ?? '';
		country = b.profile.country ?? '';
		avatarMode =
			b.profile.avatar_mode === 'uploaded' || b.profile.avatar_mode === 'gravatar'
				? b.profile.avatar_mode
				: 'none';
		socialLinks = [...(b.profile.social_links ?? [])];
	}

	async function loadAccountData() {
		loading = true;
		error = null;
		try {
			const [portalMe, disc, prof] = await Promise.all([
				getPortalMe(),
				getDiscovery(),
				getAccountProfile()
			]);
			me = portalMe;
			discovery = disc;
			hydrateProfileForm(prof);
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load account workspace';
		} finally {
			loading = false;
		}
	}

	onMount(loadAccountData);

	const passkeyEnabled = $derived(discovery?.passkey?.enabled === true);
	const policy = $derived(bundle?.policy);

	function switchTab(next: string) {
		if (next === 'profile' || next === 'contacts' || next === 'addresses' || next === 'security') {
			tab = next;
			error = null;
			notice = null;
		}
	}

	function addSocialRow() {
		const p = newSocialPlatform.trim();
		const h = newSocialHandle.trim();
		if (!p || !h) return;
		socialLinks = [...socialLinks, { platform: p, value: h }];
		newSocialPlatform = '';
		newSocialHandle = '';
	}

	function removeSocialRow(idx: number) {
		socialLinks = socialLinks.filter((_, i) => i !== idx);
	}

	async function handleSaveProfile(event: SubmitEvent) {
		event.preventDefault();
		accountBusy = true;
		error = null;
		notice = null;
		try {
			const updated = await updateAccountProfile({
				first_name: firstName.trim(),
				middle_name: middleName.trim(),
				last_name: lastName.trim(),
				pseudonym: pseudonym.trim() || null,
				date_of_birth: dateOfBirth.trim() || null,
				country: country.trim().toUpperCase() || null,
				avatar_mode: avatarMode,
				social_links: socialLinks
			});
			hydrateProfileForm(updated);
			me = await getPortalMe();
			notice = 'Profile updated.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to save profile';
		} finally {
			accountBusy = false;
		}
	}

	async function handleAvatarUpload(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		if (!file) return;
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await uploadAccountAvatar(file);
			const refreshed = await getAccountProfile();
			hydrateProfileForm(refreshed);
			notice = 'Avatar resized to 256×256 PNG and saved.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to upload avatar';
		} finally {
			input.value = '';
			accountBusy = false;
		}
	}

	async function handleDeleteAvatar() {
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await deleteAccountAvatar();
			const refreshed = await getAccountProfile();
			hydrateProfileForm(refreshed);
			notice = 'Uploaded avatar removed.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to remove avatar';
		} finally {
			accountBusy = false;
		}
	}

	async function handleAddEmail(event: SubmitEvent) {
		event.preventDefault();
		if (!newEmailAddr.trim()) return;
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await addAccountEmail(newEmailAddr.trim());
			newEmailAddr = '';
			const refreshed = await getAccountProfile();
			hydrateProfileForm(refreshed);
			notice = 'Email added. Request verification before setting it as primary or signing in.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to add email';
		} finally {
			accountBusy = false;
		}
	}

	async function handleRequestEmailVerify(emailId: string) {
		accountBusy = true;
		error = null;
		notice = null;
		devTokenHint = null;
		try {
			const res = await requestEmailAddressVerification(emailId);
			notice = res.delivered_via_mail_provider
				? `Verification code sent to ${res.email}.`
				: `Verification code issued for ${res.email}.`;
			if (res.verification_token) {
				devTokenHint = `Development verification token: ${res.verification_token}`;
			}
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to send verification code';
		} finally {
			accountBusy = false;
		}
	}

	async function handleConfirmEmailVerify(event: SubmitEvent) {
		event.preventDefault();
		if (!emailVerifyToken.trim()) return;
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await confirmEmailAddressVerification(emailVerifyToken.trim());
			emailVerifyToken = '';
			const refreshed = await getAccountProfile();
			hydrateProfileForm(refreshed);
			notice = 'Email address verified.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Verification failed';
		} finally {
			accountBusy = false;
		}
	}

	async function handlePromoteEmail(emailId: string) {
		accountBusy = true;
		error = null;
		notice = null;
		try {
			const res = await setPrimaryAccountEmail(emailId);
			const refreshed = await getAccountProfile();
			hydrateProfileForm(refreshed);
			me = await getPortalMe();
			notice = `Primary email updated to ${res.primary_email}.`;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to update primary email';
		} finally {
			accountBusy = false;
		}
	}

	async function handleDeleteEmail(emailId: string) {
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await deleteAccountEmail(emailId);
			const refreshed = await getAccountProfile();
			hydrateProfileForm(refreshed);
			notice = 'Email removed.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to remove email';
		} finally {
			accountBusy = false;
		}
	}

	async function handleAddPhone(event: SubmitEvent) {
		event.preventDefault();
		if (!newPhoneNumber.trim()) return;
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await addAccountPhone({
				phone: newPhoneNumber.trim(),
				label: newPhoneLabel.trim() || 'mobile',
				is_primary: newPhonePrimary
			});
			newPhoneNumber = '';
			newPhonePrimary = false;
			const refreshed = await getAccountProfile();
			hydrateProfileForm(refreshed);
			notice = 'Phone number saved in E.164 format.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to add phone number';
		} finally {
			accountBusy = false;
		}
	}

	async function handleMakePhonePrimary(phoneId: string) {
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await updateAccountPhone(phoneId, { is_primary: true });
			const refreshed = await getAccountProfile();
			hydrateProfileForm(refreshed);
			notice = 'Primary phone updated.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to update primary phone';
		} finally {
			accountBusy = false;
		}
	}

	async function handleDeletePhone(phoneId: string) {
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await deleteAccountPhone(phoneId);
			const refreshed = await getAccountProfile();
			hydrateProfileForm(refreshed);
			notice = 'Phone number removed.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to remove phone number';
		} finally {
			accountBusy = false;
		}
	}

	function resetAddressForm() {
		editingAddrId = null;
		addrLabel = '';
		addrTags = 'billing, shipping';
		addrRecipient = '';
		addrLine1 = '';
		addrLine2 = '';
		addrCity = '';
		addrRegion = '';
		addrPostal = '';
		addrCountry = country || 'US';
		addrDefault = false;
	}

	function startEditAddress(addr: UserAddressEntry) {
		editingAddrId = addr.id;
		addrLabel = addr.label;
		addrTags = (addr.tags ?? []).join(', ');
		addrRecipient = addr.recipient_name;
		addrLine1 = addr.line1;
		addrLine2 = addr.line2;
		addrCity = addr.city;
		addrRegion = addr.region;
		addrPostal = addr.postal_code;
		addrCountry = addr.country;
		addrDefault = addr.is_default;
	}

	async function handleSaveAddress(event: SubmitEvent) {
		event.preventDefault();
		accountBusy = true;
		error = null;
		notice = null;
		const parsedTags = addrTags
			.split(',')
			.map((t) => t.trim().toLowerCase())
			.filter(Boolean);
		const payload = {
			label: addrLabel.trim(),
			tags: parsedTags,
			recipient_name: addrRecipient.trim(),
			line1: addrLine1.trim(),
			line2: addrLine2.trim(),
			city: addrCity.trim(),
			region: addrRegion.trim(),
			postal_code: addrPostal.trim(),
			country: addrCountry.trim().toUpperCase(),
			is_default: addrDefault
		};
		try {
			if (editingAddrId) {
				await updateAccountAddress(editingAddrId, payload);
				notice = 'Address updated.';
			} else {
				await addAccountAddress(payload);
				notice = 'Address saved.';
			}
			resetAddressForm();
			const refreshed = await getAccountProfile();
			hydrateProfileForm(refreshed);
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to save address';
		} finally {
			accountBusy = false;
		}
	}

	async function handleDeleteAddress(addrId: string) {
		accountBusy = true;
		error = null;
		notice = null;
		try {
			await deleteAccountAddress(addrId);
			if (editingAddrId === addrId) resetAddressForm();
			const refreshed = await getAccountProfile();
			hydrateProfileForm(refreshed);
			notice = 'Address removed.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to remove address';
		} finally {
			accountBusy = false;
		}
	}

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
</script>

<div class="space-y-6">
	<div>
		<h1 class="text-2xl font-bold text-foreground">Account &amp; Profile</h1>
		<p class="mt-1 text-sm text-muted-foreground">
			Manage your identity profile, verified contact channels, addresses, and hardware security
			keys.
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
	{#if devTokenHint}
		<Alert variant="warning">
			<AlertDescription>{devTokenHint}</AlertDescription>
		</Alert>
	{/if}

	<Tabs value={tab} onValueChange={switchTab}>
		<TabsList class="flex-wrap">
			<TabsTrigger value="profile">Profile</TabsTrigger>
			<TabsTrigger value="contacts">Emails &amp; Phones</TabsTrigger>
			<TabsTrigger value="addresses">Addresses</TabsTrigger>
			<TabsTrigger value="security">Security &amp; Passkeys</TabsTrigger>
		</TabsList>
	</Tabs>

	{#if loading}
		<Card role="status" aria-busy="true">
			<CardContent class="text-sm text-muted-foreground">Loading account workspace...</CardContent>
		</Card>
	{:else if tab === 'profile' && bundle}
		<div class="grid gap-6 lg:grid-cols-3">
			<Card>
				<CardHeader>
					<CardTitle class="text-[var(--vael-accent-text)]">Avatar (256×256)</CardTitle>
					<CardDescription>
						Uploads are normalized server-side to an exact 256×256 PNG or resolved via Gravatar.
					</CardDescription>
				</CardHeader>
				<CardContent class="space-y-4">
					<div class="flex items-center gap-4">
						{#if bundle.profile.avatar_url}
							<img
								src={bundle.profile.avatar_url}
								alt="Account avatar"
								class="h-20 w-20 rounded-xl border border-border object-cover"
							/>
						{:else}
							<div
								class="flex h-20 w-20 items-center justify-center rounded-xl border border-border bg-muted text-xl font-bold text-foreground uppercase"
							>
								{(firstName || bundle.primary_email).slice(0, 2)}
							</div>
						{/if}
						<div class="min-w-0 space-y-1 text-xs">
							<div class="font-medium text-foreground">{bundle.profile.display_name}</div>
							<div class="truncate text-muted-foreground">{bundle.primary_email}</div>
							<Badge variant="outline">{avatarMode}</Badge>
						</div>
					</div>

					<div class="space-y-1.5">
						<Label for="avatar-mode">Avatar Source</Label>
						<NativeSelect id="avatar-mode" bind:value={avatarMode}>
							<option value="none">Initials / None</option>
							<option value="uploaded" disabled={!bundle.profile.has_uploaded_avatar}>
								Uploaded 256×256 PNG
							</option>
							{#if policy?.allow_gravatar}
								<option value="gravatar">Gravatar (SHA-256)</option>
							{/if}
						</NativeSelect>
					</div>

					<div class="flex flex-wrap gap-2">
						<label
							class="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium text-foreground hover:bg-muted"
						>
							<UploadIcon class="size-3.5" aria-hidden="true" />
							<span>Upload Image</span>
							<input
								type="file"
								accept="image/png,image/jpeg,image/webp,image/gif"
								class="sr-only"
								disabled={accountBusy}
								onchange={handleAvatarUpload}
							/>
						</label>
						{#if bundle.profile.has_uploaded_avatar}
							<Button
								type="button"
								variant="outline"
								size="sm"
								disabled={accountBusy}
								onclick={handleDeleteAvatar}
							>
								Remove Upload
							</Button>
						{/if}
					</div>
				</CardContent>
			</Card>

			<Card class="lg:col-span-2">
				<CardHeader>
					<CardTitle class="text-[var(--vael-accent-text)]">Identity Details</CardTitle>
					<CardDescription>
						Optional fields follow your organization profile policy.
					</CardDescription>
				</CardHeader>
				<CardContent>
					<form onsubmit={handleSaveProfile} class="space-y-4">
						<div class="grid gap-4 sm:grid-cols-3">
							<div class="space-y-1.5">
								<Label for="prof-first">
									First Name {policy?.require_name ? '*' : ''}
								</Label>
								<Input
									id="prof-first"
									required={Boolean(policy?.require_name)}
									bind:value={firstName}
									placeholder="Jane"
								/>
							</div>
							<div class="space-y-1.5">
								<Label for="prof-middle">Middle Name</Label>
								<Input id="prof-middle" bind:value={middleName} placeholder="Optional" />
							</div>
							<div class="space-y-1.5">
								<Label for="prof-last">
									Last Name {policy?.require_name ? '*' : ''}
								</Label>
								<Input
									id="prof-last"
									required={Boolean(policy?.require_name)}
									bind:value={lastName}
									placeholder="Doe"
								/>
							</div>
						</div>

						<div class="grid gap-4 sm:grid-cols-3">
							<div class="space-y-1.5">
								<Label for="prof-pseudo">
									Pseudonym / Handle {policy?.require_pseudonym ? '*' : ''}
								</Label>
								<Input
									id="prof-pseudo"
									required={Boolean(policy?.require_pseudonym)}
									bind:value={pseudonym}
									placeholder="handle_01"
								/>
								{#if policy?.allow_pseudonym_login}
									<p class="text-[11px] text-muted-foreground">Accepted at sign-in.</p>
								{/if}
							</div>
							<div class="space-y-1.5">
								<Label for="prof-dob">
									Date of Birth {policy?.require_dob ? '*' : ''}
								</Label>
								<Input
									id="prof-dob"
									required={Boolean(policy?.require_dob)}
									bind:value={dateOfBirth}
									placeholder="YYYY-MM-DD"
								/>
							</div>
							<div class="space-y-1.5">
								<Label for="prof-country">
									Country (ISO-2) {policy?.require_country ? '*' : ''}
								</Label>
								<Input
									id="prof-country"
									maxlength={2}
									required={Boolean(policy?.require_country)}
									bind:value={country}
									placeholder="US"
									class="uppercase"
								/>
							</div>
						</div>

						<Separator />

						<div class="space-y-2.5">
							<Label>Social Media Links (optional)</Label>
							{#if socialLinks.length > 0}
								<div class="space-y-2">
									{#each socialLinks as link, idx (`${link.platform}-${idx}`)}
										<div
											class="flex items-center justify-between gap-2 rounded-md border border-border px-3 py-1.5 text-xs"
										>
											<div class="min-w-0 truncate">
												<span class="font-medium text-foreground">{link.platform}:</span>
												<span class="text-muted-foreground">{link.value}</span>
											</div>
											<Button
												type="button"
												variant="ghost"
												size="sm"
												onclick={() => removeSocialRow(idx)}
											>
												<Trash2Icon class="size-3.5" aria-hidden="true" />
											</Button>
										</div>
									{/each}
								</div>
							{/if}
							<div class="grid gap-2 sm:grid-cols-5">
								<Input
									class="sm:col-span-2"
									bind:value={newSocialPlatform}
									placeholder="Platform (e.g. GitHub)"
								/>
								<Input
									class="sm:col-span-2"
									bind:value={newSocialHandle}
									placeholder="@handle or URL"
								/>
								<Button type="button" variant="outline" onclick={addSocialRow}>
									<PlusIcon class="size-3.5" aria-hidden="true" />
									Add
								</Button>
							</div>
						</div>

						<div class="flex justify-end">
							<Button type="submit" disabled={accountBusy}>
								{accountBusy ? 'Saving...' : 'Save Profile'}
							</Button>
						</div>
					</form>
				</CardContent>
			</Card>
		</div>
	{:else if tab === 'contacts' && bundle}
		<div class="grid gap-6 lg:grid-cols-2">
			<Card>
				<CardHeader>
					<CardTitle class="text-[var(--vael-accent-text)]">Email Addresses</CardTitle>
					<CardDescription>
						Verify additional email addresses to sign in or promote one as your primary email.
					</CardDescription>
				</CardHeader>
				<CardContent class="space-y-4">
					<div class="space-y-2">
						{#each bundle.emails as em (em.id)}
							<div
								class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border p-3 text-xs"
							>
								<div class="min-w-0 space-y-1">
									<div class="font-medium break-all text-foreground">{em.email}</div>
									<div class="flex flex-wrap gap-1.5">
										{#if em.is_primary}
											<Badge variant="success">Primary</Badge>
										{/if}
										{#if em.verified_at}
											<Badge variant="outline">Verified</Badge>
										{:else}
											<Badge variant="warning">Unverified</Badge>
										{/if}
									</div>
								</div>
								<div class="flex flex-wrap gap-1.5">
									{#if !em.verified_at}
										<Button
											size="sm"
											variant="outline"
											disabled={accountBusy}
											onclick={() => handleRequestEmailVerify(em.id)}
										>
											Send Code
										</Button>
									{/if}
									{#if !em.is_primary && em.verified_at}
										<Button
											size="sm"
											variant="outline"
											disabled={accountBusy}
											onclick={() => handlePromoteEmail(em.id)}
										>
											Make Primary
										</Button>
									{/if}
									{#if !em.is_primary}
										<Button
											size="sm"
											variant="destructive"
											disabled={accountBusy}
											onclick={() => handleDeleteEmail(em.id)}
										>
											Remove
										</Button>
									{/if}
								</div>
							</div>
						{/each}
					</div>

					<form onsubmit={handleAddEmail} class="flex gap-2">
						<Label for="add-sec-email" class="sr-only">Add email address</Label>
						<Input
							id="add-sec-email"
							type="email"
							required
							bind:value={newEmailAddr}
							placeholder="alias@example.com"
							class="flex-1"
						/>
						<Button type="submit" size="sm" disabled={accountBusy}>Add Email</Button>
					</form>

					<Separator />

					<form onsubmit={handleConfirmEmailVerify} class="space-y-2">
						<Label for="confirm-email-tok">Confirm Email Verification Token</Label>
						<div class="flex gap-2">
							<Input
								id="confirm-email-tok"
								type="text"
								bind:value={emailVerifyToken}
								placeholder="Paste emailed verification token"
								class="flex-1 font-mono"
							/>
							<Button type="submit" size="sm" disabled={accountBusy}>Verify</Button>
						</div>
					</form>
				</CardContent>
			</Card>

			<Card>
				<CardHeader>
					<CardTitle class="text-[var(--vael-accent-text)]">Phone Numbers (E.164)</CardTitle>
					<CardDescription>
						Stored in normalized international E.164 format with leading country calling code.
						{policy?.require_phone ? ' At least one phone number is required.' : ''}
					</CardDescription>
				</CardHeader>
				<CardContent class="space-y-4">
					{#if bundle.phones.length === 0}
						<p class="text-xs text-muted-foreground">No phone numbers on file.</p>
					{:else}
						<div class="space-y-2">
							{#each bundle.phones as ph (ph.id)}
								<div
									class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border p-3 text-xs"
								>
									<div class="min-w-0 space-y-1">
										<div class="font-mono font-medium text-foreground">{ph.phone_e164}</div>
										<div class="flex flex-wrap gap-1.5">
											<Badge variant="outline">{ph.label}</Badge>
											{#if ph.is_primary}
												<Badge variant="success">Default</Badge>
											{/if}
										</div>
									</div>
									<div class="flex flex-wrap gap-1.5">
										{#if !ph.is_primary}
											<Button
												size="sm"
												variant="outline"
												disabled={accountBusy}
												onclick={() => handleMakePhonePrimary(ph.id)}
											>
												Set Default
											</Button>
										{/if}
										<Button
											size="sm"
											variant="destructive"
											disabled={accountBusy}
											onclick={() => handleDeletePhone(ph.id)}
										>
											Remove
										</Button>
									</div>
								</div>
							{/each}
						</div>
					{/if}

					<Separator />

					<form onsubmit={handleAddPhone} class="space-y-3">
						<div class="grid gap-3 sm:grid-cols-3">
							<div class="space-y-1.5 sm:col-span-2">
								<Label for="add-phone-e164">International Phone</Label>
								<Input
									id="add-phone-e164"
									type="tel"
									required
									bind:value={newPhoneNumber}
									placeholder="+14155552671"
									class="font-mono"
								/>
							</div>
							<div class="space-y-1.5">
								<Label for="add-phone-label">Label</Label>
								<Input id="add-phone-label" bind:value={newPhoneLabel} placeholder="mobile" />
							</div>
						</div>
						<div class="flex items-center justify-between gap-3">
							<div class="flex items-center gap-2 text-xs">
								<Checkbox id="add-phone-primary" bind:checked={newPhonePrimary} />
								<Label for="add-phone-primary" class="cursor-pointer font-normal">
									Set as default phone
								</Label>
							</div>
							<Button type="submit" size="sm" disabled={accountBusy}>Add Phone</Button>
						</div>
					</form>
				</CardContent>
			</Card>
		</div>
	{:else if tab === 'addresses' && bundle}
		<div class="grid gap-6 lg:grid-cols-2">
			<Card>
				<CardHeader>
					<CardTitle class="text-[var(--vael-accent-text)]">Saved Addresses</CardTitle>
					<CardDescription>
						Tag addresses as billing, shipping, or custom organizational labels.
						{policy?.require_address ? ' At least one address is required.' : ''}
					</CardDescription>
				</CardHeader>
				<CardContent class="space-y-3">
					{#if bundle.addresses.length === 0}
						<p class="text-xs text-muted-foreground">No addresses saved yet.</p>
					{:else}
						{#each bundle.addresses as addr (addr.id)}
							<div class="space-y-2 rounded-lg border border-border p-3 text-xs">
								<div class="flex flex-wrap items-center justify-between gap-2">
									<div class="flex flex-wrap items-center gap-1.5">
										<span class="font-medium text-foreground">
											{addr.label || addr.recipient_name || 'Address'}
										</span>
										{#if addr.is_default}
											<Badge variant="success">Default</Badge>
										{/if}
										{#each addr.tags as t (t)}
											<Badge variant="outline">{t}</Badge>
										{/each}
									</div>
									<div class="flex gap-1.5">
										<Button size="sm" variant="outline" onclick={() => startEditAddress(addr)}>
											Edit
										</Button>
										<Button
											size="sm"
											variant="destructive"
											disabled={accountBusy}
											onclick={() => handleDeleteAddress(addr.id)}
										>
											Delete
										</Button>
									</div>
								</div>
								<div class="text-muted-foreground">
									{addr.line1}{addr.line2 ? `, ${addr.line2}` : ''}, {addr.city}{addr.region
										? `, ${addr.region}`
										: ''}
									{addr.postal_code} ({addr.country})
								</div>
							</div>
						{/each}
					{/if}
				</CardContent>
			</Card>

			<Card>
				<CardHeader>
					<CardTitle class="text-[var(--vael-accent-text)]">
						{editingAddrId ? 'Edit Address' : 'Add Address'}
					</CardTitle>
				</CardHeader>
				<CardContent>
					<form onsubmit={handleSaveAddress} class="space-y-3">
						<div class="grid gap-3 sm:grid-cols-2">
							<div class="space-y-1.5">
								<Label for="addr-label">Label</Label>
								<Input id="addr-label" bind:value={addrLabel} placeholder="HQ / Home" />
							</div>
							<div class="space-y-1.5">
								<Label for="addr-tags">Tags (comma separated)</Label>
								<Input id="addr-tags" bind:value={addrTags} placeholder="billing, shipping" />
							</div>
						</div>
						<div class="space-y-1.5">
							<Label for="addr-rec">Recipient Name</Label>
							<Input id="addr-rec" bind:value={addrRecipient} placeholder="Jane Doe" />
						</div>
						<div class="space-y-1.5">
							<Label for="addr-l1">Address Line 1 *</Label>
							<Input id="addr-l1" required bind:value={addrLine1} placeholder="123 Market St" />
						</div>
						<div class="space-y-1.5">
							<Label for="addr-l2">Address Line 2</Label>
							<Input id="addr-l2" bind:value={addrLine2} placeholder="Suite 400 (optional)" />
						</div>
						<div class="grid gap-3 sm:grid-cols-4">
							<div class="space-y-1.5 sm:col-span-2">
								<Label for="addr-city">City *</Label>
								<Input id="addr-city" required bind:value={addrCity} placeholder="San Francisco" />
							</div>
							<div class="space-y-1.5">
								<Label for="addr-region">State / Region</Label>
								<Input id="addr-region" bind:value={addrRegion} placeholder="CA" />
							</div>
							<div class="space-y-1.5">
								<Label for="addr-postal">Postal Code</Label>
								<Input id="addr-postal" bind:value={addrPostal} placeholder="94105" />
							</div>
						</div>
						<div class="flex flex-wrap items-center justify-between gap-3">
							<div class="flex items-center gap-3">
								<div class="w-24 space-y-1">
									<Label for="addr-country">Country *</Label>
									<Input
										id="addr-country"
										required
										maxlength={2}
										bind:value={addrCountry}
										placeholder="US"
										class="uppercase"
									/>
								</div>
								<div class="flex items-center gap-2 pt-5 text-xs">
									<Checkbox id="addr-default" bind:checked={addrDefault} />
									<Label for="addr-default" class="cursor-pointer font-normal">Default</Label>
								</div>
							</div>
							<div class="flex gap-2 pt-4">
								{#if editingAddrId}
									<Button type="button" variant="outline" size="sm" onclick={resetAddressForm}>
										Cancel
									</Button>
								{/if}
								<Button type="submit" size="sm" disabled={accountBusy}>
									{editingAddrId ? 'Update Address' : 'Save Address'}
								</Button>
							</div>
						</div>
					</form>
				</CardContent>
			</Card>
		</div>
	{:else}
		<div class="space-y-6">
			<Card>
				<CardHeader class="flex-row flex-wrap items-center justify-between gap-4">
					<div class="max-w-xl space-y-1">
						<CardTitle class="text-[var(--vael-accent-text)]">
							Passkeys (WebAuthn / FIDO2)
						</CardTitle>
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

				<Card class="max-w-xl">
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
			{/if}
		</div>
	{/if}
</div>
