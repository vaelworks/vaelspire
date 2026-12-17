<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import SlideDrawer from '$lib/components/SlideDrawer.svelte';
	import {
		createMailProvider,
		deleteMailProvider,
		listMailProviders,
		testMailProvider,
		updateMailProvider,
		type MailProvider,
		type MailProviderKind
	} from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card, CardContent } from '$lib/components/ui/card/index.js';
	import { Checkbox } from '$lib/components/ui/checkbox/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import { NativeSelect } from '$lib/components/ui/native-select/index.js';
	import {
		Table,
		TableBody,
		TableCell,
		TableHead,
		TableHeader,
		TableRow
	} from '$lib/components/ui/table/index.js';

	let providers = $state<MailProvider[]>([]);
	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let drawerError = $state<string | null>(null);
	let confirmDeleteId = $state<string | null>(null);

	let formOpen = $state(false);
	let editingId = $state<string | null>(null);
	let name = $state('');
	let kind = $state<MailProviderKind>('smtp');
	let fromEmail = $state('');
	let fromName = $state('');
	let replyTo = $state('');
	let secret = $state('');
	let isDefault = $state(true);
	let enabled = $state(true);

	// Driver-specific fields
	let smtpHost = $state('');
	let smtpPort = $state('587');
	let smtpTlsMode = $state<'starttls' | 'tls' | 'none'>('starttls');
	let smtpUsername = $state('');
	let apiBaseUrl = $state('');
	let mailgunDomain = $state('');
	let mailgunRegion = $state<'us' | 'eu'>('us');
	let webhookUrl = $state('');

	let testDrawerOpen = $state(false);
	let testTarget = $state<MailProvider | null>(null);
	let testRecipient = $state('');
	let testSubject = $state('');
	let testDrawerError = $state<string | null>(null);

	const KIND_LABELS: Record<MailProviderKind, string> = {
		smtp: 'SMTP / STARTTLS',
		resend: 'Resend',
		postmark: 'Postmark',
		sendgrid: 'SendGrid',
		mailgun: 'Mailgun',
		webhook: 'Webhook Sink',
		console: 'Console Log'
	};

	async function loadProviders() {
		loading = true;
		error = null;
		confirmDeleteId = null;
		try {
			providers = await listMailProviders();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load mail providers';
		} finally {
			loading = false;
		}
	}

	function onTenantChanged() {
		formOpen = false;
		testDrawerOpen = false;
		loadProviders();
	}

	onMount(() => {
		loadProviders();
		window.addEventListener('vaelspire-tenant-change', onTenantChanged);
	});

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('vaelspire-tenant-change', onTenantChanged);
		}
	});

	function openCreateDrawer() {
		editingId = null;
		drawerError = null;
		name = '';
		kind = 'smtp';
		fromEmail = '';
		fromName = '';
		replyTo = '';
		secret = '';
		isDefault = providers.length === 0;
		enabled = true;
		smtpHost = '';
		smtpPort = '587';
		smtpTlsMode = 'starttls';
		smtpUsername = '';
		apiBaseUrl = '';
		mailgunDomain = '';
		mailgunRegion = 'us';
		webhookUrl = '';
		formOpen = true;
	}

	function openEditDrawer(p: MailProvider) {
		editingId = p.id;
		drawerError = null;
		name = p.name;
		kind = p.kind;
		fromEmail = p.from_email;
		fromName = p.from_name;
		replyTo = p.reply_to;
		secret = '';
		isDefault = p.is_default;
		enabled = p.enabled;
		smtpHost = String(p.config.host ?? '');
		smtpPort = String(p.config.port ?? '587');
		smtpTlsMode = (p.config.tls_mode as 'starttls' | 'tls' | 'none') || 'starttls';
		smtpUsername = String(p.config.username ?? '');
		apiBaseUrl = String(p.config.api_base_url ?? '');
		mailgunDomain = String(p.config.domain ?? '');
		mailgunRegion = (p.config.region as 'us' | 'eu') || 'us';
		webhookUrl = String(p.config.url ?? '');
		formOpen = true;
	}

	function buildDriverConfig(): Record<string, unknown> {
		if (kind === 'smtp') {
			return {
				host: smtpHost.trim(),
				port: Number(smtpPort) || 587,
				tls_mode: smtpTlsMode,
				username: smtpUsername.trim()
			};
		}
		if (kind === 'resend' || kind === 'postmark' || kind === 'sendgrid') {
			return apiBaseUrl.trim() ? { api_base_url: apiBaseUrl.trim() } : {};
		}
		if (kind === 'mailgun') {
			const cfg: Record<string, unknown> = {
				domain: mailgunDomain.trim(),
				region: mailgunRegion
			};
			if (apiBaseUrl.trim()) cfg.api_base_url = apiBaseUrl.trim();
			return cfg;
		}
		if (kind === 'webhook') {
			return { url: webhookUrl.trim() };
		}
		return {};
	}

	async function handleSaveProvider(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		drawerError = null;
		notice = null;
		try {
			const config = buildDriverConfig();
			if (editingId) {
				const payload: Parameters<typeof updateMailProvider>[1] = {
					name: name.trim(),
					from_email: fromEmail.trim(),
					from_name: fromName.trim(),
					reply_to: replyTo.trim(),
					config,
					is_default: isDefault,
					enabled
				};
				if (secret.trim()) payload.secret = secret.trim();
				await updateMailProvider(editingId, payload);
				notice = 'Mail provider updated.';
			} else {
				await createMailProvider({
					name: name.trim(),
					kind,
					from_email: fromEmail.trim(),
					from_name: fromName.trim(),
					reply_to: replyTo.trim(),
					config,
					secret: secret.trim() || undefined,
					is_default: isDefault,
					enabled
				});
				notice = 'Mail provider configured.';
			}
			formOpen = false;
			await loadProviders();
		} catch (err) {
			drawerError = err instanceof Error ? err.message : 'Failed to save mail provider';
		} finally {
			busy = false;
		}
	}

	async function handleSetDefault(p: MailProvider) {
		busy = true;
		error = null;
		notice = null;
		try {
			await updateMailProvider(p.id, { is_default: true, enabled: true });
			notice = `'${p.name}' set as default mail provider.`;
			await loadProviders();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to update default provider';
		} finally {
			busy = false;
		}
	}

	async function handleDelete(id: string) {
		confirmDeleteId = null;
		busy = true;
		error = null;
		notice = null;
		try {
			await deleteMailProvider(id);
			notice = 'Mail provider deleted.';
			await loadProviders();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to delete mail provider';
		} finally {
			busy = false;
		}
	}

	function openTestDrawer(p: MailProvider) {
		testTarget = p;
		testRecipient = '';
		testSubject = 'Vaelspire Test Email';
		testDrawerError = null;
		testDrawerOpen = true;
	}

	async function handleSendTest(e: SubmitEvent) {
		e.preventDefault();
		if (!testTarget) return;
		busy = true;
		testDrawerError = null;
		notice = null;
		try {
			const res = await testMailProvider(
				testTarget.id,
				testRecipient.trim(),
				testSubject.trim() || undefined
			);
			testDrawerOpen = false;
			notice = `${res.message} (${res.kind})`;
			await loadProviders();
		} catch (err) {
			testDrawerError = err instanceof Error ? err.message : 'Test email delivery failed';
		} finally {
			busy = false;
		}
	}
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Mail Providers</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Configure outbound SMTP relays or HTTP email APIs for invitations, verification, and
				notifications.
			</p>
		</div>
		<Button onclick={openCreateDrawer}>
			<PlusIcon class="size-4" aria-hidden="true" />
			<span>Add Mail Provider</span>
		</Button>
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

	<Card>
		<CardContent>
			{#if loading}
				<div role="status" aria-busy="true" class="text-sm text-muted-foreground">
					Loading mail providers...
				</div>
			{:else if providers.length === 0}
				<p class="text-sm text-muted-foreground">
					No mail providers configured yet for this tenant.
				</p>
			{:else}
				<div class="divide-y divide-border md:hidden">
					{#each providers as p (p.id)}
						<div class="space-y-2.5 py-3.5">
							<div class="flex items-start justify-between gap-2">
								<div class="min-w-0">
									<div class="text-sm font-semibold text-foreground">{p.name}</div>
									<div class="text-xs text-[var(--vael-accent-text)]">{KIND_LABELS[p.kind]}</div>
								</div>
								<Badge variant={p.is_default ? 'warning' : 'outline'}>
									{p.is_default ? 'Default' : p.enabled ? 'Enabled' : 'Disabled'}
								</Badge>
							</div>
							<div class="text-xs break-all text-secondary-foreground">From: {p.from_email}</div>
							<div class="text-xs text-muted-foreground">
								Last test: {p.last_test_status || 'never tested'}
							</div>
							<div class="flex flex-wrap gap-2 pt-1">
								<Button variant="outline" size="sm" onclick={() => openTestDrawer(p)}>Test</Button>
								<Button variant="outline" size="sm" onclick={() => openEditDrawer(p)}>Edit</Button>
								{#if !p.is_default}
									<Button variant="outline" size="sm" onclick={() => handleSetDefault(p)}>
										Set Default
									</Button>
								{/if}
								{#if confirmDeleteId === p.id}
									<Button variant="destructive" size="sm" onclick={() => handleDelete(p.id)}>
										Confirm
									</Button>
									<Button variant="outline" size="sm" onclick={() => (confirmDeleteId = null)}>
										Cancel
									</Button>
								{:else}
									<Button variant="destructive" size="sm" onclick={() => (confirmDeleteId = p.id)}>
										Delete
									</Button>
								{/if}
							</div>
						</div>
					{/each}
				</div>

				<div class="hidden md:block">
					<Table>
						<TableHeader>
							<TableRow>
								<TableHead>Provider</TableHead>
								<TableHead>Driver</TableHead>
								<TableHead>Sender</TableHead>
								<TableHead>Status</TableHead>
								<TableHead>Last Test</TableHead>
								<TableHead class="text-right">Actions</TableHead>
							</TableRow>
						</TableHeader>
						<TableBody>
							{#each providers as p (p.id)}
								<TableRow>
									<TableCell class="font-medium text-foreground">{p.name}</TableCell>
									<TableCell class="text-xs text-[var(--vael-accent-text)]">
										{KIND_LABELS[p.kind]}
									</TableCell>
									<TableCell class="text-xs text-secondary-foreground">{p.from_email}</TableCell>
									<TableCell>
										<div class="flex items-center gap-1.5">
											{#if p.is_default}
												<Badge variant="warning">Default</Badge>
											{/if}
											<Badge variant={p.enabled ? 'success' : 'outline'}>
												{p.enabled ? 'Enabled' : 'Disabled'}
											</Badge>
										</div>
									</TableCell>
									<TableCell class="text-xs">
										{#if p.last_test_status === 'ok'}
											<span class="text-[var(--vael-status-success)]">Verified</span>
										{:else if p.last_test_status === 'error'}
											<span class="text-destructive">Failed</span>
										{:else}
											<span class="text-muted-foreground">Untested</span>
										{/if}
									</TableCell>
									<TableCell class="text-right">
										<div class="inline-flex items-center gap-2">
											<Button variant="outline" size="sm" onclick={() => openTestDrawer(p)}>
												Test
											</Button>
											<Button variant="outline" size="sm" onclick={() => openEditDrawer(p)}>
												Edit
											</Button>
											{#if !p.is_default}
												<Button variant="outline" size="sm" onclick={() => handleSetDefault(p)}>
													Set Default
												</Button>
											{/if}
											{#if confirmDeleteId === p.id}
												<Button variant="destructive" size="sm" onclick={() => handleDelete(p.id)}>
													Confirm
												</Button>
												<Button
													variant="outline"
													size="sm"
													onclick={() => (confirmDeleteId = null)}
												>
													Cancel
												</Button>
											{:else}
												<Button
													variant="destructive"
													size="sm"
													onclick={() => (confirmDeleteId = p.id)}
												>
													Delete
												</Button>
											{/if}
										</div>
									</TableCell>
								</TableRow>
							{/each}
						</TableBody>
					</Table>
				</div>
			{/if}
		</CardContent>
	</Card>
</div>

<SlideDrawer
	open={formOpen}
	title={editingId ? 'Edit Mail Provider' : 'Add Mail Provider'}
	subtitle="Credentials are encrypted before storage and never displayed again"
	error={drawerError}
	onClose={() => {
		drawerError = null;
		formOpen = false;
	}}
>
	<form onsubmit={handleSaveProvider} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="mp-name">Provider Label</Label>
			<Input
				id="mp-name"
				type="text"
				required
				bind:value={name}
				placeholder="e.g. Production Postmark"
			/>
		</div>

		{#if !editingId}
			<div class="space-y-1.5">
				<Label for="mp-kind">Mail Driver</Label>
				<NativeSelect id="mp-kind" bind:value={kind}>
					<option value="smtp">SMTP / STARTTLS</option>
					<option value="resend">Resend</option>
					<option value="postmark">Postmark</option>
					<option value="sendgrid">SendGrid</option>
					<option value="mailgun">Mailgun</option>
					<option value="webhook">Webhook Sink</option>
					<option value="console">Console Log (Dev)</option>
				</NativeSelect>
			</div>
		{/if}

		<div class="grid gap-3 sm:grid-cols-2">
			<div class="space-y-1.5">
				<Label for="mp-from-email">From Email</Label>
				<Input
					id="mp-from-email"
					type="email"
					required
					bind:value={fromEmail}
					placeholder="auth@company.com"
				/>
			</div>
			<div class="space-y-1.5">
				<Label for="mp-from-name">From Name</Label>
				<Input id="mp-from-name" type="text" bind:value={fromName} placeholder="Acme Identity" />
			</div>
		</div>

		<div class="space-y-1.5">
			<Label for="mp-reply-to">Reply-To Email (optional)</Label>
			<Input id="mp-reply-to" type="email" bind:value={replyTo} placeholder="support@company.com" />
		</div>

		{#if kind === 'smtp'}
			<div class="grid gap-3 sm:grid-cols-3">
				<div class="space-y-1.5 sm:col-span-2">
					<Label for="mp-smtp-host">SMTP Host</Label>
					<Input
						id="mp-smtp-host"
						type="text"
						required
						bind:value={smtpHost}
						placeholder="smtp.example.com"
					/>
				</div>
				<div class="space-y-1.5">
					<Label for="mp-smtp-port">Port</Label>
					<Input
						id="mp-smtp-port"
						type="number"
						min={1}
						max={65535}
						bind:value={smtpPort}
						class="tabular-nums"
					/>
				</div>
			</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="mp-smtp-tls">TLS Mode</Label>
					<NativeSelect id="mp-smtp-tls" bind:value={smtpTlsMode}>
						<option value="starttls">STARTTLS</option>
						<option value="tls">Implicit TLS (SMTPS)</option>
						<option value="none">Plaintext (Local Dev)</option>
					</NativeSelect>
				</div>
				<div class="space-y-1.5">
					<Label for="mp-smtp-user">SMTP Username</Label>
					<Input
						id="mp-smtp-user"
						type="text"
						bind:value={smtpUsername}
						placeholder="apikey or username"
					/>
				</div>
			</div>
		{:else if kind === 'mailgun'}
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="mp-mg-domain">Sending Domain</Label>
					<Input
						id="mp-mg-domain"
						type="text"
						required
						bind:value={mailgunDomain}
						placeholder="mg.company.com"
					/>
				</div>
				<div class="space-y-1.5">
					<Label for="mp-mg-region">Region</Label>
					<NativeSelect id="mp-mg-region" bind:value={mailgunRegion}>
						<option value="us">US</option>
						<option value="eu">EU</option>
					</NativeSelect>
				</div>
			</div>
		{:else if kind === 'webhook'}
			<div class="space-y-1.5">
				<Label for="mp-wh-url">Webhook Endpoint URL</Label>
				<Input
					id="mp-wh-url"
					type="url"
					required
					bind:value={webhookUrl}
					placeholder="https://hooks.example.com/mail"
				/>
			</div>
		{/if}

		{#if kind === 'resend' || kind === 'postmark' || kind === 'sendgrid' || kind === 'mailgun'}
			<div class="space-y-1.5">
				<Label for="mp-api-base">Custom API Base URL (optional)</Label>
				<Input
					id="mp-api-base"
					type="url"
					bind:value={apiBaseUrl}
					placeholder="Leave blank for official vendor endpoint"
				/>
			</div>
		{/if}

		{#if kind !== 'console'}
			<div class="space-y-1.5">
				<Label for="mp-secret">
					{kind === 'smtp'
						? 'SMTP Password'
						: kind === 'webhook'
							? 'Bearer Token (optional)'
							: 'API Key'}
					{editingId ? ' (leave blank to keep existing)' : ''}
				</Label>
				<Input
					id="mp-secret"
					type="password"
					required={!editingId && kind !== 'smtp' && kind !== 'webhook'}
					bind:value={secret}
					placeholder={editingId ? 'Unchanged' : 'Enter secret credential'}
				/>
			</div>
		{/if}

		<div class="flex flex-wrap gap-4 text-xs">
			<div class="flex items-center gap-2">
				<Checkbox id="mp-is-default" bind:checked={isDefault} />
				<Label for="mp-is-default" class="cursor-pointer font-normal">Set as tenant default</Label>
			</div>
			<div class="flex items-center gap-2">
				<Checkbox id="mp-enabled" bind:checked={enabled} />
				<Label for="mp-enabled" class="cursor-pointer font-normal">Enabled</Label>
			</div>
		</div>

		<div class="flex justify-end gap-2 pt-2">
			<Button variant="outline" onclick={() => (formOpen = false)}>Cancel</Button>
			<Button type="submit" disabled={busy}>
				{busy ? 'Saving...' : editingId ? 'Save Changes' : 'Save Provider'}
			</Button>
		</div>
	</form>
</SlideDrawer>

<SlideDrawer
	open={testDrawerOpen}
	title="Send Test Email"
	subtitle={testTarget ? `Dispatch via ${testTarget.name}` : ''}
	error={testDrawerError}
	onClose={() => {
		testDrawerError = null;
		testDrawerOpen = false;
	}}
>
	<form onsubmit={handleSendTest} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="test-to">Recipient Email</Label>
			<Input
				id="test-to"
				type="email"
				required
				bind:value={testRecipient}
				placeholder="you@company.com"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="test-subject">Subject</Label>
			<Input
				id="test-subject"
				type="text"
				bind:value={testSubject}
				placeholder="Vaelspire Test Email"
			/>
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button variant="outline" onclick={() => (testDrawerOpen = false)}>Cancel</Button>
			<Button type="submit" disabled={busy}>
				{busy ? 'Sending...' : 'Send Test Email'}
			</Button>
		</div>
	</form>
</SlideDrawer>
