<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import SlideDrawer from '$lib/components/SlideDrawer.svelte';
	import { formatRuleKind } from '$lib/format';
	import {
		createEmailRule,
		deleteEmailRule,
		listBotUsers,
		listEmailRules,
		setUserAccountKind,
		updateBotPolicy,
		type BotPolicy,
		type BotUserRow,
		type EmailRule
	} from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card, CardContent, CardHeader, CardTitle } from '$lib/components/ui/card/index.js';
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

	let rules = $state<EmailRule[]>([]);
	let knownBotDomains = $state<string[]>([]);
	let botUsers = $state<BotUserRow[]>([]);
	let policy = $state<BotPolicy>({
		block_known_bot_domains: false,
		block_existing_on_login: false,
		restrict_bot_sensitive_actions: false,
		bot_rate_limit_per_min: 0,
		require_client_owner: false,
		bot_max_token_ttl_secs: 0,
		bot_forbidden_scopes: []
	});
	let forbiddenScopesText = $state('');

	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let drawerError = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let confirmDeleteRuleId = $state<string | null>(null);

	let ruleDrawerOpen = $state(false);
	let ruleScope = $state<'tenant' | 'global'>('tenant');
	let ruleKind = $state<'block_email' | 'block_domain' | 'bot_domain'>('block_domain');
	let rulePattern = $state('');
	let ruleNote = $state('');
	let ruleRevokeExisting = $state(false);

	async function loadBotControls() {
		loading = true;
		error = null;
		confirmDeleteRuleId = null;
		try {
			const [er, bu] = await Promise.all([listEmailRules(), listBotUsers()]);
			rules = er.rules ?? [];
			knownBotDomains = er.known_bot_domains ?? [];
			policy = er.policy;
			forbiddenScopesText = (er.policy.bot_forbidden_scopes ?? []).join(', ');
			botUsers = bu ?? [];
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load bot controls';
		} finally {
			loading = false;
		}
	}

	function onTenantChanged() {
		ruleDrawerOpen = false;
		loadBotControls();
	}

	onMount(() => {
		loadBotControls();
		window.addEventListener('vaelspire-tenant-change', onTenantChanged);
	});

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('vaelspire-tenant-change', onTenantChanged);
		}
	});

	async function handleSavePolicy(event: SubmitEvent) {
		event.preventDefault();
		busy = true;
		error = null;
		notice = null;
		try {
			policy = await updateBotPolicy({
				...policy,
				bot_forbidden_scopes: forbiddenScopesText
					.split(/[,\s]+/)
					.map((s) => s.trim().toLowerCase())
					.filter(Boolean)
			});
			forbiddenScopesText = (policy.bot_forbidden_scopes ?? []).join(', ');
			notice = 'Bot and agent guardrails saved.';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to save bot policy';
		} finally {
			busy = false;
		}
	}

	async function handleAddRule(event: SubmitEvent) {
		event.preventDefault();
		busy = true;
		drawerError = null;
		notice = null;
		try {
			await createEmailRule({
				scope: ruleScope,
				rule_kind: ruleKind,
				pattern: rulePattern.trim(),
				note: ruleNote.trim(),
				revoke_existing: ruleRevokeExisting
			});
			rulePattern = '';
			ruleNote = '';
			ruleRevokeExisting = false;
			ruleDrawerOpen = false;
			notice = 'Email or domain rule added.';
			await loadBotControls();
		} catch (e) {
			drawerError = e instanceof Error ? e.message : 'Failed to add rule';
		} finally {
			busy = false;
		}
	}

	async function handleDeleteRule(id: string) {
		if (confirmDeleteRuleId !== id) {
			confirmDeleteRuleId = id;
			return;
		}
		confirmDeleteRuleId = null;
		busy = true;
		error = null;
		try {
			await deleteEmailRule(id);
			await loadBotControls();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to remove rule';
		} finally {
			busy = false;
		}
	}

	async function handleKindChange(userId: string, kind: 'human' | 'bot' | 'service_account') {
		busy = true;
		error = null;
		try {
			await setUserAccountKind(userId, kind);
			await loadBotControls();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to update account kind';
		} finally {
			busy = false;
		}
	}
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Bot Controls &amp; Email Rules</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Detect non-human accounts, configure domain blocklists, and cap agent token privileges.
			</p>
		</div>
		<Button
			onclick={() => {
				drawerError = null;
				ruleDrawerOpen = true;
			}}
		>
			<PlusIcon class="size-4" aria-hidden="true" />
			<span>Add Email Rule</span>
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

	{#if loading}
		<Card role="status" aria-busy="true">
			<CardContent class="text-sm text-muted-foreground">Loading bot policy...</CardContent>
		</Card>
	{:else}
		<Card>
			<CardHeader>
				<CardTitle class="text-[var(--vael-accent-text)]">Tenant Bot Policy</CardTitle>
			</CardHeader>
			<CardContent>
				<form onsubmit={handleSavePolicy} class="grid gap-4 md:grid-cols-2">
					<div class="space-y-3 text-sm">
						<div class="flex items-center gap-2">
							<Checkbox id="bot-block-known" bind:checked={policy.block_known_bot_domains} />
							<Label for="bot-block-known" class="cursor-pointer font-normal">
								Block known bot email domains on registration
							</Label>
						</div>
						<div class="flex items-center gap-2">
							<Checkbox id="bot-block-existing" bind:checked={policy.block_existing_on_login} />
							<Label for="bot-block-existing" class="cursor-pointer font-normal">
								Enforce domain blocklist on existing logins
							</Label>
						</div>
						<div class="flex items-center gap-2">
							<Checkbox
								id="bot-restrict-sensitive"
								bind:checked={policy.restrict_bot_sensitive_actions}
							/>
							<Label for="bot-restrict-sensitive" class="cursor-pointer font-normal">
								Restrict bots from sensitive admin mutations
							</Label>
						</div>
						<div class="flex items-center gap-2">
							<Checkbox id="bot-require-owner" bind:checked={policy.require_client_owner} />
							<Label for="bot-require-owner" class="cursor-pointer font-normal">
								Require human owner on DCR bot clients
							</Label>
						</div>
					</div>

					<div class="space-y-3">
						<div class="grid grid-cols-2 gap-3">
							<div class="space-y-1.5">
								<Label for="bot-rpm">Bot Rate Limit (req/min)</Label>
								<Input
									id="bot-rpm"
									type="number"
									min={0}
									bind:value={policy.bot_rate_limit_per_min}
								/>
							</div>
							<div class="space-y-1.5">
								<Label for="bot-ttl">Max Token TTL (sec)</Label>
								<Input
									id="bot-ttl"
									type="number"
									min={0}
									bind:value={policy.bot_max_token_ttl_secs}
								/>
							</div>
						</div>
						<div class="space-y-1.5">
							<Label for="bot-forbidden">Forbidden Agent Scopes</Label>
							<Input
								id="bot-forbidden"
								type="text"
								bind:value={forbiddenScopesText}
								placeholder="e.g. admin, scim:write"
							/>
						</div>
						<div class="flex justify-end">
							<Button type="submit" disabled={busy}>
								{busy ? 'Saving...' : 'Save Bot Policy'}
							</Button>
						</div>
					</div>
				</form>
			</CardContent>
		</Card>

		<Card>
			<CardHeader class="flex-row flex-wrap items-center justify-between gap-2">
				<CardTitle class="text-[var(--vael-accent-text)]">
					Email &amp; Domain Rules ({rules.length})
				</CardTitle>
				<span class="text-xs text-muted-foreground">
					Built-in domains: {knownBotDomains.join(', ') || 'None'}
				</span>
			</CardHeader>
			<CardContent>
				{#if rules.length === 0}
					<p class="text-sm text-muted-foreground">No custom rules defined.</p>
				{:else}
					<div class="hidden md:block">
						<Table>
							<TableHeader>
								<TableRow>
									<TableHead>Scope</TableHead>
									<TableHead>Type</TableHead>
									<TableHead>Pattern</TableHead>
									<TableHead>Note</TableHead>
									<TableHead class="text-right">Action</TableHead>
								</TableRow>
							</TableHeader>
							<TableBody>
								{#each rules as rule (rule.id)}
									<TableRow>
										<TableCell class="text-xs text-secondary-foreground">{rule.scope}</TableCell>
										<TableCell class="text-xs text-[var(--vael-accent-text)]">
											{formatRuleKind(rule.rule_kind)}
										</TableCell>
										<TableCell class="font-mono text-xs text-foreground">{rule.pattern}</TableCell>
										<TableCell class="text-xs text-muted-foreground">{rule.note}</TableCell>
										<TableCell class="text-right">
											<Button
												variant="destructive"
												size="sm"
												onclick={() => handleDeleteRule(rule.id)}
											>
												{confirmDeleteRuleId === rule.id ? 'Confirm' : 'Remove'}
											</Button>
										</TableCell>
									</TableRow>
								{/each}
							</TableBody>
						</Table>
					</div>

					<div class="divide-y divide-border md:hidden">
						{#each rules as rule (rule.id)}
							<div class="space-y-1.5 py-3">
								<div class="flex items-start justify-between gap-2">
									<div class="min-w-0">
										<div class="font-mono text-xs break-all text-foreground">{rule.pattern}</div>
										<div class="text-xs text-[var(--vael-accent-text)]">
											{formatRuleKind(rule.rule_kind)} · {rule.scope}
										</div>
									</div>
									<Button
										variant="destructive"
										size="sm"
										class="shrink-0"
										onclick={() => handleDeleteRule(rule.id)}
									>
										{confirmDeleteRuleId === rule.id ? 'Confirm' : 'Remove'}
									</Button>
								</div>
								{#if rule.note}
									<p class="text-xs text-muted-foreground">{rule.note}</p>
								{/if}
							</div>
						{/each}
					</div>
				{/if}
			</CardContent>
		</Card>

		{#if botUsers.length > 0}
			<Card>
				<CardHeader>
					<CardTitle class="text-[var(--vael-accent-text)]">
						Detected Non-Human Accounts ({botUsers.length})
					</CardTitle>
				</CardHeader>
				<CardContent>
					<div class="hidden md:block">
						<Table>
							<TableHeader>
								<TableRow>
									<TableHead>Email</TableHead>
									<TableHead>Signal</TableHead>
									<TableHead>Classification</TableHead>
								</TableRow>
							</TableHeader>
							<TableBody>
								{#each botUsers as bu (bu.id)}
									<TableRow>
										<TableCell class="text-foreground">{bu.email}</TableCell>
										<TableCell class="text-xs text-muted-foreground">{bu.bot_signal}</TableCell>
										<TableCell>
											<NativeSelect
												aria-label={`Account kind for ${bu.email}`}
												value={bu.account_kind}
												onchange={(e) =>
													handleKindChange(
														bu.id,
														(e.currentTarget as HTMLSelectElement).value as
															'human' | 'bot' | 'service_account'
													)}
												class="h-8 max-w-[160px] text-xs"
											>
												<option value="human">Human</option>
												<option value="bot">Bot</option>
												<option value="service_account">Service Account</option>
											</NativeSelect>
										</TableCell>
									</TableRow>
								{/each}
							</TableBody>
						</Table>
					</div>

					<div class="divide-y divide-border md:hidden">
						{#each botUsers as bu (bu.id)}
							<div class="space-y-2 py-3">
								<div class="text-sm break-all text-foreground">{bu.email}</div>
								<div class="flex items-center justify-between gap-2">
									<span class="text-xs text-muted-foreground">{bu.bot_signal}</span>
									<NativeSelect
										aria-label={`Account kind for ${bu.email}`}
										value={bu.account_kind}
										onchange={(e) =>
											handleKindChange(
												bu.id,
												(e.currentTarget as HTMLSelectElement).value as
													'human' | 'bot' | 'service_account'
											)}
										class="h-8 max-w-[150px] text-xs"
									>
										<option value="human">Human</option>
										<option value="bot">Bot</option>
										<option value="service_account">Service Account</option>
									</NativeSelect>
								</div>
							</div>
						{/each}
					</div>
				</CardContent>
			</Card>
		{/if}
	{/if}
</div>

<SlideDrawer
	open={ruleDrawerOpen}
	title="Add Email or Domain Rule"
	subtitle="Identify bot domains or block abusive email patterns"
	error={drawerError}
	onClose={() => (ruleDrawerOpen = false)}
>
	<form onsubmit={handleAddRule} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="rule-scope">Scope</Label>
			<NativeSelect id="rule-scope" bind:value={ruleScope}>
				<option value="tenant">Tenant</option>
				<option value="global">Global</option>
			</NativeSelect>
		</div>
		<div class="space-y-1.5">
			<Label for="rule-kind">Rule Type</Label>
			<NativeSelect id="rule-kind" bind:value={ruleKind}>
				<option value="block_domain">Block domain</option>
				<option value="block_email">Block email</option>
				<option value="bot_domain">Tag domain as bot</option>
			</NativeSelect>
		</div>
		<div class="space-y-1.5">
			<Label for="rule-pattern">Email or Domain Pattern</Label>
			<Input
				id="rule-pattern"
				type="text"
				required
				bind:value={rulePattern}
				placeholder="e.g. mail.grokbot.com or *.bots.example"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="rule-note">Note (optional)</Label>
			<Input id="rule-note" type="text" bind:value={ruleNote} placeholder="Reason for rule" />
		</div>
		<div class="flex items-center gap-2">
			<Checkbox id="rule-revoke-existing" bind:checked={ruleRevokeExisting} />
			<Label for="rule-revoke-existing" class="cursor-pointer font-normal">
				Revoke existing matching user sessions
			</Label>
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button variant="outline" onclick={() => (ruleDrawerOpen = false)}>Cancel</Button>
			<Button type="submit" disabled={busy}>Add Rule</Button>
		</div>
	</form>
</SlideDrawer>
