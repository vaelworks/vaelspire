<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import RefreshCwIcon from '@lucide/svelte/icons/refresh-cw';
	import SendIcon from '@lucide/svelte/icons/send';
	import {
		getDiscovery,
		getMetricsRaw,
		sendTestAlert,
		type AlertTestResponse,
		type DiscoveryDoc
	} from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import {
		Card,
		CardContent,
		CardDescription,
		CardHeader,
		CardTitle
	} from '$lib/components/ui/card/index.js';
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

	let discovery = $state<DiscoveryDoc | null>(null);
	let metrics = $state<Array<{ name: string; value: string }>>([]);
	let metricFilter = $state('');
	let autoRefresh = $state(false);
	let error = $state<string | null>(null);

	let severity = $state<'info' | 'warn' | 'critical'>('warn');
	let alertTitle = $state('');
	let alertSummary = $state('');
	let sending = $state(false);
	let testResult = $state<AlertTestResponse | null>(null);
	let timer: ReturnType<typeof setInterval> | null = null;

	function parseMetrics(raw: string): Array<{ name: string; value: string }> {
		return raw
			.split('\n')
			.map((l) => l.trim())
			.filter((l) => l && !l.startsWith('#'))
			.map((l) => {
				const idx = l.lastIndexOf(' ');
				return idx > 0
					? { name: l.slice(0, idx), value: l.slice(idx + 1) }
					: { name: l, value: '' };
			});
	}

	async function refreshAll() {
		try {
			error = null;
			const [d, m] = await Promise.all([getDiscovery(), getMetricsRaw()]);
			discovery = d;
			metrics = parseMetrics(m);
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load telemetry';
		}
	}

	async function handleSendTest(e: SubmitEvent) {
		e.preventDefault();
		sending = true;
		error = null;
		try {
			testResult = await sendTestAlert({
				severity,
				title: alertTitle.trim() || 'Console verification alert',
				summary: alertSummary.trim() || 'Test notification triggered from Vaelspire Console.'
			});
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to dispatch test alert';
		} finally {
			sending = false;
		}
	}

	$effect(() => {
		if (timer) {
			clearInterval(timer);
			timer = null;
		}
		if (autoRefresh) {
			timer = setInterval(refreshAll, 3000);
		}
	});

	onMount(refreshAll);
	onDestroy(() => {
		if (timer) clearInterval(timer);
	});

	const filteredMetrics = $derived(
		metrics
			.filter((m) => !metricFilter || m.name.toLowerCase().includes(metricFilter.toLowerCase()))
			.slice(0, 100)
	);
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Alerts &amp; Metrics</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Multi-sink security alerts, runtime privacy mode, and Prometheus telemetry.
			</p>
		</div>
		<div class="flex items-center gap-3">
			<div class="flex items-center gap-2">
				<Checkbox id="alerts-auto-refresh" bind:checked={autoRefresh} />
				<Label for="alerts-auto-refresh" class="cursor-pointer">Auto-refresh (3s)</Label>
			</div>
			<Button variant="outline" size="sm" onclick={refreshAll}>
				<RefreshCwIcon class="size-3.5" aria-hidden="true" />
				<span>Refresh Now</span>
			</Button>
		</div>
	</div>

	{#if error}
		<Alert variant="destructive">
			<AlertDescription>{error}</AlertDescription>
		</Alert>
	{/if}

	<section class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
		<Card class="gap-1.5 p-4">
			<div class="text-xs font-medium text-muted-foreground">Alert Sinks</div>
			<div
				class="text-lg font-bold {discovery?.alerts?.enabled
					? 'text-[var(--vael-status-success)]'
					: 'text-[var(--vael-accent-text)]'}"
			>
				{discovery?.alerts?.enabled ? `${discovery.alerts.sinks.length} Configured` : 'None Active'}
			</div>
			<div class="truncate text-xs text-muted-foreground">
				{discovery?.alerts?.sinks?.length
					? discovery.alerts.sinks.join(', ')
					: 'Configure via CLI or alerts config'}
			</div>
		</Card>

		<Card class="gap-1.5 p-4">
			<div class="text-xs font-medium text-muted-foreground">Log Redaction</div>
			<div class="text-lg font-bold text-[var(--vael-accent-text)]">
				{discovery?.privacy?.pii_log_mode ?? 'masked'}
			</div>
			<div class="text-xs text-muted-foreground">
				Audit IP: {discovery?.privacy?.audit_ip_mode ?? 'full'}
			</div>
		</Card>

		<Card class="gap-1.5 p-4">
			<div class="text-xs font-medium text-muted-foreground">Session Timeout</div>
			<div class="text-lg font-bold text-foreground">
				{discovery?.session_policy?.sliding ? 'Sliding + Ceiling' : 'Fixed Lifetime'}
			</div>
			<div class="text-xs text-muted-foreground">
				Idle {discovery?.session_policy?.idle_secs ?? 86400}s
			</div>
		</Card>

		<Card class="gap-1.5 p-4">
			<div class="text-xs font-medium text-muted-foreground">WebAuthn Passkeys</div>
			<div
				class="text-lg font-bold {discovery?.passkey?.enabled
					? 'text-[var(--vael-status-success)]'
					: 'text-secondary-foreground'}"
			>
				{discovery?.passkey?.enabled ? 'Enabled' : 'Disabled'}
			</div>
			<div class="truncate text-xs text-muted-foreground">
				RP ID: {discovery?.passkey?.rp_id ?? 'localhost'}
			</div>
		</Card>
	</section>

	<Card>
		<CardHeader>
			<CardTitle class="text-[var(--vael-accent-text)]">Dispatch Test Alert</CardTitle>
			<CardDescription>Send a synthetic event to verify active alert sinks.</CardDescription>
		</CardHeader>
		<CardContent>
			<form onsubmit={handleSendTest} class="grid items-end gap-4 md:grid-cols-4">
				<div class="space-y-1.5">
					<Label for="sev">Severity</Label>
					<NativeSelect id="sev" bind:value={severity}>
						<option value="info">Info</option>
						<option value="warn">Warn</option>
						<option value="critical">Critical</option>
					</NativeSelect>
				</div>
				<div class="space-y-1.5">
					<Label for="atitle">Title</Label>
					<Input id="atitle" bind:value={alertTitle} placeholder="e.g. Verification alert" />
				</div>
				<div class="space-y-1.5">
					<Label for="asum">Summary</Label>
					<Input id="asum" bind:value={alertSummary} placeholder="Short event summary" />
				</div>
				<Button type="submit" disabled={sending}>
					<SendIcon class="size-3.5" aria-hidden="true" />
					<span>{sending ? 'Dispatching...' : 'Send Test Alert'}</span>
				</Button>
			</form>

			{#if testResult}
				<Alert variant={testResult.enabled ? 'default' : 'warning'}>
					<AlertDescription>
						{#if !testResult.enabled}
							<span>{testResult.message}</span>
						{:else}
							<div class="flex items-center gap-3 text-xs font-medium">
								<span>
									Succeeded:
									<strong class="text-[var(--vael-status-success)]">
										{testResult.succeeded ?? 0}
									</strong>
								</span>
								<span>
									Failed:
									<strong class="text-destructive">{testResult.failed ?? 0}</strong>
								</span>
							</div>
						{/if}
					</AlertDescription>
				</Alert>
			{/if}
		</CardContent>
	</Card>

	<Card>
		<CardHeader class="flex-row flex-wrap items-center justify-between gap-3">
			<CardTitle class="text-[var(--vael-accent-text)]">Metrics (capped to 100)</CardTitle>
			<Input
				type="search"
				bind:value={metricFilter}
				placeholder="Filter metric name"
				aria-label="Filter metrics"
				class="max-w-xs"
			/>
		</CardHeader>
		<CardContent>
			<div class="max-h-96 overflow-y-auto">
				<Table class="text-xs">
					<TableHeader>
						<TableRow>
							<TableHead>Metric</TableHead>
							<TableHead class="text-right">Value</TableHead>
						</TableRow>
					</TableHeader>
					<TableBody>
						{#if filteredMetrics.length === 0}
							<TableRow>
								<TableCell colspan={2} class="py-4 text-center text-muted-foreground">
									No metrics match the filter.
								</TableCell>
							</TableRow>
						{:else}
							{#each filteredMetrics as m (m.name)}
								<TableRow>
									<TableCell class="font-mono">{m.name}</TableCell>
									<TableCell
										class="text-right font-mono text-[var(--vael-accent-text)] tabular-nums"
									>
										{m.value}
									</TableCell>
								</TableRow>
							{/each}
						{/if}
					</TableBody>
				</Table>
			</div>
		</CardContent>
	</Card>
</div>
