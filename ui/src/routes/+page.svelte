<script lang="ts">
	import { resolve } from '$app/paths';
	import { onMount } from 'svelte';
	import { getPortalMe } from '$lib/api';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Card, CardContent } from '$lib/components/ui/card/index.js';

	let error = $state<string | null>(null);

	onMount(async () => {
		try {
			const me = await getPortalMe();
			if (me.is_admin) {
				window.location.replace(resolve('/dashboard'));
			} else {
				window.location.replace(resolve('/apps'));
			}
		} catch (e) {
			error = e instanceof Error ? e.message : 'Unable to determine account portal route';
		}
	});
</script>

<div class="mx-auto max-w-md space-y-3 pt-16 text-center">
	{#if error}
		<Card>
			<CardContent class="items-center space-y-3 text-center">
				<Alert variant="destructive">
					<AlertDescription>{error}</AlertDescription>
				</Alert>
				<Button href={resolve('/login')} size="sm">Sign In</Button>
			</CardContent>
		</Card>
	{:else}
		<div
			class="mx-auto h-7 w-7 animate-spin rounded-full border-2 border-primary border-t-transparent"
		></div>
		<p class="text-xs text-muted-foreground">Opening your workspace...</p>
	{/if}
</div>
