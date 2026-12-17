<script lang="ts">
	import { resolve } from '$app/paths';
	import { onMount } from 'svelte';

	onMount(() => {
		window.location.replace(resolve('/dashboard'));
	});
</script>

<div class="py-12 text-center text-sm text-muted-foreground">Redirecting to Admin Overview...</div>
