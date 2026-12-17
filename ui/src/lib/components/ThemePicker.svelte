<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import PaletteIcon from '@lucide/svelte/icons/palette';
	import { Label } from '$lib/components/ui/label/index.js';
	import { NativeSelect } from '$lib/components/ui/native-select/index.js';
	import {
		DEFAULT_THEME_ID,
		VAEL_THEMES,
		applyTheme,
		getStoredTheme,
		setTheme,
		subscribeSystemTheme
	} from '$lib/theme.js';

	let selectedTheme = $state(DEFAULT_THEME_ID);
	let unsubscribe = () => {};

	onMount(() => {
		selectedTheme = getStoredTheme();
		applyTheme(selectedTheme);
		unsubscribe = subscribeSystemTheme(() => {
			selectedTheme = getStoredTheme();
		});
	});

	onDestroy(() => {
		unsubscribe();
	});

	function handleChange(event: Event) {
		const nextId = (event.currentTarget as HTMLSelectElement).value;
		selectedTheme = nextId;
		setTheme(nextId);
	}

	const groups = [
		{
			label: 'Vaelspire',
			items: VAEL_THEMES.filter((t) => t.category === 'product' || t.category === 'system')
		},
		{ label: 'Neotales House', items: VAEL_THEMES.filter((t) => t.category === 'house') },
		{ label: 'Accessibility', items: VAEL_THEMES.filter((t) => t.category === 'a11y') },
		{ label: 'Seasonal', items: VAEL_THEMES.filter((t) => t.category === 'seasonal') },
		{ label: 'Expressive', items: VAEL_THEMES.filter((t) => t.category === 'expressive') }
	];
</script>

<div class="space-y-1.5">
	<Label
		for="vael-theme-picker"
		class="flex items-center gap-1.5 text-[11px] tracking-wider text-muted-foreground uppercase"
	>
		<PaletteIcon class="size-3.5" aria-hidden="true" />
		Theme
	</Label>
	<NativeSelect
		id="vael-theme-picker"
		value={selectedTheme}
		onchange={handleChange}
		aria-label="Color theme"
		class="h-8 text-xs"
	>
		{#each groups as group (group.label)}
			<optgroup label={group.label}>
				{#each group.items as item (item.id)}
					<option value={item.id}>{item.label}</option>
				{/each}
			</optgroup>
		{/each}
	</NativeSelect>
</div>
