<script lang="ts">
	import { Dialog as SheetPrimitive } from 'bits-ui';
	import XIcon from '@lucide/svelte/icons/x';
	import { cn, type WithoutChildrenOrChild } from '$lib/utils.js';
	import type { Snippet } from 'svelte';
	import { sheetVariants, type Side } from './variants.js';

	let {
		ref = $bindable(null),
		class: className,
		side = 'right',
		hideClose = false,
		children,
		...restProps
	}: WithoutChildrenOrChild<SheetPrimitive.ContentProps> & {
		side?: Side;
		hideClose?: boolean;
		children: Snippet;
	} = $props();
</script>

<SheetPrimitive.Portal>
	<SheetPrimitive.Overlay
		data-slot="sheet-overlay"
		class="fixed inset-0 z-50 bg-[var(--vael-bg-scrim)]"
	/>
	<SheetPrimitive.Content
		bind:ref
		data-slot="sheet-content"
		class={cn(sheetVariants({ side }), className)}
		{...restProps}
	>
		{@render children()}
		{#if !hideClose}
			<SheetPrimitive.Close
				class="absolute top-4 right-4 rounded-md p-1.5 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
				aria-label="Close panel"
			>
				<XIcon class="size-4" />
			</SheetPrimitive.Close>
		{/if}
	</SheetPrimitive.Content>
</SheetPrimitive.Portal>
