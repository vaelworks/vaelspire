<script lang="ts">
	import type { Snippet } from 'svelte';
	import {
		Sheet,
		SheetContent,
		SheetDescription,
		SheetHeader,
		SheetTitle
	} from '$lib/components/ui/sheet/index.js';
	import { Alert, AlertDescription } from '$lib/components/ui/alert/index.js';

	interface Props {
		open: boolean;
		title: string;
		subtitle?: string;
		error?: string | null;
		onClose: () => void;
		children: Snippet;
	}

	let { open, title, subtitle = '', error = null, onClose, children }: Props = $props();

	function handleOpenChange(nextOpen: boolean) {
		if (!nextOpen) {
			onClose();
		}
	}
</script>

<Sheet {open} onOpenChange={handleOpenChange}>
	<SheetContent side="right" class="gap-0 p-0">
		<SheetHeader class="pr-12">
			<SheetTitle>{title}</SheetTitle>
			{#if subtitle}
				<SheetDescription>{subtitle}</SheetDescription>
			{/if}
		</SheetHeader>

		<div class="flex-1 space-y-5 overflow-y-auto px-6 py-5">
			{#if error}
				<Alert variant="destructive">
					<AlertDescription>{error}</AlertDescription>
				</Alert>
			{/if}
			{@render children()}
		</div>
	</SheetContent>
</Sheet>
