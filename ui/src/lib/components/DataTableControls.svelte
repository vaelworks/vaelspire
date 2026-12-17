<script lang="ts">
	import { onDestroy } from 'svelte';
	import ArrowDownIcon from '@lucide/svelte/icons/arrow-down';
	import ArrowUpIcon from '@lucide/svelte/icons/arrow-up';
	import ChevronLeftIcon from '@lucide/svelte/icons/chevron-left';
	import ChevronRightIcon from '@lucide/svelte/icons/chevron-right';
	import SearchIcon from '@lucide/svelte/icons/search';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import { NativeSelect } from '$lib/components/ui/native-select/index.js';

	export interface FilterOption {
		value: string;
		label: string;
	}

	export interface TableFilterConfig {
		id: string;
		label: string;
		value: string;
		options: FilterOption[];
		onChange: (value: string) => void;
	}

	export interface SortOption {
		value: string;
		label: string;
	}

	interface Props {
		idPrefix?: string;
		search: string;
		searchPlaceholder?: string;
		onSearchChange: (value: string) => void;
		filters?: TableFilterConfig[];
		sortOptions?: SortOption[];
		sortValue?: string;
		orderValue?: 'asc' | 'desc';
		onSortChange?: (sort: string, order: 'asc' | 'desc') => void;
		total: number;
		limit: number;
		offset: number;
		onLimitChange: (limit: number) => void;
		onPageChange: (nextOffset: number) => void;
		showControlsOnly?: boolean;
		showPaginationOnly?: boolean;
	}

	let {
		idPrefix = 'table',
		search,
		searchPlaceholder = 'Filter records...',
		onSearchChange,
		filters = [],
		sortOptions = [],
		sortValue = '',
		orderValue = 'asc',
		onSortChange,
		total,
		limit,
		offset,
		onLimitChange,
		onPageChange,
		showControlsOnly = false,
		showPaginationOnly = false
	}: Props = $props();

	let searchTimer: ReturnType<typeof setTimeout> | null = null;

	function handleSearchInput(e: Event) {
		const val = (e.currentTarget as HTMLInputElement).value;
		if (searchTimer) clearTimeout(searchTimer);
		searchTimer = setTimeout(() => {
			onSearchChange(val);
		}, 180);
	}

	onDestroy(() => {
		if (searchTimer) clearTimeout(searchTimer);
	});

	const startRow = $derived(total === 0 ? 0 : offset + 1);
	const endRow = $derived(Math.min(total, offset + limit));
	const hasPrev = $derived(offset > 0);
	const hasNext = $derived(offset + limit < total);
</script>

{#if !showPaginationOnly}
	<div
		class="flex flex-col justify-between gap-3 border-b border-border pb-4 sm:flex-row sm:flex-wrap sm:items-end"
	>
		<div class="max-w-md min-w-[200px] flex-1 space-y-1.5">
			<Label for="{idPrefix}-search-input">Search</Label>
			<div class="relative">
				<SearchIcon
					class="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
					aria-hidden="true"
				/>
				<Input
					id="{idPrefix}-search-input"
					type="search"
					value={search}
					oninput={handleSearchInput}
					placeholder={searchPlaceholder}
					class="pl-8"
				/>
			</div>
		</div>

		<div class="flex flex-wrap items-end gap-3">
			{#each filters as f (f.id)}
				<div class="min-w-[140px] space-y-1.5">
					<Label for={f.id}>{f.label}</Label>
					<NativeSelect
						id={f.id}
						value={f.value}
						onchange={(e) => f.onChange((e.currentTarget as HTMLSelectElement).value)}
					>
						{#each f.options as opt (opt.value)}
							<option value={opt.value}>{opt.label}</option>
						{/each}
					</NativeSelect>
				</div>
			{/each}

			{#if sortOptions.length > 0 && onSortChange}
				<div class="min-w-[150px] space-y-1.5">
					<Label for="{idPrefix}-sort-select">Sort by</Label>
					<div class="flex items-stretch gap-1.5">
						<NativeSelect
							id="{idPrefix}-sort-select"
							value={sortValue}
							onchange={(e) =>
								onSortChange((e.currentTarget as HTMLSelectElement).value, orderValue)}
						>
							{#each sortOptions as opt (opt.value)}
								<option value={opt.value}>{opt.label}</option>
							{/each}
						</NativeSelect>
						<Button
							variant="outline"
							size="sm"
							class="h-9 shrink-0 px-2.5"
							onclick={() => onSortChange(sortValue, orderValue === 'asc' ? 'desc' : 'asc')}
							aria-label="Toggle sort order"
							title={orderValue === 'asc' ? 'Ascending' : 'Descending'}
						>
							{#if orderValue === 'asc'}
								<ArrowUpIcon class="size-3.5" aria-hidden="true" />
								<span>Asc</span>
							{:else}
								<ArrowDownIcon class="size-3.5" aria-hidden="true" />
								<span>Desc</span>
							{/if}
						</Button>
					</div>
				</div>
			{/if}

			<div class="w-24 space-y-1.5">
				<Label for="{idPrefix}-limit-select">Rows</Label>
				<NativeSelect
					id="{idPrefix}-limit-select"
					value={String(limit)}
					onchange={(e) => onLimitChange(Number((e.currentTarget as HTMLSelectElement).value))}
				>
					<option value="10">10</option>
					<option value="25">25</option>
					<option value="50">50</option>
					<option value="100">100</option>
				</NativeSelect>
			</div>
		</div>
	</div>
{/if}

{#if !showControlsOnly}
	<div
		class="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4 text-xs text-muted-foreground tabular-nums"
	>
		<div>
			{#if total === 0}
				No matching records
			{:else}
				Showing <span class="font-medium text-foreground">{startRow}</span>-<span
					class="font-medium text-foreground"
				>
					{endRow}
				</span>
				of <span class="font-medium text-foreground">{total}</span>
			{/if}
		</div>
		<div class="flex items-center gap-2">
			<Button
				variant="outline"
				size="sm"
				disabled={!hasPrev}
				onclick={() => onPageChange(Math.max(0, offset - limit))}
			>
				<ChevronLeftIcon class="size-3.5" aria-hidden="true" />
				Previous
			</Button>
			<Button
				variant="outline"
				size="sm"
				disabled={!hasNext}
				onclick={() => onPageChange(offset + limit)}
			>
				Next
				<ChevronRightIcon class="size-3.5" aria-hidden="true" />
			</Button>
		</div>
	</div>
{/if}
