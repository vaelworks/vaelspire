import { tv, type VariantProps } from 'tailwind-variants';

export const alertVariants = tv({
	base: 'relative w-full rounded-lg border px-4 py-3 text-sm grid has-[>svg]:grid-cols-[calc(var(--spacing)*4)_1fr] grid-cols-[0_1fr] has-[>svg]:gap-x-3 gap-y-0.5 items-start [&>svg]:size-4 [&>svg]:translate-y-0.5 [&>svg]:text-current',
	variants: {
		variant: {
			default: 'bg-card text-card-foreground border-border',
			destructive: 'border-destructive/50 bg-destructive/12 text-destructive',
			success:
				'border-[var(--vael-status-success)]/45 bg-[var(--vael-status-success-tint)] text-[var(--vael-status-success)]',
			warning:
				'border-[var(--vael-status-warn)]/45 bg-[var(--vael-status-warn-tint)] text-[var(--vael-status-warn)]'
		}
	},
	defaultVariants: {
		variant: 'default'
	}
});

export type AlertVariant = VariantProps<typeof alertVariants>['variant'];
