import { tv, type VariantProps } from 'tailwind-variants';

export const badgeVariants = tv({
	base: 'inline-flex w-fit shrink-0 items-center justify-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap transition-colors [&>svg]:pointer-events-none [&>svg]:size-3',
	variants: {
		variant: {
			default: 'border-primary/40 bg-accent text-accent-foreground',
			secondary: 'border-border bg-secondary text-secondary-foreground',
			destructive: 'border-destructive/40 bg-destructive/15 text-destructive',
			outline: 'border-border text-muted-foreground',
			success:
				'border-[var(--vael-status-success)]/40 bg-[var(--vael-status-success-tint)] text-[var(--vael-status-success)]',
			warning:
				'border-[var(--vael-status-warn)]/40 bg-[var(--vael-status-warn-tint)] text-[var(--vael-status-warn)]'
		}
	},
	defaultVariants: {
		variant: 'default'
	}
});

export type BadgeVariant = VariantProps<typeof badgeVariants>['variant'];
