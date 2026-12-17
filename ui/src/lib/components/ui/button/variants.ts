import { tv, type VariantProps } from 'tailwind-variants';
import type { HTMLAnchorAttributes, HTMLButtonAttributes } from 'svelte/elements';
import type { WithElementRef } from '$lib/utils.js';

export const buttonVariants = tv({
	base: "inline-flex shrink-0 items-center justify-center gap-2 rounded-md text-sm font-medium whitespace-nowrap transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50 aria-disabled:pointer-events-none aria-disabled:opacity-50 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4 cursor-pointer",
	variants: {
		variant: {
			default:
				'bg-primary text-primary-foreground hover:bg-[var(--vael-accent-hover)] border border-primary/40',
			destructive:
				'bg-destructive/15 text-destructive border border-destructive/40 hover:bg-destructive/25',
			outline: 'border border-border bg-card text-foreground hover:bg-muted hover:border-input',
			secondary: 'bg-secondary text-secondary-foreground border border-border hover:border-input',
			ghost: 'text-muted-foreground hover:bg-muted hover:text-foreground',
			link: 'text-[var(--vael-accent-text)] underline-offset-4 hover:underline'
		},
		size: {
			default: 'h-9 px-4 py-2 has-[>svg]:px-3',
			sm: 'h-8 rounded-md gap-1.5 px-3 text-xs has-[>svg]:px-2.5',
			lg: 'h-10 rounded-md px-6 has-[>svg]:px-4',
			icon: 'size-9',
			'icon-sm': 'size-8'
		}
	},
	defaultVariants: {
		variant: 'default',
		size: 'default'
	}
});

export type ButtonVariant = VariantProps<typeof buttonVariants>['variant'];
export type ButtonSize = VariantProps<typeof buttonVariants>['size'];

export type ButtonProps = WithElementRef<HTMLButtonAttributes> &
	WithElementRef<HTMLAnchorAttributes> & {
		variant?: ButtonVariant;
		size?: ButtonSize;
	};
