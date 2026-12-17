import { tv, type VariantProps } from 'tailwind-variants';

export const sheetVariants = tv({
	base: 'border-border bg-card text-card-foreground fixed z-50 flex flex-col gap-4 shadow-2xl',
	variants: {
		side: {
			top: 'inset-x-0 top-0 border-b',
			bottom: 'inset-x-0 bottom-0 border-t',
			left: 'inset-y-0 left-0 h-full w-72 border-r',
			right: 'inset-y-0 right-0 h-full w-full max-w-md border-l'
		}
	},
	defaultVariants: {
		side: 'right'
	}
});

export type Side = VariantProps<typeof sheetVariants>['side'];
