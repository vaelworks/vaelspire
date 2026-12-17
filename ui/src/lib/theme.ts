export type ThemeCategory = 'product' | 'house' | 'a11y' | 'seasonal' | 'expressive' | 'system';

export interface ThemeOption {
	id: string;
	label: string;
	category: ThemeCategory;
	mode: 'dark' | 'light' | 'auto';
}

export const THEME_STORAGE_KEY = 'vael-theme';
export const DEFAULT_THEME_ID = 'obsidian-forge';

export const VAEL_THEMES: readonly ThemeOption[] = [
	{ id: 'obsidian-forge', label: 'Obsidian Forge', category: 'product', mode: 'dark' },
	{ id: 'parchment-forge', label: 'Parchment Forge', category: 'product', mode: 'light' },
	{ id: 'system', label: 'System (Follow OS)', category: 'system', mode: 'auto' },
	{ id: 'obsidian-amethyst', label: 'Obsidian Amethyst', category: 'house', mode: 'dark' },
	{ id: 'alabaster-amethyst', label: 'Alabaster Amethyst', category: 'house', mode: 'light' },
	{ id: 'high-contrast-dark', label: 'High Contrast Dark', category: 'a11y', mode: 'dark' },
	{ id: 'high-contrast-light', label: 'High Contrast Light', category: 'a11y', mode: 'light' },
	{ id: 'winter-yuletide', label: 'Winter Yuletide', category: 'seasonal', mode: 'dark' },
	{ id: 'autumn-harvest', label: 'Autumn Harvest', category: 'seasonal', mode: 'dark' },
	{ id: 'spring-blossom', label: 'Spring Blossom', category: 'seasonal', mode: 'light' },
	{ id: 'summer-solstice', label: 'Summer Solstice', category: 'seasonal', mode: 'light' },
	{
		id: 'storybook-chronicle',
		label: 'Storybook Chronicle',
		category: 'expressive',
		mode: 'light'
	},
	{ id: 'hd2d-chronicle', label: 'HD-2D Chronicle', category: 'expressive', mode: 'dark' },
	{ id: 'starforge-hud', label: 'Starforge HUD', category: 'expressive', mode: 'dark' }
] as const;

const THEME_MAP = new Map<string, ThemeOption>(VAEL_THEMES.map((t) => [t.id, t]));

export function isValidThemeId(id: string | null | undefined): id is string {
	return typeof id === 'string' && THEME_MAP.has(id);
}

export function resolveTheme(
	stored: string | null | undefined,
	prefersLight = false
): { themeId: string; mode: 'dark' | 'light' } {
	const chosen = isValidThemeId(stored) ? stored : DEFAULT_THEME_ID;
	if (chosen === 'system') {
		return {
			themeId: 'system',
			mode: prefersLight ? 'light' : 'dark'
		};
	}
	const entry = THEME_MAP.get(chosen)!;
	return {
		themeId: entry.id,
		mode: entry.mode === 'light' ? 'light' : 'dark'
	};
}

export function getStoredTheme(): string {
	if (typeof window === 'undefined') return DEFAULT_THEME_ID;
	try {
		const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
		return isValidThemeId(raw) ? raw : DEFAULT_THEME_ID;
	} catch {
		return DEFAULT_THEME_ID;
	}
}

export function applyTheme(themeId: string): { themeId: string; mode: 'dark' | 'light' } {
	if (typeof document === 'undefined') {
		return resolveTheme(themeId, false);
	}
	const prefersLight =
		typeof window !== 'undefined' &&
		typeof window.matchMedia === 'function' &&
		window.matchMedia('(prefers-color-scheme: light)').matches;
	const resolved = resolveTheme(themeId, prefersLight);
	const root = document.documentElement;
	root.dataset.vaelTheme = resolved.themeId;
	root.dataset.theme = resolved.mode;
	root.classList.toggle('dark', resolved.mode === 'dark');
	root.style.colorScheme = resolved.mode;
	return resolved;
}

export function setTheme(themeId: string): { themeId: string; mode: 'dark' | 'light' } {
	const safe = isValidThemeId(themeId) ? themeId : DEFAULT_THEME_ID;
	if (typeof window !== 'undefined') {
		try {
			window.localStorage.setItem(THEME_STORAGE_KEY, safe);
		} catch {
			// Ignore storage quota / private-browsing errors.
		}
	}
	return applyTheme(safe);
}

export function subscribeSystemTheme(onChange: () => void): () => void {
	if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
		return () => {};
	}
	const mq = window.matchMedia('(prefers-color-scheme: light)');
	const handler = () => {
		if (getStoredTheme() === 'system') {
			applyTheme('system');
			onChange();
		}
	};
	mq.addEventListener('change', handler);
	return () => mq.removeEventListener('change', handler);
}
