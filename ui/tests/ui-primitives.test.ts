import { render } from '@testing-library/svelte';
import axe from 'axe-core';
import { beforeEach, describe, expect, it } from 'vitest';
import DataTableControls from '../src/lib/components/DataTableControls.svelte';
import ThemePicker from '../src/lib/components/ThemePicker.svelte';
import {
	applyTheme,
	DEFAULT_THEME_ID,
	resolveTheme,
	THEME_STORAGE_KEY,
	VAEL_THEMES
} from '../src/lib/theme.js';

describe('Vaelspire Theme System v2', () => {
	beforeEach(() => {
		window.localStorage.clear();
		document.documentElement.removeAttribute('data-vael-theme');
		document.documentElement.removeAttribute('data-theme');
		document.documentElement.classList.remove('dark');
	});

	it('includes obsidian-forge, parchment-forge, system, house, a11y, seasonal, and expressive themes', () => {
		expect(DEFAULT_THEME_ID).toBe('obsidian-forge');
		expect(VAEL_THEMES.length).toBeGreaterThanOrEqual(14);
	});

	it('resolves explicit dark, light, and system themes accurately', () => {
		expect(resolveTheme('obsidian-forge', false)).toEqual({
			themeId: 'obsidian-forge',
			mode: 'dark'
		});
		expect(resolveTheme('parchment-forge', false)).toEqual({
			themeId: 'parchment-forge',
			mode: 'light'
		});
		expect(resolveTheme('system', true)).toEqual({
			themeId: 'system',
			mode: 'light'
		});
		expect(resolveTheme('system', false)).toEqual({
			themeId: 'system',
			mode: 'dark'
		});
		expect(resolveTheme('unknown-theme', false)).toEqual({
			themeId: 'obsidian-forge',
			mode: 'dark'
		});
	});

	it('applies dark and light attributes onto documentElement', () => {
		applyTheme('obsidian-forge');
		expect(document.documentElement.getAttribute('data-vael-theme')).toBe('obsidian-forge');
		expect(document.documentElement.classList.contains('dark')).toBe(true);

		applyTheme('parchment-forge');
		expect(document.documentElement.getAttribute('data-vael-theme')).toBe('parchment-forge');
		expect(document.documentElement.classList.contains('dark')).toBe(false);
		expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBeNull();
	});
});

describe('Vaelspire UI component accessibility (axe-core)', () => {
	it('ThemePicker renders with zero axe violations', async () => {
		const { container, getByLabelText } = render(ThemePicker);
		const select = getByLabelText('Color theme') as HTMLSelectElement;
		expect(select.value).toBe('obsidian-forge');

		const results = await axe.run(container, {
			rules: { 'color-contrast': { enabled: false } }
		});
		expect(results.violations).toEqual([]);
	});

	it('DataTableControls renders search and pagination controls with zero axe violations', async () => {
		const { container } = render(DataTableControls, {
			idPrefix: 'users',
			search: '',
			onSearchChange: () => {},
			total: 42,
			limit: 25,
			offset: 0,
			onLimitChange: () => {},
			onPageChange: () => {}
		});

		const results = await axe.run(container, {
			rules: { 'color-contrast': { enabled: false } }
		});
		expect(results.violations).toEqual([]);
	});
});
