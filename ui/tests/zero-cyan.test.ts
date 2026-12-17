import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, relative, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const cwd = resolve(process.cwd());
const UI_ROOT = existsSync(join(cwd, 'src')) ? cwd : resolve(cwd, 'ui');
const SCAN_DIRS = [join(UI_ROOT, 'src'), join(UI_ROOT, 'static')];
const ALLOWED_EXTS = new Set(['.svelte', '.ts', '.js', '.css', '.html', '.svg']);

function collectFiles(dir: string): string[] {
	const results: string[] = [];
	for (const entry of readdirSync(dir)) {
		const full = join(dir, entry);
		const st = statSync(full);
		if (st.isDirectory()) {
			results.push(...collectFiles(full));
		} else if (ALLOWED_EXTS.has(extname(full))) {
			results.push(full);
		}
	}
	return results;
}

function hexToHsl(hex: string): { h: number; s: number; l: number } | null {
	let raw = hex.replace(/^#/, '');
	if (raw.length === 3 || raw.length === 4) {
		raw = raw
			.slice(0, 3)
			.split('')
			.map((ch) => ch + ch)
			.join('');
	} else if (raw.length === 6 || raw.length === 8) {
		raw = raw.slice(0, 6);
	} else {
		return null;
	}
	const r = Number.parseInt(raw.slice(0, 2), 16) / 255;
	const g = Number.parseInt(raw.slice(2, 4), 16) / 255;
	const b = Number.parseInt(raw.slice(4, 6), 16) / 255;
	if ([r, g, b].some(Number.isNaN)) return null;

	const max = Math.max(r, g, b);
	const min = Math.min(r, g, b);
	const l = (max + min) / 2;
	if (max === min) return { h: 0, s: 0, l: l * 100 };

	const d = max - min;
	const s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
	let h: number;
	if (max === r) h = (g - b) / d + (g < b ? 6 : 0);
	else if (max === g) h = (b - r) / d + 2;
	else h = (r - g) / d + 4;
	return { h: h * 60, s: s * 100, l: l * 100 };
}

function isCyanHsl(h: number, s: number): boolean {
	const normH = ((h % 360) + 360) % 360;
	return s >= 15 && normH >= 165 && normH <= 205;
}

function isCyanOklch(c: number, h: number): boolean {
	const normH = ((h % 360) + 360) % 360;
	return c >= 0.05 && normH >= 172 && normH <= 238;
}

const TAILWIND_CYAN_RE =
	/\b(?:bg|text|border|ring|outline|fill|stroke|from|via|to|divide|placeholder|decoration|accent|caret|shadow)-(?:cyan|teal|sky)-\d{2,3}\b/g;
const HEX_RE = /#(?:[0-9a-fA-F]{3,4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})\b/g;
const HSL_RE = /hsla?\(\s*([0-9.]+)(?:deg)?[\s,]+([0-9.]+)%/gi;
const OKLCH_RE = /oklch\(\s*[0-9.]+%?\s+([0-9.]+)\s+([0-9.]+)(?:deg)?/gi;
const BANNED_LEGACY_CLASS_RE = /\bvs-(?:btn|card|badge|input|label|select)\b/g;

describe('Vaelspire zero-cyan & UI hygiene checks', () => {
	const files = SCAN_DIRS.flatMap(collectFiles);

	it('has zero cyan/teal/sky Tailwind utilities, cyan hex/hsl/oklch values, {@html}, or legacy vs-* classes', () => {
		const violations: string[] = [];

		for (const file of files) {
			const rel = relative(UI_ROOT, file);
			const content = readFileSync(file, 'utf8');

			for (const m of content.matchAll(TAILWIND_CYAN_RE)) {
				violations.push(`${rel}: banned Tailwind utility "${m[0]}"`);
			}

			for (const m of content.matchAll(HEX_RE)) {
				const hsl = hexToHsl(m[0]);
				if (hsl && isCyanHsl(hsl.h, hsl.s)) {
					violations.push(
						`${rel}: cyan-range hex ${m[0]} (H=${hsl.h.toFixed(1)}, S=${hsl.s.toFixed(1)}%)`
					);
				}
			}

			for (const m of content.matchAll(HSL_RE)) {
				const h = Number.parseFloat(m[1]);
				const s = Number.parseFloat(m[2]);
				if (isCyanHsl(h, s)) {
					violations.push(`${rel}: cyan-range hsl(${h}, ${s}%)`);
				}
			}

			for (const m of content.matchAll(OKLCH_RE)) {
				const c = Number.parseFloat(m[1]);
				const h = Number.parseFloat(m[2]);
				if (isCyanOklch(c, h)) {
					violations.push(`${rel}: cyan-range oklch(C=${c}, H=${h})`);
				}
			}

			if (content.includes('{@html')) {
				violations.push(`${rel}: raw {@html} injection is forbidden`);
			}

			for (const m of content.matchAll(BANNED_LEGACY_CLASS_RE)) {
				violations.push(`${rel}: legacy class "${m[0]}" must be replaced with shadcn-svelte`);
			}
		}

		expect(violations).toEqual([]);
	});
});
