import { expect, test } from '@playwright/test';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

const SCREENSHOT_DIR = '/home/dev/work/tmp/vaelspire/ui-review';

function ensureScreenshotDir() {
	fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
}

function base64Url(input: Buffer | string): string {
	return Buffer.from(input).toString('base64url');
}

function getCookieValue(rawCookie: string, name: string): string {
	const part = rawCookie
		.split(';')
		.map((s) => s.trim())
		.find((s) => s.startsWith(`${name}=`));
	return part ? decodeURIComponent(part.slice(name.length + 1)) : '';
}

async function listenEphemeral(server: http.Server): Promise<number> {
	await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
	const address = server.address();
	if (!address || typeof address === 'string') {
		throw new Error('Failed to bind ephemeral HTTP server');
	}
	return address.port;
}

test('renders Obsidian Forge brand assets, favicons, muted placeholders, and clean runtime console', async ({ page, request }) => {
	ensureScreenshotDir();
	const consoleErrors: string[] = [];
	const pageErrors: string[] = [];
	page.on('console', (msg) => {
		if (msg.type() === 'error') {
			consoleErrors.push(msg.text());
		}
	});
	page.on('pageerror', (err) => {
		pageErrors.push(err.message);
	});

	await page.setViewportSize({ width: 1440, height: 900 });
	await page.goto('/ui/login');
	await expect(page.getByRole('heading', { name: 'Sign in to Vaelspire' })).toBeVisible();

	const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
	expect(bg).toBe('rgb(12, 10, 9)');

	const logoImg = page.locator('header img[alt="Vaelspire Spire and Dragon Emblem"]').first();
	await expect(logoImg).toBeVisible();
	const loaded = await logoImg.evaluate((el) => {
		const img = el as HTMLImageElement;
		return img.complete && img.naturalWidth > 0;
	});
	expect(loaded).toBe(true);

	await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'login-desktop.png'), fullPage: true });
	await page.setViewportSize({ width: 390, height: 844 });
	await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'login-mobile.png'), fullPage: true });

	const pngRes = await request.get('/ui/favicon-32.png');
	expect(pngRes.status()).toBe(200);
	const icoRes = await request.get('/ui/favicon.ico');
	expect(icoRes.status()).toBe(200);

	const disc = await request.get('/.well-known/vaelspire');
	expect(disc.status()).toBe(200);
	const discJson = (await disc.json()) as { passkey?: { enabled?: boolean } };
	expect(discJson.passkey?.enabled).toBe(true);

	expect(consoleErrors.filter((m) => !m.includes('401 (Unauthorized)'))).toEqual([]);
	expect(pageErrors).toEqual([]);
});

test('supports member portal, non-404 passkey endpoint, API key issuance, RBAC guard, and open-redirect block', async ({ page, browser }) => {
	ensureScreenshotDir();
	const email = `member-${Date.now()}@vaelspire.test`;
	const password = 'StrongMemberPassword123!';

	await page.setViewportSize({ width: 1440, height: 900 });
	await page.goto('/ui/register');
	await page.fill('#email', email);
	await page.fill('#password', password);
	await page.fill('#confirm', password);
	await page.getByRole('button', { name: 'Create Account' }).click();
	await expect(page.getByText(/Account created/i)).toBeVisible();

	await page.goto('/ui/login');
	await page.fill('#email', email);
	await page.fill('#password', password);
	await page.getByRole('button', { name: 'Sign In with Password' }).click();

	await page.waitForURL('**/ui/apps');
	await expect(page.getByRole('heading', { name: 'My Applications' })).toBeVisible();
	// Member must not see admin/super sections in the left sidebar.
	const sidebar = page.locator('aside[aria-label="Primary sidebar navigation"]');
	await expect(sidebar.getByRole('link', { name: 'My Apps' })).toBeVisible();
	await expect(sidebar.getByRole('link', { name: 'All Tenants' })).toHaveCount(0);
	await expect(sidebar.getByRole('link', { name: 'Users' })).toHaveCount(0);
	await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'portal-apps-desktop.png'), fullPage: true });

	await page.goto('/ui/account');
	await expect(page.getByRole('heading', { name: 'Security & Passkeys' })).toBeVisible();
	await expect(page.getByRole('button', { name: 'Register New Passkey' })).toBeEnabled();
	await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'account-desktop.png'), fullPage: true });

	// Verify /passkey/register/begin is mounted (200 with DNS rp_id localhost, never 404).
	const cookies = await page.context().cookies();
	const csrf = cookies.find((c) => c.name === 'neotales.csrf')?.value ?? '';
	const beginRes = await page.request.post('/passkey/register/begin', {
		headers: {
			'x-csrf-token': csrf,
			origin: 'http://127.0.0.1:18080',
		},
		data: { rp_id: 'localhost', origin: 'http://localhost:18080' },
	});
	expect(beginRes.status()).toBe(200);

	await page.goto('/ui/account/sessions');
	await expect(page.getByRole('heading', { name: 'Sessions & Keys' })).toBeVisible();
	await expect(page.getByRole('heading', { name: /Active Browser Sessions/ })).toBeVisible();
	await page.getByRole('button', { name: 'Issue API Key' }).click();
	await page.fill('#api-key-name', 'vaelsgard-e2e-ci');
	await page.fill('#api-key-scopes', 'read:profile');
	await page.getByRole('button', { name: 'Issue Key' }).click();
	await expect(page.locator('code').filter({ hasText: /_/ })).toBeVisible();

	await page.goto('/ui/admin/users');
	await expect(page.getByText(/forbidden: admin role/i)).toBeVisible();

	const ctx2 = await browser.newContext();
	try {
		const page2 = await ctx2.newPage();
		await page2.goto('http://127.0.0.1:18080/ui/login?next=//evil.example/phish');
		await page2.fill('#email', email);
		await page2.fill('#password', password);
		await page2.getByRole('button', { name: 'Sign In with Password' }).click();
		await page2.waitForURL('http://127.0.0.1:18080/ui/**');
		expect(new URL(page2.url()).origin).toBe('http://127.0.0.1:18080');
	} finally {
		await ctx2.close();
	}
});

test('supports super-admin dashboard, tenant switcher, app RBAC sync locks, PKCE OIDC flow, and screenshots', async ({ page }) => {
	ensureScreenshotDir();
	const receivedCallbacks: Array<{ code: string; state: string }> = [];
	const cbServer = http.createServer((req, res) => {
		const u = new URL(req.url ?? '/', 'http://127.0.0.1');
		if (u.pathname === '/cb') {
			receivedCallbacks.push({
				code: u.searchParams.get('code') ?? '',
				state: u.searchParams.get('state') ?? '',
			});
			res.writeHead(200, { 'Content-Type': 'text/html' });
			res.end('<html><body><h1>Callback Accepted</h1></body></html>');
			return;
		}
		res.writeHead(404).end('not found');
	});

	const cbPort = await listenEphemeral(cbServer);
	const cbUrl = `http://127.0.0.1:${cbPort}/cb`;

	try {
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto('/ui/login');
		await page.fill('#email', 'e2e-admin@vaelspire.test');
		await page.fill('#password', 'StrongE2eAdminPassword123!');
		await page.getByRole('button', { name: 'Sign In with Password' }).click();
		await page.waitForURL('**/ui/dashboard');

		await expect(page.getByRole('heading', { name: 'Admin Overview' })).toBeVisible();
		await expect(page.locator('#super-tenant-switcher')).toBeVisible();
		await expect(page.locator('#super-tenant-switcher')).toHaveValue('default');
		await expect(page.getByText('Total Users')).toBeVisible();
		await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'dashboard-desktop.png'), fullPage: true });

		// Help drawer opens & closes on Escape.
		await page.getByRole('button', { name: 'Open Help' }).click();
		await expect(page.getByRole('dialog')).toBeVisible();
		await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'help-drawer-desktop.png'), fullPage: true });
		await page.keyboard.press('Escape');
		await expect(page.getByRole('dialog')).toHaveCount(0);

		// Super admin tenants management.
		await page.goto('/ui/super/tenants');
		await expect(page.getByRole('heading', { name: 'Platform Tenants' })).toBeVisible();
		await page.getByRole('button', { name: 'Create Tenant' }).click();
		await page.fill('#new-tenant-slug', 'acme-e2e');
		await page.locator('form').getByRole('button', { name: 'Create Tenant' }).click();
		await expect(page.getByText('acme-e2e', { exact: true }).first()).toBeVisible();
		await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'super-tenants-desktop.png'), fullPage: true });

		// Users directory + pagination + mobile responsive screenshot.
		await page.goto('/ui/admin/users');
		await expect(page.getByRole('heading', { name: 'Users' })).toBeVisible();
		await expect(page.getByRole('table').getByText('e2e-admin@vaelspire.test')).toBeVisible();
		await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'admin-users-desktop.png'), fullPage: true });
		await page.setViewportSize({ width: 390, height: 844 });
		await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'admin-users-mobile.png'), fullPage: true });
		await page.setViewportSize({ width: 1440, height: 900 });

		// RBAC role creation + declarative App RBAC Sync + lock badge verification.
		await page.goto('/ui/rbac');
		await expect(page.getByRole('heading', { name: 'Roles & Permissions' })).toBeVisible();
		await page.getByRole('button', { name: 'Create Role' }).click();
		await page.fill('#rbac-create-name', 'e2e-vault-auditor');
		await page.locator('form').getByRole('button', { name: 'Create' }).click();
		await expect(page.getByText('e2e-vault-auditor').first()).toBeVisible();

		await page.goto('/ui/admin/apps');
		await expect(page.getByRole('heading', { name: 'Applications' })).toBeVisible();
		await page.getByRole('button', { name: 'Register OIDC Client' }).click();
		await page.fill('#oidc-client-id', 'e2e-vaelsgard');
		await page.fill('#oidc-client-name', 'E2E Vaelsgard');
		await page.fill('#oidc-redirects', cbUrl);
		await page.fill('#oidc-scopes', 'openid profile email');
		const pkceBox = page.getByLabel('Require PKCE S256');
		if (!(await pkceBox.isChecked())) {
			await pkceBox.check();
		}
		await page.locator('form').getByRole('button', { name: 'Register OIDC Client' }).click();
		await expect(page.getByText('Client Secret for e2e-vaelsgard')).toBeVisible();
		await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'admin-apps-desktop.png'), fullPage: true });

		await page.getByRole('tab', { name: 'App Sync Registry' }).click();
		await page.getByRole('button', { name: 'Sync App RBAC' }).click();
		await page.fill('#sync-app-id', 'e2e-vaelsgard');
		await page.fill('#sync-display-name', 'E2E Vaelsgard Synced');
		await page.fill('#sync-perms', 'secrets:read, secrets:rotate');
		await page.getByLabel('Lock roles as app-managed').check();
		await page.fill('#sync-roles', 'synced-reader=secrets:read');
		await page.locator('form').getByRole('button', { name: 'Run Sync' }).click();
		await expect(page.getByText(/Synced 2 permissions and 1 roles/)).toBeVisible();

		await page.goto('/ui/rbac');
		await expect(page.getByText('Managed by e2e-vaelsgard').first()).toBeVisible();
		const syncedRow = page.locator('tr', { hasText: 'synced-reader' });
		await expect(syncedRow.getByRole('button', { name: 'Delete' })).toBeDisabled();
		await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'rbac-locked-desktop.png'), fullPage: true });

		// Deny with javascript: redirect_uri must never execute javascript: navigation.
		await page.goto('/ui/consent?client_id=e2e-vaelsgard&redirect_uri=javascript:alert(1)&state=xss-probe');
		await page.getByRole('button', { name: 'Deny' }).click();
		expect(page.url().startsWith('http://127.0.0.1:18080/')).toBe(true);

		// Approve valid PKCE S256 authorization via CSRF-protected POST /oauth2/authorize.
		const verifier = base64Url(crypto.randomBytes(32));
		const challenge = base64Url(crypto.createHash('sha256').update(verifier).digest());
		const consentUrl =
			`/ui/consent?client_id=e2e-vaelsgard` +
			`&redirect_uri=${encodeURIComponent(cbUrl)}` +
			`&scope=${encodeURIComponent('openid profile email')}` +
			`&state=e2e-consent-state` +
			`&code_challenge=${encodeURIComponent(challenge)}` +
			`&code_challenge_method=S256`;
		await page.goto(consentUrl);
		await expect(page.getByRole('heading', { name: 'Approve Application Access' })).toBeVisible();
		await page.getByRole('button', { name: 'Approve & Continue' }).click();

		await page.waitForURL(`${cbUrl}**`);
		await expect(page.getByRole('heading', { name: 'Callback Accepted' })).toBeVisible();
		expect(receivedCallbacks.length).toBe(1);
		expect(receivedCallbacks[0].state).toBe('e2e-consent-state');
		expect(receivedCallbacks[0].code.length).toBeGreaterThan(10);
	} finally {
		await new Promise<void>((resolve) => cbServer.close(() => resolve()));
	}
});

test('completes full upstream OIDC SSO browser flow against local Ed25519 mock IdP', async ({ page, browser }) => {
	const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
	const pubJwk = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
	pubJwk.kid = 'mock-ed25519-1';
	pubJwk.alg = 'EdDSA';
	pubJwk.use = 'sig';

	let expectedTxtToken = '';
	let mockBaseUrl = '';
	const pendingCodes = new Map<string, { nonce: string }>();

	const mockIdp = http.createServer(async (req, res) => {
		const u = new URL(req.url ?? '/', mockBaseUrl || 'http://127.0.0.1');
		if (u.pathname === '/doh') {
			res.writeHead(200, { 'Content-Type': 'application/dns-json' });
			res.end(
				JSON.stringify({
					Status: 0,
					Answer: [{ type: 16, data: `"${expectedTxtToken}"` }],
				}),
			);
			return;
		}
		if (u.pathname === '/.well-known/openid-configuration') {
			res.writeHead(200, { 'Content-Type': 'application/json' });
			res.end(
				JSON.stringify({
					issuer: mockBaseUrl,
					authorization_endpoint: `${mockBaseUrl}/authorize`,
					token_endpoint: `${mockBaseUrl}/token`,
					userinfo_endpoint: `${mockBaseUrl}/userinfo`,
					jwks_uri: `${mockBaseUrl}/jwks.json`,
				}),
			);
			return;
		}
		if (u.pathname === '/jwks.json') {
			res.writeHead(200, { 'Content-Type': 'application/json' });
			res.end(JSON.stringify({ keys: [pubJwk] }));
			return;
		}
		if (u.pathname === '/authorize') {
			const redirectUri = u.searchParams.get('redirect_uri') ?? '';
			const state = u.searchParams.get('state') ?? '';
			const nonce = u.searchParams.get('nonce') ?? '';
			const code = base64Url(crypto.randomBytes(16));
			pendingCodes.set(code, { nonce });
			const loc = new URL(redirectUri);
			loc.searchParams.set('code', code);
			loc.searchParams.set('state', state);
			res.writeHead(302, { Location: loc.toString() });
			res.end();
			return;
		}
		if (u.pathname === '/token' && req.method === 'POST') {
			const chunks: Buffer[] = [];
			for await (const c of req) chunks.push(Buffer.from(c));
			const body = Buffer.concat(chunks).toString('utf8');
			const form = new URLSearchParams(body);
			const code = form.get('code') ?? '';
			const rec = pendingCodes.get(code);
			pendingCodes.delete(code);
			if (!rec) {
				res.writeHead(400, { 'Content-Type': 'application/json' });
				res.end(JSON.stringify({ error: 'invalid_grant' }));
				return;
			}
			const now = Math.floor(Date.now() / 1000);
			const hdr = base64Url(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'mock-ed25519-1' }));
			const pay = base64Url(
				JSON.stringify({
					iss: mockBaseUrl,
					sub: 'mock-sso-sub-1',
					aud: 'vaelspire-sp',
					nonce: rec.nonce,
					iat: now,
					exp: now + 300,
					email: 'sso-e2e@forge.test',
					email_verified: true,
				}),
			);
			const signingInput = `${hdr}.${pay}`;
			const sig = base64Url(crypto.sign(null, Buffer.from(signingInput), privateKey));
			res.writeHead(200, { 'Content-Type': 'application/json' });
			res.end(
				JSON.stringify({
					access_token: 'mock-upstream-access-token',
					token_type: 'Bearer',
					id_token: `${signingInput}.${sig}`,
				}),
			);
			return;
		}
		if (u.pathname === '/userinfo') {
			res.writeHead(200, { 'Content-Type': 'application/json' });
			res.end(
				JSON.stringify({
					sub: 'mock-sso-sub-1',
					email: 'sso-e2e@forge.test',
					email_verified: true,
				}),
			);
			return;
		}
		res.writeHead(404).end('not found');
	});

	const mockPort = await listenEphemeral(mockIdp);
	mockBaseUrl = `http://127.0.0.1:${mockPort}`;

	try {
		await page.goto('/ui/login');
		await page.fill('#email', 'e2e-admin@vaelspire.test');
		await page.fill('#password', 'StrongE2eAdminPassword123!');
		await page.getByRole('button', { name: 'Sign In with Password' }).click();
		await page.waitForURL('**/ui/dashboard');

		await page.goto('/ui/org');
		await expect(page.getByRole('heading', { name: 'Organization & SSO' })).toBeVisible();

		await page.getByRole('button', { name: 'Add Domain' }).click();
		await page.fill('#org-domain-input', 'forge.test');
		await page.locator('form').getByRole('button', { name: 'Add Domain' }).click();
		await expect(page.getByText('forge.test', { exact: true }).first()).toBeVisible();

		const domRes = await page.request.get('/org/portal/domains');
		expect(domRes.status()).toBe(200);
		const domList = (await domRes.json()) as {
			domains: Array<{ id: string; domain: string; verification_token: string }>;
		};
		const forgeDom = domList.domains.find((d) => d.domain === 'forge.test');
		if (!forgeDom) {
			throw new Error('forge.test domain not found after Add Domain');
		}
		expectedTxtToken = forgeDom.verification_token;

		const cookies = await page.context().cookies();
		const csrf = cookies.find((c) => c.name === 'neotales.csrf')?.value ?? '';
		const verifyRes = await page.request.post(`/org/portal/domains/${forgeDom.id}/verify`, {
			headers: {
				'x-csrf-token': csrf,
				origin: 'http://127.0.0.1:18080',
			},
			data: {
				live_dns: true,
				doh_url: `${mockBaseUrl}/doh`,
			},
		});
		expect(verifyRes.status()).toBe(200);

		await page.reload();
		await expect(page.getByText('Verified', { exact: true }).first()).toBeVisible();

		await page.getByRole('tab', { name: 'Identity Providers' }).click();
		await page.getByRole('button', { name: 'Add Identity Provider' }).click();
		await page.fill('#idp-name', 'Mock Forge OIDC');
		await page.fill('#idp-issuer', mockBaseUrl);
		await page.fill('#idp-cid', 'vaelspire-sp');
		await page.fill('#idp-secret', 'sp-secret');
		const hrdBox = page.getByLabel('Enable provider immediately');
		if (!(await hrdBox.isChecked())) {
			await hrdBox.check();
		}
		await page.getByRole('button', { name: 'Register IdP' }).click();
		await expect(page.getByText('Upstream IdP registered.')).toBeVisible();

		const ssoContext = await browser.newContext();
		try {
			const ssoPage = await ssoContext.newPage();
			await ssoPage.goto('/ui/login');
			await ssoPage.fill('#email', 'sso-e2e@forge.test');
			await ssoPage.locator('#email').blur();

			const ssoBtn = ssoPage.locator('a[href*="/auth/sso/"]').first();
			await expect(ssoBtn).toBeVisible();
			await expect(ssoBtn).toContainText('Continue with Mock Forge OIDC');

			await ssoBtn.click();
			await ssoPage.waitForURL('http://127.0.0.1:18080/auth/sso/**/callback**');
			const bodyText = await ssoPage.evaluate(() => document.body.innerText);
			const payload = JSON.parse(bodyText) as {
				status: string;
				user_id: string;
				email: string;
				jit_provisioned: boolean;
			};
			expect(payload.status).toBe('authenticated');
			expect(payload.email).toBe('sso-e2e@forge.test');
			expect(payload.jit_provisioned).toBe(true);

			await ssoPage.goto('/ui/account');
			await expect(ssoPage.getByRole('heading', { name: 'Security & Passkeys' })).toBeVisible();
			await expect(ssoPage.getByText('sso-e2e@forge.test').first()).toBeVisible();

			await ssoPage.goto('/ui/account/sessions');
			await expect(ssoPage.getByRole('heading', { name: /Active Browser Sessions \(1\)/ })).toBeVisible();

			void getCookieValue('', '');
		} finally {
			await ssoContext.close();
		}
	} finally {
		await new Promise<void>((resolve) => mockIdp.close(() => resolve()));
	}
});
