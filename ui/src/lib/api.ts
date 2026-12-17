export interface DiscoveryDoc {
	service: string;
	edition: string;
	version: string;
	issuer: string;
	tenant_id: string;
	ui_mode: string;
	privacy?: {
		pii_log_mode: string;
		audit_ip_mode: string;
		ip_source: string;
	};
	session_policy?: {
		sliding: boolean;
		idle_secs: number;
		max_lifetime_secs?: number | null;
	};
	passkey?: {
		enabled: boolean;
		rp_id: string;
		rp_origin: string;
	};
	alerts?: {
		enabled: boolean;
		sinks: string[];
	};
	cookies: {
		session: string;
		csrf: string;
	};
	endpoints: Record<string, string>;
}

export interface SessionInfo {
	id: string;
	user_id: string;
	tenant_id: string;
	expires_at: string;
	created_at?: string;
}

export interface ApiKeyInfo {
	id: string;
	name?: string;
	prefix?: string;
	scopes?: string[];
	created_at?: string;
	expires_at?: string | null;
}

export interface OidcClientSummary {
	client_id: string;
	name: string;
	confidential: boolean;
	redirect_uris: string[];
	allowed_scopes: string[];
	require_pkce: boolean;
	owner_user_id?: string | null;
	client_kind?: string;
	suspended?: boolean;
	suspended_reason?: string;
	allowed_resources?: string[];
	allow_token_exchange?: boolean;
	allow_device_flow?: boolean;
	max_session_grant_secs?: number;
	icon_url?: string | null;
}

export interface ScimUser {
	id: string;
	userName: string;
	active: boolean;
	emails?: Array<{ value: string; primary?: boolean }>;
}

let cachedCsrfCookieName = 'neotales.csrf';

export interface RuntimeRoutes {
	authPrefix: string;
	apiPrefix: string;
	oidcPrefix: string;
}

const runtimeRoutes: RuntimeRoutes = {
	authPrefix: '',
	apiPrefix: '',
	oidcPrefix: ''
};

let routesInitPromise: Promise<RuntimeRoutes> | null = null;

function normalizePrefix(prefix?: string | null): string {
	if (!prefix) return '';
	const trimmed = prefix.trim().replace(/\/+$/, '');
	if (!trimmed || trimmed === '/') return '';
	return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function applyRoutes(patch?: Partial<RuntimeRoutes> | null): void {
	if (!patch) return;
	if (patch.authPrefix !== undefined) runtimeRoutes.authPrefix = normalizePrefix(patch.authPrefix);
	if (patch.apiPrefix !== undefined) runtimeRoutes.apiPrefix = normalizePrefix(patch.apiPrefix);
	if (patch.oidcPrefix !== undefined) runtimeRoutes.oidcPrefix = normalizePrefix(patch.oidcPrefix);
}

if (typeof window !== 'undefined') {
	const injected = (window as Window & { __VAELSPIRE_ROUTES__?: Partial<RuntimeRoutes> })
		.__VAELSPIRE_ROUTES__;
	applyRoutes(injected);
}

export async function initRuntimeRoutes(): Promise<RuntimeRoutes> {
	if (typeof window === 'undefined') return { ...runtimeRoutes };
	const win = window as Window & { __VAELSPIRE_ROUTES__?: Partial<RuntimeRoutes> };
	if (win.__VAELSPIRE_ROUTES__) {
		applyRoutes(win.__VAELSPIRE_ROUTES__);
		return { ...runtimeRoutes };
	}
	if (!routesInitPromise) {
		routesInitPromise = fetch('/ui-config.json', { credentials: 'same-origin' })
			.then(async (res) => {
				if (res.ok) {
					const cfg = (await res.json()) as Partial<RuntimeRoutes>;
					applyRoutes(cfg);
				}
				return { ...runtimeRoutes };
			})
			.catch(() => ({ ...runtimeRoutes }));
	}
	return routesInitPromise;
}

function joinPrefix(prefix: string, path: string): string {
	const normalizedPath = path.startsWith('/') ? path : `/${path}`;
	return `${prefix}${normalizedPath}`;
}

export function isSafeRelativePath(path: string | null | undefined): path is string {
	return Boolean(path && path.startsWith('/') && !path.startsWith('//') && !path.startsWith('/\\'));
}

export function isSafeHttpUrl(url: string | null | undefined): string | null {
	if (!url) return null;
	try {
		const parsed = new URL(url, window.location.origin);
		if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
			return parsed.toString();
		}
	} catch {
		return null;
	}
	return null;
}

export function authUrl(path: string): string {
	return joinPrefix(runtimeRoutes.authPrefix, path);
}

export function apiUrl(path: string): string {
	return joinPrefix(runtimeRoutes.apiPrefix, path);
}

export function oidcUrl(path: string): string {
	return joinPrefix(runtimeRoutes.oidcPrefix, path);
}

export function readCookie(name: string): string | null {
	if (typeof document === 'undefined') return null;
	const parts = document.cookie.split(';');
	for (const part of parts) {
		const idx = part.indexOf('=');
		if (idx === -1) continue;
		const k = part.slice(0, idx).trim();
		if (k === name) {
			return decodeURIComponent(part.slice(idx + 1).trim());
		}
	}
	return null;
}

async function ensureCsrfToken(): Promise<string | null> {
	await initRuntimeRoutes();
	let token = readCookie(cachedCsrfCookieName);
	if (token) return token;
	// GET /session sets the CSRF cookie if absent even when unauthenticated.
	await fetch(authUrl('/session'), { credentials: 'same-origin' }).catch(() => {});
	token = readCookie(cachedCsrfCookieName);
	return token;
}

const ACTIVE_TENANT_KEY = 'vaelspire.admin_tenant';

export function getActiveAdminTenant(): string {
	if (typeof window === 'undefined') return '';
	try {
		return window.sessionStorage.getItem(ACTIVE_TENANT_KEY) ?? '';
	} catch {
		return '';
	}
}

export function setActiveAdminTenant(tenant: string): void {
	if (typeof window === 'undefined') return;
	const trimmed = tenant.trim();
	try {
		if (trimmed) {
			window.sessionStorage.setItem(ACTIVE_TENANT_KEY, trimmed);
		} else {
			window.sessionStorage.removeItem(ACTIVE_TENANT_KEY);
		}
	} catch {
		// ignore sessionStorage failure
	}
	window.dispatchEvent(new CustomEvent('vaelspire-tenant-change', { detail: { tenant: trimmed } }));
}

function buildQuery(params: Record<string, string | number | undefined | null>): string {
	const sp = new URLSearchParams();
	for (const [k, v] of Object.entries(params)) {
		if (v === undefined || v === null) continue;
		const str = String(v).trim();
		if (str !== '') sp.set(k, str);
	}
	const qs = sp.toString();
	return qs ? `?${qs}` : '';
}

async function requestJson<T>(
	pathOrResolver: string | (() => string),
	init: RequestInit = {},
	requireCsrf = false
): Promise<T> {
	await initRuntimeRoutes();
	const path = typeof pathOrResolver === 'function' ? pathOrResolver() : pathOrResolver;
	const headers = new Headers(init.headers ?? {});
	const activeTenant = getActiveAdminTenant();
	if (activeTenant && !headers.has('x-vael-admin-tenant')) {
		headers.set('x-vael-admin-tenant', activeTenant);
	}
	if (init.body && !headers.has('content-type')) {
		headers.set('content-type', 'application/json');
	}
	if (requireCsrf) {
		const csrf = await ensureCsrfToken();
		if (csrf) {
			headers.set('x-csrf-token', csrf);
		}
	}
	const res = await fetch(path, {
		...init,
		headers,
		credentials: 'same-origin'
	});
	const text = await res.text();
	let data: unknown = null;
	if (text) {
		try {
			data = JSON.parse(text);
		} catch {
			data = text;
		}
	}
	if (!res.ok) {
		const errMsg =
			typeof data === 'object' && data !== null && 'error' in data
				? String((data as { error: unknown }).error)
				: typeof data === 'object' && data !== null && 'detail' in data
					? String((data as { detail: unknown }).detail)
					: `HTTP ${res.status}`;
		throw new Error(errMsg);
	}
	return data as T;
}

export async function getDiscovery(): Promise<DiscoveryDoc> {
	const doc = await requestJson<DiscoveryDoc>(() => apiUrl('/.well-known/vaelspire'));
	if (doc.cookies?.csrf) {
		cachedCsrfCookieName = doc.cookies.csrf;
	}
	return doc;
}

export async function getCurrentSession(): Promise<SessionInfo | null> {
	await initRuntimeRoutes();
	const res = await fetch(authUrl('/session'), { credentials: 'same-origin' });
	if (res.status === 401 || res.status === 404) return null;
	if (!res.ok) return null;
	return (await res.json()) as SessionInfo;
}

export async function signUp(email: string, password: string): Promise<unknown> {
	return requestJson(
		() => authUrl('/sign-up'),
		{
			method: 'POST',
			body: JSON.stringify({ email, password })
		},
		true
	);
}

export async function signIn(email: string, password: string): Promise<unknown> {
	return requestJson(
		() => authUrl('/sign-in'),
		{
			method: 'POST',
			body: JSON.stringify({ email, password })
		},
		true
	);
}

export async function signOut(): Promise<void> {
	await requestJson(() => authUrl('/sign-out'), { method: 'POST' }, true);
}

export async function changePassword(currentPassword: string, newPassword: string): Promise<void> {
	await requestJson(
		() => authUrl('/password/change'),
		{
			method: 'POST',
			body: JSON.stringify({ current_password: currentPassword, new_password: newPassword })
		},
		true
	);
}

export async function changeEmail(email: string): Promise<void> {
	await requestJson(
		() => authUrl('/email/change'),
		{
			method: 'POST',
			body: JSON.stringify({ email })
		},
		true
	);
}

export async function requestEmailVerification(email: string): Promise<void> {
	await requestJson(
		() => authUrl('/email/verify/request'),
		{
			method: 'POST',
			body: JSON.stringify({ email })
		},
		true
	);
}

export async function verifyEmail(token: string): Promise<{ user_id: string }> {
	return requestJson(
		() => authUrl('/email/verify'),
		{
			method: 'POST',
			body: JSON.stringify({ token })
		},
		true
	);
}

export async function requestEmailSignIn(email: string): Promise<void> {
	await requestJson(
		() => authUrl('/email/sign-in/request'),
		{
			method: 'POST',
			body: JSON.stringify({ email })
		},
		true
	);
}

export async function completeEmailSignIn(token: string): Promise<unknown> {
	return requestJson(
		() => authUrl('/email/sign-in'),
		{
			method: 'POST',
			body: JSON.stringify({ token })
		},
		true
	);
}

export async function requestPasswordReset(email: string): Promise<void> {
	await requestJson(
		() => authUrl('/password/reset/request'),
		{
			method: 'POST',
			body: JSON.stringify({ email })
		},
		true
	);
}

export async function completePasswordReset(token: string, password: string): Promise<void> {
	await requestJson(
		() => authUrl('/password/reset'),
		{
			method: 'POST',
			body: JSON.stringify({ token, password })
		},
		true
	);
}

export async function listSessions(): Promise<SessionInfo[]> {
	const res = await requestJson<SessionInfo[] | { sessions: SessionInfo[] }>(() =>
		authUrl('/sessions')
	);
	return Array.isArray(res) ? res : (res.sessions ?? []);
}

export async function revokeSession(id: string): Promise<void> {
	await requestJson(
		() => authUrl(`/sessions/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function listApiKeys(): Promise<ApiKeyInfo[]> {
	const res = await requestJson<ApiKeyInfo[] | { api_keys: ApiKeyInfo[]; keys?: ApiKeyInfo[] }>(
		() => authUrl('/api-keys')
	);
	if (Array.isArray(res)) return res;
	return res.api_keys ?? res.keys ?? [];
}

export async function createApiKey(
	name: string,
	scopes: string[],
	userId?: string,
	expiresAt?: string
): Promise<{ id?: string; token?: string; key?: string; secret?: string }> {
	let resolvedUserId = userId;
	if (!resolvedUserId) {
		const sess = await getCurrentSession();
		if (sess?.user_id) {
			resolvedUserId = sess.user_id;
		}
	}
	const resolvedExpiry = expiresAt ?? new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString();
	return requestJson(
		() => authUrl('/api-keys'),
		{
			method: 'POST',
			body: JSON.stringify({
				user_id: resolvedUserId ?? '',
				name,
				scopes,
				expires_at: resolvedExpiry
			})
		},
		true
	);
}

export async function revokeApiKey(id: string): Promise<void> {
	await requestJson(
		() => authUrl(`/api-keys/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function createOidcClient(payload: {
	client_id: string;
	name: string;
	confidential: boolean;
	redirect_uris: string[];
	allowed_scopes: string[];
	require_pkce?: boolean;
}): Promise<{
	client_id: string;
	name: string;
	confidential: boolean;
	redirect_uris: string[];
	allowed_scopes: string[];
	require_pkce?: boolean;
	client_secret?: string | null;
}> {
	return requestJson(
		() => apiUrl('/admin/oidc/clients'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function approveOidcAuthorization(payload: {
	client_id: string;
	redirect_uri: string;
	scope: string;
	nonce?: string;
	code_challenge?: string;
	code_challenge_method?: string;
	state?: string;
	resource?: string;
	dpop_jkt?: string;
}): Promise<{ code: string; redirect_to: string }> {
	return requestJson(
		() => oidcUrl('/oauth2/authorize'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function createScimUser(email: string, password: string): Promise<ScimUser> {
	return requestJson(
		() => apiUrl('/scim/v2/Users'),
		{
			method: 'POST',
			body: JSON.stringify({
				userName: email,
				password,
				active: true
			})
		},
		true
	);
}

// --- Passkey (WebAuthn) APIs ---

export async function passkeyRegisterBegin(): Promise<Record<string, unknown>> {
	return requestJson(
		() => authUrl('/passkey/register/begin'),
		{
			method: 'POST',
			body: JSON.stringify({})
		},
		true
	);
}

export async function passkeyRegisterFinish(credential: Record<string, unknown>): Promise<void> {
	await requestJson(
		() => authUrl('/passkey/register/finish'),
		{
			method: 'POST',
			body: JSON.stringify({ credential })
		},
		true
	);
}

export async function passkeyLoginBegin(email: string): Promise<Record<string, unknown>> {
	return requestJson(
		() => authUrl('/passkey/login/begin'),
		{
			method: 'POST',
			body: JSON.stringify({ email })
		},
		true
	);
}

export async function passkeyLoginFinish(credential: Record<string, unknown>): Promise<unknown> {
	return requestJson(
		() => authUrl('/passkey/login/finish'),
		{
			method: 'POST',
			body: JSON.stringify({ credential })
		},
		true
	);
}

// --- GDPR Export & Erasure ---

export async function exportOwnGdprData(): Promise<Record<string, unknown>> {
	return requestJson(() => apiUrl('/account/export'));
}

export async function eraseOwnAccount(): Promise<void> {
	await requestJson(() => apiUrl('/account/erase'), { method: 'DELETE' }, true);
}

// --- Self-Service Org Policy, Domains, IdP, SCIM Tokens & Home Realm Discovery ---

export interface OrgPolicy {
	email_policy: 'allow_public' | 'business_domains_only' | 'verified_domains_only';
	session_sliding: boolean;
	session_idle_secs: number;
	session_absolute_secs: number;
	break_glass_enabled: boolean;
}

export interface OrgDomain {
	id: string;
	domain: string;
	txt_record_name: string;
	verification_token: string;
	verified: boolean;
	verified_at?: string | null;
}

export interface AttributeMapping {
	email: string[];
	external_id: string[];
	display_name: string[];
	given_name: string[];
	family_name: string[];
	groups: string[];
	roles: string[];
	email_verified_claim: string;
	trust_idp_email_verified: boolean;
	use_name_id_as_email_fallback: boolean;
	group_role_map: Record<string, string>;
	custom_attributes: Record<string, string>;
	sync_roles_on_login: boolean;
}

export interface OrgIdp {
	id: string;
	name: string;
	protocol:
		'oidc' | 'azure_ad' | 'saml' | 'ldap' | 'wsfed' | 'jwt' | 'github' | 'x' | 'oauth2' | string;
	issuer_url: string;
	client_id: string;
	has_client_secret: boolean;
	has_metadata_xml: boolean;
	jit_provisioning: boolean;
	default_role: string;
	group_claim: string;
	enabled: boolean;
	attribute_mapping?: AttributeMapping;
	protocol_config?: Record<string, unknown>;
	has_idp_cert?: boolean;
	callback_url?: string;
	sp_metadata_url?: string | null;
	acs_url?: string | null;
}

export interface SamlCertInfo {
	id: string;
	name: string;
	algorithm: string;
	subject: string;
	fingerprint_sha256: string;
	not_before: string;
	not_after: string;
	is_active: boolean;
	cert_pem: string;
	created_at: string;
}

export interface SamlServiceProvider {
	id: string;
	audience: string;
	acs_url: string;
	name: string;
	name_id_format?: string;
	attribute_mapping?: AttributeMapping | null;
}

export async function discoverHomeRealm(email: string): Promise<{
	mode: 'sso' | 'local';
	domain_verified: boolean;
	email_policy: string;
	allowed: boolean;
	reason?: string;
	break_glass_enabled: boolean;
	idp?: { id: string; name: string; protocol: string; issuer_url: string };
}> {
	return requestJson(() => apiUrl('/auth/discover'), {
		method: 'POST',
		body: JSON.stringify({ email })
	});
}

export async function getOrgPolicy(): Promise<OrgPolicy> {
	return requestJson(() => apiUrl('/org/portal/policy'));
}

export async function updateOrgPolicy(policy: OrgPolicy): Promise<OrgPolicy> {
	return requestJson(
		() => apiUrl('/org/portal/policy'),
		{
			method: 'PUT',
			body: JSON.stringify(policy)
		},
		true
	);
}

export async function listOrgDomains(): Promise<OrgDomain[]> {
	const res = await requestJson<{ domains: OrgDomain[] }>(() => apiUrl('/org/portal/domains'));
	return res.domains ?? [];
}

export async function addOrgDomain(domain: string): Promise<OrgDomain> {
	return requestJson(
		() => apiUrl('/org/portal/domains'),
		{
			method: 'POST',
			body: JSON.stringify({ domain })
		},
		true
	);
}

export async function verifyOrgDomain(id: string, dohUrl?: string): Promise<OrgDomain> {
	return requestJson(
		() => apiUrl(`/org/portal/domains/${encodeURIComponent(id)}/verify`),
		{
			method: 'POST',
			body: JSON.stringify(dohUrl ? { doh_url: dohUrl } : {})
		},
		true
	);
}

export async function listOrgIdps(): Promise<OrgIdp[]> {
	const res = await requestJson<{ idps: OrgIdp[] }>(() => apiUrl('/org/portal/idps'));
	return res.idps ?? [];
}

export async function createOrgIdp(payload: {
	name: string;
	protocol: 'oidc' | 'azure_ad' | 'saml' | 'ldap' | 'wsfed' | 'jwt' | 'github' | 'x' | 'oauth2';
	issuer_url: string;
	client_id: string;
	client_secret: string;
	metadata_xml: string;
	jit_provisioning: boolean;
	default_role: string;
	group_claim: string;
	enabled: boolean;
	attribute_mapping?: Partial<AttributeMapping>;
	protocol_config?: Record<string, unknown>;
	idp_cert_pem?: string;
}): Promise<OrgIdp> {
	return requestJson(
		() => apiUrl('/org/portal/idps'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function updateOrgIdp(
	id: string,
	payload: {
		name?: string;
		issuer_url?: string;
		client_id?: string;
		client_secret?: string;
		metadata_xml?: string;
		jit_provisioning?: boolean;
		default_role?: string;
		group_claim?: string;
		enabled?: boolean;
		attribute_mapping?: Partial<AttributeMapping>;
		protocol_config?: Record<string, unknown>;
		idp_cert_pem?: string;
	}
): Promise<OrgIdp> {
	return requestJson(
		() => apiUrl(`/org/portal/idps/${encodeURIComponent(id)}`),
		{
			method: 'PATCH',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function testOrgIdp(
	id: string
): Promise<{ ok: boolean; checks: Array<{ check: string; ok: boolean }> }> {
	return requestJson(
		() => apiUrl(`/org/portal/idps/${encodeURIComponent(id)}/test`),
		{ method: 'POST' },
		true
	);
}

export async function deleteOrgIdp(id: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/org/portal/idps/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function listSamlCerts(): Promise<{
	certificates: SamlCertInfo[];
	default_certificate: SamlCertInfo;
}> {
	return requestJson(() => apiUrl('/admin/saml/certs'));
}

export async function generateSamlCert(payload: {
	name: string;
	algorithm: 'ecdsa-p384' | 'ecdsa-p256' | 'ed25519';
	validity_days?: number;
	common_name?: string;
	activate?: boolean;
}): Promise<SamlCertInfo> {
	return requestJson(
		() => apiUrl('/admin/saml/certs/generate'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function importSamlCert(payload: {
	name: string;
	cert_pem: string;
	private_key_pem: string;
	activate?: boolean;
}): Promise<SamlCertInfo> {
	return requestJson(
		() => apiUrl('/admin/saml/certs/import'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function activateSamlCert(id: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/saml/certs/${encodeURIComponent(id)}/activate`),
		{ method: 'POST' },
		true
	);
}

export async function deleteSamlCert(id: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/saml/certs/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function listSamlSps(): Promise<SamlServiceProvider[]> {
	const res = await requestJson<{ service_providers: SamlServiceProvider[] }>(() =>
		apiUrl('/admin/saml/sps')
	);
	return res.service_providers ?? [];
}

export async function createSamlSp(payload: {
	name: string;
	audience: string;
	acs_url: string;
	name_id_format?: string;
	attribute_mapping?: Partial<AttributeMapping>;
}): Promise<SamlServiceProvider> {
	return requestJson(
		() => apiUrl('/admin/saml/sps'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function deleteSamlSp(id: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/saml/sps/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function createScimToken(
	name: string
): Promise<{ id: string; name: string; token: string }> {
	return requestJson(
		() => apiUrl('/org/portal/scim-tokens'),
		{
			method: 'POST',
			body: JSON.stringify({ name })
		},
		true
	);
}

// --- Org-Wide & Per-App RBAC ---

export interface AppRole {
	id: string;
	app_id?: string | null;
	name: string;
	description: string;
	managed_by_app?: boolean;
}

export interface AppPermission {
	id: string;
	app_id?: string | null;
	name: string;
	description: string;
	managed_by_app?: boolean;
}

export interface RbacGroup {
	id: string;
	name: string;
	external_id?: string | null;
}

export async function createRbacRole(
	name: string,
	appId?: string,
	description = ''
): Promise<AppRole> {
	return requestJson(
		() => apiUrl('/admin/rbac/roles'),
		{
			method: 'POST',
			body: JSON.stringify({ name, app_id: appId || null, description })
		},
		true
	);
}

export async function createRbacPermission(
	name: string,
	appId?: string,
	description = ''
): Promise<AppPermission> {
	return requestJson(
		() => apiUrl('/admin/rbac/permissions'),
		{
			method: 'POST',
			body: JSON.stringify({ name, app_id: appId || null, description })
		},
		true
	);
}

export async function grantPermissionToRole(roleId: string, permId: string): Promise<void> {
	await requestJson(
		() =>
			apiUrl(
				`/admin/rbac/roles/${encodeURIComponent(roleId)}/permissions/${encodeURIComponent(permId)}`
			),
		{
			method: 'POST'
		},
		true
	);
}

export async function createRbacGroup(name: string, externalId?: string): Promise<RbacGroup> {
	return requestJson(
		() => apiUrl('/admin/rbac/groups'),
		{
			method: 'POST',
			body: JSON.stringify({ name, external_id: externalId || null })
		},
		true
	);
}

export async function assignRoleToGroup(groupId: string, roleId: string): Promise<void> {
	await requestJson(
		() =>
			apiUrl(
				`/admin/rbac/groups/${encodeURIComponent(groupId)}/roles/${encodeURIComponent(roleId)}`
			),
		{
			method: 'POST'
		},
		true
	);
}

// --- Alerts & Prometheus Metrics ---

export interface AlertTestOutcome {
	sink: string;
	ok: boolean;
	attempts: number;
	error?: string | null;
}

export interface AlertTestResponse {
	enabled: boolean;
	succeeded?: number;
	failed?: number;
	outcomes?: AlertTestOutcome[];
	message?: string;
}

export async function sendTestAlert(payload: {
	severity: 'info' | 'warn' | 'critical';
	title?: string;
	summary?: string;
}): Promise<AlertTestResponse> {
	return requestJson(
		() => apiUrl('/admin/alerts/test'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function getMetricsRaw(): Promise<string> {
	await initRuntimeRoutes();
	const res = await fetch(apiUrl('/metrics'), { credentials: 'include' });
	if (!res.ok) throw new Error(`HTTP ${res.status}`);
	return res.text();
}

// --- Protected Sites & Reverse-Proxy Outpost ---

export interface ProxyApp {
	id: string;
	slug: string;
	name: string;
	external_host: string;
	path_prefix: string;
	app_id?: string | null;
	required_roles: string[];
	required_groups: string[];
	skip_paths: string[];
	upstream_url: string;
	enabled: boolean;
	allow_bots: boolean;
	icon_url?: string | null;
}

export async function createProxyApp(payload: {
	slug: string;
	name: string;
	external_host: string;
	path_prefix?: string;
	app_id?: string | null;
	required_roles?: string[];
	required_groups?: string[];
	skip_paths?: string[];
	upstream_url?: string;
	enabled?: boolean;
	allow_bots?: boolean;
}): Promise<ProxyApp> {
	return requestJson(
		() => apiUrl('/admin/proxy/apps'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function deleteProxyApp(id: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/proxy/apps/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function checkRedirectTarget(
	next: string
): Promise<{ allowed: boolean; target?: string }> {
	return requestJson(() => apiUrl(`/auth/redirect-check?next=${encodeURIComponent(next)}`));
}

// --- Bot Accounts, Email/Domain Rules & Agent Sessions ---

export interface EmailRule {
	id: string;
	scope: string;
	tenant_id: string;
	rule_kind: 'block_email' | 'block_domain' | 'bot_domain';
	pattern: string;
	note: string;
	created_at: string;
}

export interface BotPolicy {
	block_known_bot_domains: boolean;
	block_existing_on_login: boolean;
	restrict_bot_sensitive_actions: boolean;
	bot_rate_limit_per_min: number;
	require_client_owner: boolean;
	bot_max_token_ttl_secs: number;
	bot_forbidden_scopes: string[];
}

export interface BotUserRow {
	id: string;
	email: string;
	status: string;
	account_kind: 'human' | 'bot' | 'service_account';
	is_bot: boolean;
	bot_signal: string;
	matched_domain: string;
	manual_override: boolean;
}

export interface AgentSessionGrant {
	id: string;
	client_id: string;
	scope: string;
	resource: string;
	label: string;
	expires_at: string;
	revoked_at?: string | null;
	created_at: string;
}

export async function listEmailRules(): Promise<{
	rules: EmailRule[];
	known_bot_domains: string[];
	policy: BotPolicy;
}> {
	return requestJson(() => apiUrl('/admin/email-rules'));
}

export async function createEmailRule(payload: {
	scope: 'tenant' | 'global';
	rule_kind: 'block_email' | 'block_domain' | 'bot_domain';
	pattern: string;
	note?: string;
	revoke_existing?: boolean;
}): Promise<{ rule: EmailRule; revoked_users: number }> {
	return requestJson(
		() => apiUrl('/admin/email-rules'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function deleteEmailRule(id: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/email-rules/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function updateBotPolicy(policy: BotPolicy): Promise<BotPolicy> {
	return requestJson(
		() => apiUrl('/admin/bot-policy'),
		{
			method: 'PUT',
			body: JSON.stringify(policy)
		},
		true
	);
}

export async function listBotUsers(): Promise<BotUserRow[]> {
	const res = await requestJson<{ users: BotUserRow[] }>(() => apiUrl('/admin/users/bots'));
	return res.users ?? [];
}

export async function setUserAccountKind(
	userId: string,
	accountKind: 'human' | 'bot' | 'service_account'
): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/users/${encodeURIComponent(userId)}/account-kind`),
		{
			method: 'PUT',
			body: JSON.stringify({ account_kind: accountKind, manual_override: true })
		},
		true
	);
}

export async function updateOidcClientLifecycle(
	clientId: string,
	payload: {
		suspended?: boolean;
		suspended_reason?: string;
		owner_user_id?: string;
		client_kind?: string;
		allow_token_exchange?: boolean;
		allow_device_flow?: boolean;
	}
): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/oidc/clients/${encodeURIComponent(clientId)}/lifecycle`),
		{
			method: 'PATCH',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function listAgentSessions(): Promise<AgentSessionGrant[]> {
	const res = await requestJson<{ sessions: AgentSessionGrant[] }>(() => apiUrl('/agent-sessions'));
	return res.sessions ?? [];
}

export async function revokeAgentSession(id: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/agent-sessions/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function inspectDeviceCode(userCode: string): Promise<{
	user_code: string;
	client_id: string;
	client_name: string;
	scope: string;
	resource: string;
	status: string;
	expires_at: string;
}> {
	return requestJson(() => oidcUrl(`/oauth2/device?user_code=${encodeURIComponent(userCode)}`));
}

export async function approveDeviceCode(payload: {
	user_code: string;
	approve: boolean;
	session_scoped?: boolean;
	session_label?: string;
}): Promise<{ user_code: string; status: string; session_grant_id?: string | null }> {
	return requestJson(
		() => oidcUrl('/oauth2/device/approve'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

// --- Portal, Dashboard, Paginated Directory, Super-Admin Tenants & App Sync ---

export interface ListQueryParams {
	q?: string;
	sort?: string;
	order?: 'asc' | 'desc';
	limit?: number;
	offset?: number;
}

export interface PagedResponse<T> {
	items: T[];
	total: number;
	limit: number;
	offset: number;
}

export interface PortalMe {
	user: {
		id: string;
		email: string;
		pseudonym?: string | null;
		first_name?: string | null;
		last_name?: string | null;
		avatar_url?: string | null;
	};
	tier: 'super_admin' | 'tenant_admin' | 'user';
	is_super_admin: boolean;
	is_admin: boolean;
	home_tenant: { id: string; slug: string };
	active_tenant: { id: string; slug: string };
	roles: string[];
	permissions: string[];
	groups: string[];
}

export interface PortalApp {
	id: string;
	name: string;
	kind: 'proxy' | 'oidc' | 'hybrid';
	launch_url?: string | null;
	app_id?: string | null;
	slug?: string | null;
	managed_rbac: boolean;
	icon_url?: string | null;
}

export interface DashboardSummary {
	tenant_id: string;
	tenant_slug: string;
	user_count: number;
	active_user_count: number;
	bot_count: number;
	service_account_count: number;
	group_count: number;
	role_count: number;
	permission_count: number;
	oidc_client_count: number;
	proxy_app_count: number;
	app_managed_count: number;
	tenant_count?: number | null;
}

export interface AdminUserRow {
	id: string;
	email: string;
	username?: string | null;
	display_name?: string | null;
	status: string;
	lifecycle_status?:
		'active' | 'locked' | 'banned' | 'disabled' | 'soft_deleted' | 'forgotten' | string;
	status_reason?: string;
	locked_until?: string | null;
	deleted_at?: string | null;
	deletion_mode?: string | null;
	last_activity_at?: string | null;
	pseudonym?: string | null;
	first_name?: string;
	last_name?: string;
	avatar_url?: string | null;
	account_kind: 'human' | 'bot' | 'service_account';
	email_verified_at?: string | null;
	last_login_at?: string | null;
	created_at: string;
}

export interface AdminUserDetail extends AdminUserRow {
	middle_name?: string;
	date_of_birth?: string | null;
	country?: string | null;
	social_links?: SocialLink[];
	emails?: UserEmailEntry[];
	phones?: UserPhoneEntry[];
	addresses?: UserAddressEntry[];
	roles: string[];
	permissions: string[];
	groups: string[];
}

export interface TenantSummary {
	id: string;
	slug: string;
	status: string;
	user_count: number;
	created_at?: string | null;
	updated_at?: string | null;
}

export interface GroupMemberRow {
	user_id: string;
	email: string;
	display_name?: string | null;
	status: string;
}

export interface AppRegistryEntry {
	app_id: string;
	display_name: string;
	description: string;
	launch_url?: string | null;
	permissions_managed_by_app: boolean;
	roles_managed_by_app: boolean;
	last_synced_at?: string | null;
	updated_at: string;
}

export async function getPortalMe(): Promise<PortalMe> {
	return requestJson(() => apiUrl('/portal/me'));
}

export async function listPortalAppsPaged(
	params: ListQueryParams = {}
): Promise<PagedResponse<PortalApp>> {
	const qs = buildQuery({ ...params });
	const res = await requestJson<{
		apps: PortalApp[];
		total: number;
		limit: number;
		offset: number;
	}>(() => apiUrl(`/portal/apps${qs}`));
	return {
		items: res.apps ?? [],
		total: res.total ?? 0,
		limit: res.limit ?? 25,
		offset: res.offset ?? 0
	};
}

export async function getAdminDashboard(): Promise<DashboardSummary> {
	return requestJson(() => apiUrl('/admin/dashboard'));
}

export async function listAdminUsersPaged(
	params: ListQueryParams & { status?: string; kind?: string } = {}
): Promise<PagedResponse<AdminUserRow>> {
	const qs = buildQuery({ ...params });
	const res = await requestJson<{
		users: AdminUserRow[];
		total: number;
		limit: number;
		offset: number;
	}>(() => apiUrl(`/admin/users${qs}`));
	return {
		items: res.users ?? [],
		total: res.total ?? 0,
		limit: res.limit ?? 25,
		offset: res.offset ?? 0
	};
}

export async function getAdminUserDetail(userId: string): Promise<AdminUserDetail> {
	const res = await requestJson<{ user: AdminUserDetail }>(() =>
		apiUrl(`/admin/users/${encodeURIComponent(userId)}`)
	);
	return res.user;
}

export async function updateAdminUserStatus(
	userId: string,
	status: 'active' | 'locked' | 'banned' | 'disabled',
	opts: { reason?: string; locked_until?: string; lock_minutes?: number } = {}
): Promise<{
	id: string;
	status: string;
	lifecycle_status?: string;
	locked_until?: string | null;
}> {
	return requestJson(
		() => apiUrl(`/admin/users/${encodeURIComponent(userId)}`),
		{
			method: 'PATCH',
			body: JSON.stringify({ status, ...opts })
		},
		true
	);
}

export async function listTenantsPaged(
	params: ListQueryParams & { status?: string } = {}
): Promise<PagedResponse<TenantSummary>> {
	const qs = buildQuery({ ...params });
	const res = await requestJson<{
		tenants: TenantSummary[];
		total: number;
		limit: number;
		offset: number;
	}>(() => apiUrl(`/super/tenants${qs}`));
	return {
		items: res.tenants ?? [],
		total: res.total ?? 0,
		limit: res.limit ?? 25,
		offset: res.offset ?? 0
	};
}

export async function createTenant(slug: string): Promise<TenantSummary> {
	const res = await requestJson<{ tenant: TenantSummary }>(
		() => apiUrl('/super/tenants'),
		{
			method: 'POST',
			body: JSON.stringify({ slug })
		},
		true
	);
	return res.tenant;
}

export async function updateTenantStatus(
	tenantId: string,
	status: 'active' | 'suspended'
): Promise<TenantSummary> {
	const res = await requestJson<{ tenant: TenantSummary }>(
		() => apiUrl(`/super/tenants/${encodeURIComponent(tenantId)}`),
		{
			method: 'PATCH',
			body: JSON.stringify({ status })
		},
		true
	);
	return res.tenant;
}

export async function listRbacRolesPaged(
	params: ListQueryParams & { app_id?: string; managed_by?: string } = {}
): Promise<PagedResponse<AppRole>> {
	const qs = buildQuery({ ...params });
	const res = await requestJson<{ roles: AppRole[]; total: number; limit: number; offset: number }>(
		() => apiUrl(`/admin/rbac/roles${qs}`)
	);
	return {
		items: res.roles ?? [],
		total: res.total ?? 0,
		limit: res.limit ?? 25,
		offset: res.offset ?? 0
	};
}

export async function deleteRbacRole(roleId: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/rbac/roles/${encodeURIComponent(roleId)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function listRbacPermissionsPaged(
	params: ListQueryParams & { app_id?: string; managed_by?: string } = {}
): Promise<PagedResponse<AppPermission>> {
	const qs = buildQuery({ ...params });
	const res = await requestJson<{
		permissions: AppPermission[];
		total: number;
		limit: number;
		offset: number;
	}>(() => apiUrl(`/admin/rbac/permissions${qs}`));
	return {
		items: res.permissions ?? [],
		total: res.total ?? 0,
		limit: res.limit ?? 25,
		offset: res.offset ?? 0
	};
}

export async function deleteRbacPermission(permId: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/rbac/permissions/${encodeURIComponent(permId)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function listRolePermissions(roleId: string): Promise<AppPermission[]> {
	const res = await requestJson<{ permissions: AppPermission[] }>(() =>
		apiUrl(`/admin/rbac/roles/${encodeURIComponent(roleId)}/permissions`)
	);
	return res.permissions ?? [];
}

export async function revokePermissionFromRole(roleId: string, permId: string): Promise<void> {
	await requestJson(
		() =>
			apiUrl(
				`/admin/rbac/roles/${encodeURIComponent(roleId)}/permissions/${encodeURIComponent(permId)}`
			),
		{ method: 'DELETE' },
		true
	);
}

export async function listGroupRoles(groupId: string): Promise<AppRole[]> {
	const res = await requestJson<{ roles: AppRole[] }>(() =>
		apiUrl(`/admin/rbac/groups/${encodeURIComponent(groupId)}/roles`)
	);
	return res.roles ?? [];
}

export async function listRbacGroupsPaged(
	params: ListQueryParams = {}
): Promise<PagedResponse<RbacGroup>> {
	const qs = buildQuery({ ...params });
	const res = await requestJson<{
		groups: RbacGroup[];
		total: number;
		limit: number;
		offset: number;
	}>(() => apiUrl(`/admin/rbac/groups${qs}`));
	return {
		items: res.groups ?? [],
		total: res.total ?? 0,
		limit: res.limit ?? 25,
		offset: res.offset ?? 0
	};
}

export async function listGroupMembersPaged(
	groupId: string,
	params: ListQueryParams = {}
): Promise<PagedResponse<GroupMemberRow>> {
	const qs = buildQuery({ ...params });
	const res = await requestJson<{
		members: GroupMemberRow[];
		total: number;
		limit: number;
		offset: number;
	}>(() => apiUrl(`/admin/rbac/groups/${encodeURIComponent(groupId)}/members${qs}`));
	return {
		items: res.members ?? [],
		total: res.total ?? 0,
		limit: res.limit ?? 25,
		offset: res.offset ?? 0
	};
}

export async function addGroupMember(groupId: string, userId: string): Promise<void> {
	await requestJson(
		() =>
			apiUrl(
				`/admin/rbac/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}`
			),
		{ method: 'POST' },
		true
	);
}

export async function removeGroupMember(groupId: string, userId: string): Promise<void> {
	await requestJson(
		() =>
			apiUrl(
				`/admin/rbac/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}`
			),
		{ method: 'DELETE' },
		true
	);
}

export async function assignRoleToUser(userId: string, roleId: string): Promise<void> {
	await requestJson(
		() =>
			apiUrl(`/admin/rbac/users/${encodeURIComponent(userId)}/roles/${encodeURIComponent(roleId)}`),
		{ method: 'POST' },
		true
	);
}

export async function deleteOidcClient(clientId: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/oidc/clients/${encodeURIComponent(clientId)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function listOidcClientsPaged(
	params: ListQueryParams = {}
): Promise<PagedResponse<OidcClientSummary>> {
	const qs = buildQuery({ ...params });
	const res = await requestJson<{
		clients: OidcClientSummary[];
		total: number;
		limit: number;
		offset: number;
	}>(() => apiUrl(`/admin/oidc/clients${qs}`));
	return {
		items: res.clients ?? [],
		total: res.total ?? 0,
		limit: res.limit ?? 25,
		offset: res.offset ?? 0
	};
}

export async function listProxyAppsPaged(
	params: ListQueryParams = {}
): Promise<PagedResponse<ProxyApp>> {
	const qs = buildQuery({ ...params });
	const res = await requestJson<{ apps: ProxyApp[]; total: number; limit: number; offset: number }>(
		() => apiUrl(`/admin/proxy/apps${qs}`)
	);
	return {
		items: res.apps ?? [],
		total: res.total ?? 0,
		limit: res.limit ?? 25,
		offset: res.offset ?? 0
	};
}

export async function listAppRegistryPaged(
	params: ListQueryParams & { managed?: string } = {}
): Promise<PagedResponse<AppRegistryEntry>> {
	const qs = buildQuery({ ...params });
	const res = await requestJson<{
		apps: AppRegistryEntry[];
		total: number;
		limit: number;
		offset: number;
	}>(() => apiUrl(`/admin/apps/registry${qs}`));
	return {
		items: res.apps ?? [],
		total: res.total ?? 0,
		limit: res.limit ?? 25,
		offset: res.offset ?? 0
	};
}

export async function syncAppRbac(
	appId: string,
	payload: {
		display_name?: string;
		description?: string;
		launch_url?: string;
		manage_permissions: boolean;
		manage_roles: boolean;
		permissions: Array<{ name: string; description?: string }>;
		roles?: Array<{ name: string; description?: string; permissions: string[] }>;
	}
): Promise<{
	synced_permissions: number;
	removed_permissions: number;
	synced_roles: number;
	removed_roles: number;
	registry: AppRegistryEntry;
}> {
	return requestJson(
		() => apiUrl(`/apps/${encodeURIComponent(appId)}/rbac/sync`),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export interface LoginMethodsConfig {
	show_password: boolean;
	show_passkey: boolean;
	show_register: boolean;
	provider_order: string[];
}

export interface OrgBranding {
	brand_name: string;
	tagline: string;
	logo_url: string;
	favicon_url: string;
	background_color: string;
	surface_color: string;
	accent_color: string;
	button_color: string;
	button_text_color: string;
	text_color: string;
	layout: 'centered' | 'split' | 'minimal' | string;
	welcome_banner: string;
	footer_text: string;
	privacy_url: string;
	terms_url: string;
	support_url: string;
	custom_css_vars: Record<string, string>;
	login_methods: LoginMethodsConfig;
	customized?: boolean;
	updated_at?: string | null;
}

export interface PublicLoginProvider {
	id: string;
	name: string;
	protocol: string;
	start_url: string;
}

export interface PublicBrandingResponse {
	tenant_slug: string;
	branding: OrgBranding;
	providers: PublicLoginProvider[];
}

export async function getPublicBranding(tenantSlug?: string): Promise<PublicBrandingResponse> {
	const qs = tenantSlug?.trim() ? `?tenant=${encodeURIComponent(tenantSlug.trim())}` : '';
	return requestJson<PublicBrandingResponse>(() => apiUrl(`/auth/branding${qs}`));
}

export async function getAdminBranding(): Promise<OrgBranding> {
	return requestJson<OrgBranding>(() => apiUrl('/admin/branding'));
}

export async function ldapLogin(
	idpId: string,
	username: string,
	password: string
): Promise<unknown> {
	return requestJson(
		() => apiUrl(`/auth/sso/${encodeURIComponent(idpId)}/ldap/login`),
		{
			method: 'POST',
			body: JSON.stringify({ username, password })
		},
		true
	);
}

export async function updateAdminBranding(
	payload: Omit<OrgBranding, 'customized' | 'updated_at'>
): Promise<OrgBranding> {
	return requestJson<OrgBranding>(
		() => apiUrl('/admin/branding'),
		{
			method: 'PUT',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function resetAdminBranding(): Promise<void> {
	await requestJson(() => apiUrl('/admin/branding'), { method: 'DELETE' }, true);
}

export type MailProviderKind =
	'smtp' | 'resend' | 'postmark' | 'sendgrid' | 'mailgun' | 'webhook' | 'console';

export interface MailProvider {
	id: string;
	name: string;
	kind: MailProviderKind;
	from_email: string;
	from_name: string;
	reply_to: string;
	config: Record<string, unknown>;
	has_secret: boolean;
	is_default: boolean;
	enabled: boolean;
	last_test_status: string;
	last_test_at?: string | null;
	created_at: string;
	updated_at: string;
}

export async function listMailProviders(): Promise<MailProvider[]> {
	const res = await requestJson<{ providers: MailProvider[] }>(() =>
		apiUrl('/admin/mail/providers')
	);
	return res.providers ?? [];
}

export async function createMailProvider(payload: {
	name: string;
	kind: MailProviderKind;
	from_email: string;
	from_name?: string;
	reply_to?: string;
	config: Record<string, unknown>;
	secret?: string;
	is_default?: boolean;
	enabled?: boolean;
}): Promise<MailProvider> {
	return requestJson<MailProvider>(
		() => apiUrl('/admin/mail/providers'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function updateMailProvider(
	id: string,
	payload: Partial<{
		name: string;
		from_email: string;
		from_name: string;
		reply_to: string;
		config: Record<string, unknown>;
		secret: string;
		is_default: boolean;
		enabled: boolean;
	}>
): Promise<MailProvider> {
	return requestJson<MailProvider>(
		() => apiUrl(`/admin/mail/providers/${encodeURIComponent(id)}`),
		{
			method: 'PATCH',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function deleteMailProvider(id: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/mail/providers/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function testMailProvider(
	id: string,
	to: string,
	subject?: string
): Promise<{
	ok: boolean;
	provider_id: string;
	kind: string;
	status: string;
	message: string;
	tested_at: string;
}> {
	return requestJson(
		() => apiUrl(`/admin/mail/providers/${encodeURIComponent(id)}/test`),
		{
			method: 'POST',
			body: JSON.stringify({ to, subject })
		},
		true
	);
}

// --- Rich Profiles, 256×256 Icons & Avatars, Account Lifecycle & Forensics ---

export interface TenantProfilePolicy {
	require_name: boolean;
	require_dob: boolean;
	require_phone: boolean;
	require_address: boolean;
	require_country: boolean;
	require_pseudonym: boolean;
	allow_pseudonym_login: boolean;
	allow_gravatar: boolean;
	inactivity_disable_days: number;
	default_delete_mode: 'soft' | 'hard' | string;
	updated_at?: string;
}

export interface SocialLink {
	platform: string;
	value: string;
}

export type AvatarMode = 'none' | 'uploaded' | 'gravatar';

export interface UserProfileView {
	user_id: string;
	tenant_id: string;
	first_name: string;
	middle_name: string;
	last_name: string;
	display_name: string;
	pseudonym?: string | null;
	date_of_birth?: string | null;
	country?: string | null;
	avatar_mode: AvatarMode | string;
	avatar_url?: string | null;
	gravatar_url?: string | null;
	has_uploaded_avatar: boolean;
	social_links: SocialLink[];
	lifecycle_status: string;
	status_reason: string;
	locked_until?: string | null;
	deleted_at?: string | null;
	deletion_mode?: string | null;
	last_activity_at?: string | null;
	updated_at: string;
}

export interface UserEmailEntry {
	id: string;
	email: string;
	is_primary: boolean;
	verified_at?: string | null;
	created_at: string;
}

export interface UserPhoneEntry {
	id: string;
	phone_e164: string;
	label: string;
	is_primary: boolean;
	verified_at?: string | null;
	created_at: string;
}

export interface UserAddressEntry {
	id: string;
	label: string;
	tags: string[];
	recipient_name: string;
	line1: string;
	line2: string;
	city: string;
	region: string;
	postal_code: string;
	country: string;
	is_default: boolean;
	created_at: string;
}

export interface AccountProfileBundle {
	policy: TenantProfilePolicy;
	profile: UserProfileView;
	primary_email: string;
	emails: UserEmailEntry[];
	phones: UserPhoneEntry[];
	addresses: UserAddressEntry[];
}

export interface ForensicMatch {
	id: string;
	tenant_id: string;
	user_id: string;
	identity_kind: 'email' | 'phone' | 'pseudonym' | string;
	identity_hash: string;
	deletion_mode: string;
	reason: string;
	recorded_at: string;
}

export async function getAccountProfile(): Promise<AccountProfileBundle> {
	return requestJson(() => apiUrl('/account/profile'));
}

export async function updateAccountProfile(payload: {
	first_name?: string;
	middle_name?: string;
	last_name?: string;
	pseudonym?: string | null;
	date_of_birth?: string | null;
	country?: string | null;
	avatar_mode?: AvatarMode;
	social_links?: SocialLink[];
}): Promise<AccountProfileBundle> {
	return requestJson(
		() => apiUrl('/account/profile'),
		{
			method: 'PUT',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function uploadAccountAvatar(file: File): Promise<{
	avatar_mode: string;
	width: number;
	height: number;
	sha256: string;
	avatar_url?: string | null;
}> {
	const buf = await file.arrayBuffer();
	return requestJson(
		() => apiUrl('/account/avatar'),
		{
			method: 'PUT',
			headers: { 'content-type': file.type || 'image/png' },
			body: buf
		},
		true
	);
}

export async function deleteAccountAvatar(): Promise<void> {
	await requestJson(
		() => apiUrl('/account/avatar'),
		{
			method: 'DELETE'
		},
		true
	);
}

export async function listAccountEmails(): Promise<UserEmailEntry[]> {
	const res = await requestJson<{ emails: UserEmailEntry[] }>(() => apiUrl('/account/emails'));
	return res.emails ?? [];
}

export async function addAccountEmail(email: string): Promise<UserEmailEntry> {
	return requestJson(
		() => apiUrl('/account/emails'),
		{
			method: 'POST',
			body: JSON.stringify({ email })
		},
		true
	);
}

export async function requestEmailAddressVerification(emailId: string): Promise<{
	status: string;
	email_id: string;
	email: string;
	delivered_via_mail_provider: boolean;
	expires_at: string;
	verification_token?: string;
}> {
	return requestJson(
		() => apiUrl(`/account/emails/${encodeURIComponent(emailId)}/verify-request`),
		{
			method: 'POST',
			body: JSON.stringify({})
		},
		true
	);
}

export async function confirmEmailAddressVerification(
	token: string
): Promise<{ status: string; email_id: string; verified_at: string }> {
	return requestJson(
		() => apiUrl('/account/emails/verify'),
		{
			method: 'POST',
			body: JSON.stringify({ token })
		},
		true
	);
}

export async function setPrimaryAccountEmail(
	emailId: string
): Promise<{ status: string; primary_email: string }> {
	return requestJson(
		() => apiUrl(`/account/emails/${encodeURIComponent(emailId)}/primary`),
		{
			method: 'POST',
			body: JSON.stringify({})
		},
		true
	);
}

export async function deleteAccountEmail(emailId: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/account/emails/${encodeURIComponent(emailId)}`),
		{
			method: 'DELETE'
		},
		true
	);
}

export async function listAccountPhones(): Promise<UserPhoneEntry[]> {
	const res = await requestJson<{ phones: UserPhoneEntry[] }>(() => apiUrl('/account/phones'));
	return res.phones ?? [];
}

export async function addAccountPhone(payload: {
	phone: string;
	label?: string;
	is_primary?: boolean;
}): Promise<UserPhoneEntry> {
	return requestJson(
		() => apiUrl('/account/phones'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function updateAccountPhone(
	phoneId: string,
	payload: { phone?: string; label?: string; is_primary?: boolean }
): Promise<UserPhoneEntry> {
	return requestJson(
		() => apiUrl(`/account/phones/${encodeURIComponent(phoneId)}`),
		{
			method: 'PATCH',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function deleteAccountPhone(phoneId: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/account/phones/${encodeURIComponent(phoneId)}`),
		{
			method: 'DELETE'
		},
		true
	);
}

export async function listAccountAddresses(): Promise<UserAddressEntry[]> {
	const res = await requestJson<{ addresses: UserAddressEntry[] }>(() =>
		apiUrl('/account/addresses')
	);
	return res.addresses ?? [];
}

export async function addAccountAddress(payload: {
	label?: string;
	tags?: string[];
	recipient_name?: string;
	line1: string;
	line2?: string;
	city: string;
	region?: string;
	postal_code?: string;
	country: string;
	is_default?: boolean;
}): Promise<UserAddressEntry> {
	return requestJson(
		() => apiUrl('/account/addresses'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function updateAccountAddress(
	addrId: string,
	payload: {
		label?: string;
		tags?: string[];
		recipient_name?: string;
		line1?: string;
		line2?: string;
		city?: string;
		region?: string;
		postal_code?: string;
		country?: string;
		is_default?: boolean;
	}
): Promise<UserAddressEntry> {
	return requestJson(
		() => apiUrl(`/account/addresses/${encodeURIComponent(addrId)}`),
		{
			method: 'PATCH',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function deleteAccountAddress(addrId: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/account/addresses/${encodeURIComponent(addrId)}`),
		{
			method: 'DELETE'
		},
		true
	);
}

export async function uploadAdminAppIcon(
	appId: string,
	file: File
): Promise<{ app_id: string; width: number; height: number; sha256: string; icon_url: string }> {
	const buf = await file.arrayBuffer();
	return requestJson(
		() => apiUrl(`/admin/apps/${encodeURIComponent(appId)}/icon`),
		{
			method: 'PUT',
			headers: { 'content-type': file.type || 'image/png' },
			body: buf
		},
		true
	);
}

export async function deleteAdminAppIcon(appId: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/apps/${encodeURIComponent(appId)}/icon`),
		{
			method: 'DELETE'
		},
		true
	);
}

export async function getAdminProfilePolicy(): Promise<TenantProfilePolicy> {
	return requestJson(() => apiUrl('/admin/profile-policy'));
}

export async function updateAdminProfilePolicy(
	policy: Omit<TenantProfilePolicy, 'updated_at'>
): Promise<TenantProfilePolicy> {
	return requestJson(
		() => apiUrl('/admin/profile-policy'),
		{
			method: 'PUT',
			body: JSON.stringify(policy)
		},
		true
	);
}

export async function deleteAdminUser(
	userId: string,
	mode: 'soft' | 'hard',
	reason = ''
): Promise<{
	id: string;
	deletion_mode: string;
	status: string;
}> {
	const qs = buildQuery({ mode, reason });
	return requestJson(
		() => apiUrl(`/admin/users/${encodeURIComponent(userId)}${qs}`),
		{
			method: 'DELETE',
			body: JSON.stringify({ mode, reason })
		},
		true
	);
}

export async function restoreAdminUser(userId: string): Promise<{ id: string; status: string }> {
	return requestJson(
		() => apiUrl(`/admin/users/${encodeURIComponent(userId)}/restore`),
		{
			method: 'POST',
			body: JSON.stringify({})
		},
		true
	);
}

export async function runAdminInactivitySweep(): Promise<{
	disabled_count: number;
	disabled_user_ids: string[];
}> {
	return requestJson(
		() => apiUrl('/admin/users/inactivity-sweep'),
		{
			method: 'POST',
			body: JSON.stringify({})
		},
		true
	);
}

export async function adminForensicLookup(payload: {
	kind: 'email' | 'phone' | 'pseudonym';
	value?: string;
	hash?: string;
}): Promise<{
	kind: string;
	query_hash: string;
	matches: ForensicMatch[];
}> {
	return requestJson(
		() => apiUrl('/admin/forensics/lookup'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}
