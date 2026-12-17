<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { Copy, KeyRound, Plus, ShieldCheck, Upload } from '@lucide/svelte';
	import SlideDrawer from '$lib/components/SlideDrawer.svelte';
	import {
		activateSamlCert,
		addOrgDomain,
		apiUrl,
		createOrgIdp,
		createSamlSp,
		createScimToken,
		deleteOrgIdp,
		deleteSamlCert,
		deleteSamlSp,
		generateSamlCert,
		getAdminProfilePolicy,
		getOrgPolicy,
		importSamlCert,
		listOrgDomains,
		listOrgIdps,
		listSamlCerts,
		listSamlSps,
		testOrgIdp,
		updateAdminProfilePolicy,
		updateOrgIdp,
		updateOrgPolicy,
		verifyOrgDomain,
		type AttributeMapping,
		type OrgDomain,
		type OrgIdp,
		type OrgPolicy,
		type SamlCertInfo,
		type SamlServiceProvider,
		type TenantProfilePolicy
	} from '$lib/api';
	import { Alert, AlertDescription, AlertTitle } from '$lib/components/ui/alert/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import {
		Card,
		CardContent,
		CardDescription,
		CardHeader,
		CardTitle
	} from '$lib/components/ui/card/index.js';
	import { Checkbox } from '$lib/components/ui/checkbox/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import { NativeSelect } from '$lib/components/ui/native-select/index.js';
	import {
		Table,
		TableBody,
		TableCell,
		TableHead,
		TableHeader,
		TableRow
	} from '$lib/components/ui/table/index.js';
	import { Tabs, TabsList, TabsTrigger } from '$lib/components/ui/tabs/index.js';
	import { Textarea } from '$lib/components/ui/textarea/index.js';

	let tab = $state<'policy' | 'idps' | 'saml' | 'scim'>('policy');
	let policy = $state<OrgPolicy>({
		email_policy: 'allow_public',
		session_sliding: true,
		session_idle_secs: 86400,
		session_absolute_secs: 604800,
		break_glass_enabled: true
	});
	let profilePolicy = $state<TenantProfilePolicy>({
		require_name: false,
		require_dob: false,
		require_phone: false,
		require_address: false,
		require_country: false,
		require_pseudonym: false,
		allow_pseudonym_login: true,
		allow_gravatar: true,
		inactivity_disable_days: 0,
		default_delete_mode: 'soft'
	});
	let domains = $state<OrgDomain[]>([]);
	let idps = $state<OrgIdp[]>([]);
	let samlCerts = $state<SamlCertInfo[]>([]);
	let defaultSamlCert = $state<SamlCertInfo | null>(null);
	let samlSps = $state<SamlServiceProvider[]>([]);
	let samlEnabled = $state(true);

	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let drawerError = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let confirmDeleteIdpId = $state<string | null>(null);
	let confirmDeleteCertId = $state<string | null>(null);
	let confirmDeleteSpId = $state<string | null>(null);

	let domainDrawerOpen = $state(false);
	let newDomain = $state('');

	type IdpProtocol =
		'oidc' | 'azure_ad' | 'saml' | 'ldap' | 'wsfed' | 'jwt' | 'github' | 'x' | 'oauth2';

	function formatProtocolLabel(proto: string): string {
		switch (proto) {
			case 'azure_ad':
				return 'Azure AD';
			case 'wsfed':
				return 'WS-Fed';
			case 'github':
				return 'GitHub';
			case 'x':
				return 'X';
			case 'oauth2':
				return 'OAuth 2.0';
			default:
				return proto.toUpperCase();
		}
	}

	// IdP create / edit state
	let idpDrawerOpen = $state(false);
	let editingIdp = $state<OrgIdp | null>(null);
	let idpName = $state('');
	let idpProtocol = $state<IdpProtocol>('oidc');
	let idpIssuer = $state('');
	let idpClientId = $state('');
	let idpClientSecret = $state('');
	let idpMetadataXml = $state('');
	let idpCertPem = $state('');
	let idpDefaultRole = $state('member');
	let idpJitProvisioning = $state(true);
	let idpEnabled = $state(true);

	// Azure AD specific
	let azureTenantId = $state('common');
	let azureCloud = $state<'global' | 'usgov' | 'china'>('global');
	let azureAllowedTenants = $state('');

	// SAML SP specific
	let samlSsoUrl = $state('');
	let samlBinding = $state<'redirect' | 'post'>('redirect');
	let samlAllowIdpInitiated = $state(false);

	// LDAP / LDAPS specific
	let ldapHost = $state('');
	let ldapPort = $state(636);
	let ldapTlsMode = $state<'ldaps' | 'starttls' | 'none'>('ldaps');
	let ldapCaCertPem = $state('');
	let ldapBaseDn = $state('');
	let ldapBindDn = $state('');
	let ldapUserFilter = $state(
		'(|(mail={username})(uid={username})(userPrincipalName={username})(sAMAccountName={username}))'
	);
	let ldapUserDnTemplate = $state('');
	let ldapGroupBaseDn = $state('');
	let ldapGroupFilter = $state('(member={dn})');
	let ldapGroupNameAttr = $state('cn');
	let ldapAllowPlain = $state(false);

	// WS-Federation specific
	let wsfedSigninUrl = $state('');
	let wsfedRealm = $state('');
	let wsfedAllowUnsolicited = $state(false);

	// Federated JWT specific
	let jwtLoginUrl = $state('');
	let jwtJwksUri = $state('');
	let jwtAudience = $state('');
	let jwtTokenParam = $state('token');
	let jwtAllowedAlgs = $state('RS256, RS384, RS512, PS256, ES256, ES384, EdDSA');
	let jwtRequireJti = $state(false);

	// OAuth 2.0 / GitHub / X specific
	let oauth2AuthEndpoint = $state('');
	let oauth2TokenEndpoint = $state('');
	let oauth2UserinfoEndpoint = $state('');
	let oauth2EmailsEndpoint = $state('');
	let oauth2Scopes = $state('read:user, user:email');
	let oauth2TokenAuthMethod = $state<'client_secret_post' | 'client_secret_basic'>(
		'client_secret_post'
	);

	// Attribute mapping editor fields
	let mapEmail = $state('');
	let mapExternalId = $state('');
	let mapDisplayName = $state('');
	let mapGroups = $state('');
	let mapRoles = $state('');
	let mapEmailVerifiedClaim = $state('');
	let mapTrustVerified = $state(false);
	let mapNameIdFallback = $state(false);
	let mapSyncRolesOnLogin = $state(false);
	let mapGroupRolesText = $state('');
	let mapCustomAttrsText = $state('');

	// SAML certs & SP drawers
	let certGenDrawerOpen = $state(false);
	let certName = $state('');
	let certAlg = $state<'ecdsa-p384' | 'ecdsa-p256' | 'ed25519'>('ecdsa-p384');
	let certValidityDays = $state(365);
	let certCommonName = $state('');
	let certActivate = $state(true);

	let certImportDrawerOpen = $state(false);
	let importName = $state('');
	let importCertPem = $state('');
	let importPrivKeyPem = $state('');
	let importActivate = $state(true);

	let samlSpDrawerOpen = $state(false);
	let spName = $state('');
	let spAudience = $state('');
	let spAcsUrl = $state('');
	let spNameIdFormat = $state('urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress');

	let scimTokenName = $state('');
	let issuedScimToken = $state<string | null>(null);

	function parseCsvList(raw: string): string[] {
		return raw
			.split(',')
			.map((s) => s.trim())
			.filter(Boolean);
	}

	function parseKvLines(raw: string): Record<string, string> {
		const out: Record<string, string> = {};
		for (const line of raw.split('\n')) {
			const idx = line.indexOf('=');
			if (idx <= 0) continue;
			const k = line.slice(0, idx).trim();
			const v = line.slice(idx + 1).trim();
			if (k && v) out[k] = v;
		}
		return out;
	}

	function formatKvLines(map?: Record<string, string>): string {
		if (!map) return '';
		return Object.entries(map)
			.map(([k, v]) => `${k}=${v}`)
			.join('\n');
	}

	function applyProtocolPreset(proto: IdpProtocol) {
		if (proto === 'azure_ad') {
			mapEmail = 'email, preferred_username, upn, unique_name';
			mapExternalId = 'oid, sub';
			mapDisplayName = 'name';
			mapGroups = 'groups';
			mapRoles = 'roles';
			mapEmailVerifiedClaim = 'xms_edov';
			mapTrustVerified = true;
			mapNameIdFallback = false;
		} else if (proto === 'saml') {
			mapEmail = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress, email, mail';
			mapExternalId = 'http://schemas.microsoft.com/identity/claims/objectidentifier, uid, user_id';
			mapDisplayName =
				'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name, displayName, name';
			mapGroups =
				'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups, groups, memberOf';
			mapRoles = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/role, roles';
			mapEmailVerifiedClaim = 'email_verified';
			mapTrustVerified = true;
			mapNameIdFallback = true;
		} else if (proto === 'ldap') {
			mapEmail = 'mail, userPrincipalName, email';
			mapExternalId = 'entryUUID, objectGUID, uid, sAMAccountName';
			mapDisplayName = 'displayName, cn, name';
			mapGroups = 'memberOf, groups';
			mapRoles = 'roles';
			mapEmailVerifiedClaim = 'mail';
			mapTrustVerified = true;
			mapNameIdFallback = false;
		} else if (proto === 'wsfed') {
			mapEmail =
				'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress, http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn, email';
			mapExternalId =
				'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier, http://schemas.microsoft.com/identity/claims/objectidentifier, sub';
			mapDisplayName =
				'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name, displayName, name';
			mapGroups =
				'http://schemas.xmlsoap.org/claims/Group, http://schemas.microsoft.com/ws/2008/06/identity/claims/groups, groups';
			mapRoles = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/role, roles';
			mapEmailVerifiedClaim = 'email_verified';
			mapTrustVerified = true;
			mapNameIdFallback = true;
		} else if (proto === 'jwt') {
			mapEmail = 'email, mail, upn';
			mapExternalId = 'sub, user_id, uid';
			mapDisplayName = 'name, displayName';
			mapGroups = 'groups';
			mapRoles = 'roles';
			mapEmailVerifiedClaim = 'email_verified';
			mapTrustVerified = false;
			mapNameIdFallback = false;
		} else if (proto === 'github') {
			oauth2AuthEndpoint = 'https://github.com/login/oauth/authorize';
			oauth2TokenEndpoint = 'https://github.com/login/oauth/access_token';
			oauth2UserinfoEndpoint = 'https://api.github.com/user';
			oauth2EmailsEndpoint = 'https://api.github.com/user/emails';
			oauth2Scopes = 'read:user, user:email';
			oauth2TokenAuthMethod = 'client_secret_post';
			mapEmail = 'email';
			mapExternalId = 'id, node_id';
			mapDisplayName = 'name, login';
			mapGroups = '';
			mapRoles = '';
			mapEmailVerifiedClaim = 'email_verified';
			mapTrustVerified = false;
			mapNameIdFallback = false;
		} else if (proto === 'x') {
			oauth2AuthEndpoint = 'https://x.com/i/oauth2/authorize';
			oauth2TokenEndpoint = 'https://api.x.com/2/oauth2/token';
			oauth2UserinfoEndpoint =
				'https://api.x.com/2/users/me?user.fields=id,name,username,confirmed_email';
			oauth2EmailsEndpoint = '';
			oauth2Scopes = 'users.read, tweet.read';
			oauth2TokenAuthMethod = 'client_secret_basic';
			mapEmail = 'data.confirmed_email, confirmed_email, email';
			mapExternalId = 'data.id, id';
			mapDisplayName = 'data.name, data.username, name, username';
			mapGroups = '';
			mapRoles = '';
			mapEmailVerifiedClaim = 'email_verified';
			mapTrustVerified = true;
			mapNameIdFallback = false;
		} else if (proto === 'oauth2') {
			oauth2AuthEndpoint = '';
			oauth2TokenEndpoint = '';
			oauth2UserinfoEndpoint = '';
			oauth2EmailsEndpoint = '';
			oauth2Scopes = 'profile, email';
			oauth2TokenAuthMethod = 'client_secret_post';
			mapEmail = 'email, mail';
			mapExternalId = 'sub, id, user_id';
			mapDisplayName = 'name, username, login';
			mapGroups = 'groups';
			mapRoles = 'roles';
			mapEmailVerifiedClaim = 'email_verified';
			mapTrustVerified = true;
			mapNameIdFallback = false;
		} else {
			mapEmail = 'email';
			mapExternalId = 'sub';
			mapDisplayName = 'name';
			mapGroups = 'groups';
			mapRoles = 'roles';
			mapEmailVerifiedClaim = 'email_verified';
			mapTrustVerified = false;
			mapNameIdFallback = false;
		}
	}

	function openCreateIdpDrawer() {
		drawerError = null;
		editingIdp = null;
		idpName = '';
		idpProtocol = 'oidc';
		idpIssuer = '';
		idpClientId = '';
		idpClientSecret = '';
		idpMetadataXml = '';
		idpCertPem = '';
		idpDefaultRole = 'member';
		idpJitProvisioning = true;
		idpEnabled = true;
		azureTenantId = 'common';
		azureCloud = 'global';
		azureAllowedTenants = '';
		samlSsoUrl = '';
		samlBinding = 'redirect';
		samlAllowIdpInitiated = false;
		ldapHost = '';
		ldapPort = 636;
		ldapTlsMode = 'ldaps';
		ldapCaCertPem = '';
		ldapBaseDn = '';
		ldapBindDn = '';
		ldapUserFilter =
			'(|(mail={username})(uid={username})(userPrincipalName={username})(sAMAccountName={username}))';
		ldapUserDnTemplate = '';
		ldapGroupBaseDn = '';
		ldapGroupFilter = '(member={dn})';
		ldapGroupNameAttr = 'cn';
		ldapAllowPlain = false;
		wsfedSigninUrl = '';
		wsfedRealm = '';
		wsfedAllowUnsolicited = false;
		jwtLoginUrl = '';
		jwtJwksUri = '';
		jwtAudience = '';
		jwtTokenParam = 'token';
		jwtAllowedAlgs = 'RS256, RS384, RS512, PS256, ES256, ES384, EdDSA';
		jwtRequireJti = false;
		oauth2AuthEndpoint = '';
		oauth2TokenEndpoint = '';
		oauth2UserinfoEndpoint = '';
		oauth2EmailsEndpoint = '';
		oauth2Scopes = 'profile, email';
		oauth2TokenAuthMethod = 'client_secret_post';
		mapGroupRolesText = '';
		mapCustomAttrsText = '';
		mapSyncRolesOnLogin = false;
		applyProtocolPreset('oidc');
		idpDrawerOpen = true;
	}

	function openEditIdpDrawer(idp: OrgIdp) {
		drawerError = null;
		editingIdp = idp;
		idpName = idp.name;
		const p: IdpProtocol =
			idp.protocol === 'azure_ad' ||
			idp.protocol === 'saml' ||
			idp.protocol === 'ldap' ||
			idp.protocol === 'wsfed' ||
			idp.protocol === 'jwt' ||
			idp.protocol === 'github' ||
			idp.protocol === 'x' ||
			idp.protocol === 'oauth2'
				? idp.protocol
				: 'oidc';
		idpProtocol = p;
		idpIssuer = idp.issuer_url;
		idpClientId = idp.client_id;
		idpClientSecret = '';
		idpMetadataXml = '';
		idpCertPem = '';
		idpDefaultRole = idp.default_role || 'member';
		idpJitProvisioning = idp.jit_provisioning;
		idpEnabled = idp.enabled;

		const cfg = (idp.protocol_config ?? {}) as Record<string, unknown>;
		azureTenantId =
			typeof cfg.azure_tenant_id === 'string' && cfg.azure_tenant_id
				? cfg.azure_tenant_id
				: 'common';
		azureCloud = cfg.cloud === 'usgov' || cfg.cloud === 'china' ? cfg.cloud : 'global';
		azureAllowedTenants = Array.isArray(cfg.allowed_tenant_ids)
			? cfg.allowed_tenant_ids.join(', ')
			: '';

		samlSsoUrl = typeof cfg.sso_url === 'string' ? cfg.sso_url : '';
		samlBinding = cfg.binding === 'post' ? 'post' : 'redirect';
		samlAllowIdpInitiated = Boolean(cfg.allow_idp_initiated);

		ldapHost = typeof cfg.host === 'string' ? cfg.host : '';
		ldapTlsMode = cfg.tls_mode === 'starttls' || cfg.tls_mode === 'none' ? cfg.tls_mode : 'ldaps';
		ldapPort =
			typeof cfg.port === 'number' && cfg.port > 0 ? cfg.port : ldapTlsMode === 'ldaps' ? 636 : 389;
		ldapCaCertPem = typeof cfg.ca_cert_pem === 'string' ? cfg.ca_cert_pem : '';
		ldapBaseDn = typeof cfg.base_dn === 'string' ? cfg.base_dn : '';
		ldapBindDn = typeof cfg.bind_dn === 'string' ? cfg.bind_dn : '';
		ldapUserFilter =
			typeof cfg.user_filter === 'string' && cfg.user_filter
				? cfg.user_filter
				: '(|(mail={username})(uid={username})(userPrincipalName={username})(sAMAccountName={username}))';
		ldapUserDnTemplate = typeof cfg.user_dn_template === 'string' ? cfg.user_dn_template : '';
		ldapGroupBaseDn = typeof cfg.group_base_dn === 'string' ? cfg.group_base_dn : '';
		ldapGroupFilter =
			typeof cfg.group_filter === 'string' && cfg.group_filter ? cfg.group_filter : '(member={dn})';
		ldapGroupNameAttr =
			typeof cfg.group_name_attr === 'string' && cfg.group_name_attr ? cfg.group_name_attr : 'cn';
		ldapAllowPlain = Boolean(cfg.allow_insecure_plain);

		wsfedSigninUrl = typeof cfg.signin_url === 'string' ? cfg.signin_url : '';
		wsfedRealm = typeof cfg.realm === 'string' ? cfg.realm : '';
		wsfedAllowUnsolicited = Boolean(cfg.allow_unsolicited);

		jwtLoginUrl = typeof cfg.login_url === 'string' ? cfg.login_url : '';
		jwtJwksUri = typeof cfg.jwks_uri === 'string' ? cfg.jwks_uri : '';
		jwtAudience = typeof cfg.audience === 'string' ? cfg.audience : '';
		jwtTokenParam =
			typeof cfg.token_param === 'string' && cfg.token_param ? cfg.token_param : 'token';
		jwtAllowedAlgs = Array.isArray(cfg.allowed_algs)
			? cfg.allowed_algs.join(', ')
			: 'RS256, RS384, RS512, PS256, ES256, ES384, EdDSA';
		jwtRequireJti = Boolean(cfg.require_jti);

		oauth2AuthEndpoint =
			typeof cfg.authorization_endpoint === 'string' ? cfg.authorization_endpoint : '';
		oauth2TokenEndpoint = typeof cfg.token_endpoint === 'string' ? cfg.token_endpoint : '';
		oauth2UserinfoEndpoint = typeof cfg.userinfo_endpoint === 'string' ? cfg.userinfo_endpoint : '';
		oauth2EmailsEndpoint = typeof cfg.emails_endpoint === 'string' ? cfg.emails_endpoint : '';
		oauth2Scopes = Array.isArray(cfg.scopes) ? cfg.scopes.join(', ') : '';
		oauth2TokenAuthMethod =
			cfg.token_auth_method === 'client_secret_basic'
				? 'client_secret_basic'
				: 'client_secret_post';

		const m = idp.attribute_mapping;
		if (m) {
			mapEmail = (m.email ?? []).join(', ');
			mapExternalId = (m.external_id ?? []).join(', ');
			mapDisplayName = (m.display_name ?? []).join(', ');
			mapGroups = (m.groups ?? []).join(', ');
			mapRoles = (m.roles ?? []).join(', ');
			mapEmailVerifiedClaim = m.email_verified_claim ?? 'email_verified';
			mapTrustVerified = Boolean(m.trust_idp_email_verified);
			mapNameIdFallback = Boolean(m.use_name_id_as_email_fallback);
			mapSyncRolesOnLogin = Boolean(m.sync_roles_on_login);
			mapGroupRolesText = formatKvLines(m.group_role_map);
			mapCustomAttrsText = formatKvLines(m.custom_attributes);
		} else {
			applyProtocolPreset(p);
		}
		idpDrawerOpen = true;
	}

	async function loadAll() {
		loading = true;
		error = null;
		confirmDeleteIdpId = null;
		confirmDeleteCertId = null;
		confirmDeleteSpId = null;
		try {
			const [p, d, i, pp] = await Promise.all([
				getOrgPolicy(),
				listOrgDomains(),
				listOrgIdps(),
				getAdminProfilePolicy().catch(() => null)
			]);
			policy = p;
			domains = d;
			idps = i;
			if (pp) profilePolicy = pp;
			try {
				const [certsRes, spsRes] = await Promise.all([listSamlCerts(), listSamlSps()]);
				samlCerts = certsRes.certificates ?? [];
				defaultSamlCert = certsRes.default_certificate;
				samlSps = spsRes;
				samlEnabled = true;
			} catch {
				samlEnabled = false;
			}
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load organization configuration';
		} finally {
			loading = false;
		}
	}

	function onTenantChanged() {
		domainDrawerOpen = false;
		idpDrawerOpen = false;
		certGenDrawerOpen = false;
		certImportDrawerOpen = false;
		samlSpDrawerOpen = false;
		loadAll();
	}

	onMount(() => {
		loadAll();
		window.addEventListener('vaelspire-tenant-change', onTenantChanged);
	});

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('vaelspire-tenant-change', onTenantChanged);
		}
	});

	function switchTab(next: string) {
		if (next === 'policy' || next === 'idps' || next === 'saml' || next === 'scim') {
			tab = next;
		}
	}

	async function savePolicy(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = null;
		notice = null;
		try {
			policy = await updateOrgPolicy(policy);
			notice = 'Organization policy saved.';
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to save policy';
		} finally {
			busy = false;
		}
	}

	async function saveProfilePolicy(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = null;
		notice = null;
		try {
			profilePolicy = await updateAdminProfilePolicy({
				require_name: profilePolicy.require_name,
				require_dob: profilePolicy.require_dob,
				require_phone: profilePolicy.require_phone,
				require_address: profilePolicy.require_address,
				require_country: profilePolicy.require_country,
				require_pseudonym: profilePolicy.require_pseudonym,
				allow_pseudonym_login: profilePolicy.allow_pseudonym_login,
				allow_gravatar: profilePolicy.allow_gravatar,
				inactivity_disable_days: Number(profilePolicy.inactivity_disable_days) || 0,
				default_delete_mode: profilePolicy.default_delete_mode === 'hard' ? 'hard' : 'soft'
			});
			notice = 'Profile & lifecycle policy saved.';
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to save profile policy';
		} finally {
			busy = false;
		}
	}

	async function handleAddDomain(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		drawerError = null;
		try {
			await addOrgDomain(newDomain.trim());
			newDomain = '';
			domainDrawerOpen = false;
			notice = 'Domain added. Add the TXT record below and click Verify.';
			await loadAll();
		} catch (err) {
			drawerError = err instanceof Error ? err.message : 'Failed to add domain';
		} finally {
			busy = false;
		}
	}

	async function handleVerifyDomain(d: OrgDomain) {
		busy = true;
		error = null;
		try {
			await verifyOrgDomain(d.id);
			notice = `Verified DNS TXT ownership for ${d.domain}.`;
			await loadAll();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Domain verification failed';
		} finally {
			busy = false;
		}
	}

	async function handleSaveIdp(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		drawerError = null;
		try {
			const attribute_mapping: Partial<AttributeMapping> = {
				email: parseCsvList(mapEmail),
				external_id: parseCsvList(mapExternalId),
				display_name: parseCsvList(mapDisplayName),
				groups: parseCsvList(mapGroups),
				roles: parseCsvList(mapRoles),
				email_verified_claim: mapEmailVerifiedClaim.trim() || 'email_verified',
				trust_idp_email_verified: mapTrustVerified,
				use_name_id_as_email_fallback: mapNameIdFallback,
				sync_roles_on_login: mapSyncRolesOnLogin,
				group_role_map: parseKvLines(mapGroupRolesText),
				custom_attributes: parseKvLines(mapCustomAttrsText)
			};

			const protocol_config: Record<string, unknown> =
				idpProtocol === 'azure_ad'
					? {
							azure_tenant_id: azureTenantId.trim() || 'common',
							cloud: azureCloud,
							allowed_tenant_ids: parseCsvList(azureAllowedTenants)
						}
					: idpProtocol === 'saml'
						? {
								entity_id: idpIssuer.trim(),
								sso_url: samlSsoUrl.trim(),
								binding: samlBinding,
								allow_idp_initiated: samlAllowIdpInitiated
							}
						: idpProtocol === 'ldap'
							? {
									host: ldapHost.trim(),
									port: Number(ldapPort) || (ldapTlsMode === 'ldaps' ? 636 : 389),
									tls_mode: ldapTlsMode,
									ca_cert_pem: ldapCaCertPem.trim(),
									base_dn: ldapBaseDn.trim(),
									bind_dn: ldapBindDn.trim(),
									user_filter: ldapUserFilter.trim(),
									user_dn_template: ldapUserDnTemplate.trim(),
									group_base_dn: ldapGroupBaseDn.trim(),
									group_filter: ldapGroupFilter.trim(),
									group_name_attr: ldapGroupNameAttr.trim() || 'cn',
									allow_insecure_plain: ldapAllowPlain
								}
							: idpProtocol === 'wsfed'
								? {
										issuer_uri: idpIssuer.trim(),
										signin_url: wsfedSigninUrl.trim(),
										realm: wsfedRealm.trim(),
										allow_unsolicited: wsfedAllowUnsolicited
									}
								: idpProtocol === 'jwt'
									? {
											login_url: jwtLoginUrl.trim(),
											jwks_uri: jwtJwksUri.trim(),
											audience: jwtAudience.trim(),
											token_param: jwtTokenParam.trim() || 'token',
											allowed_algs: parseCsvList(jwtAllowedAlgs),
											require_jti: jwtRequireJti
										}
									: idpProtocol === 'github' || idpProtocol === 'x' || idpProtocol === 'oauth2'
										? {
												authorization_endpoint: oauth2AuthEndpoint.trim(),
												token_endpoint: oauth2TokenEndpoint.trim(),
												userinfo_endpoint: oauth2UserinfoEndpoint.trim(),
												emails_endpoint: oauth2EmailsEndpoint.trim() || null,
												scopes: parseCsvList(oauth2Scopes),
												use_pkce: true,
												token_auth_method: oauth2TokenAuthMethod
											}
										: {};

			if (editingIdp) {
				await updateOrgIdp(editingIdp.id, {
					name: idpName.trim(),
					issuer_url: idpIssuer.trim(),
					client_id: idpClientId.trim(),
					...(idpClientSecret.trim() ? { client_secret: idpClientSecret.trim() } : {}),
					...(idpMetadataXml.trim() ? { metadata_xml: idpMetadataXml.trim() } : {}),
					...(idpCertPem.trim() ? { idp_cert_pem: idpCertPem.trim() } : {}),
					jit_provisioning: idpJitProvisioning,
					default_role: idpDefaultRole.trim() || 'member',
					enabled: idpEnabled,
					attribute_mapping,
					protocol_config
				});
				notice = 'Identity provider updated.';
			} else {
				await createOrgIdp({
					name: idpName.trim(),
					protocol: idpProtocol,
					issuer_url: idpIssuer.trim(),
					client_id: idpClientId.trim(),
					client_secret: idpClientSecret.trim(),
					metadata_xml: idpMetadataXml.trim(),
					jit_provisioning: idpJitProvisioning,
					default_role: idpDefaultRole.trim() || 'member',
					group_claim: 'groups',
					enabled: idpEnabled,
					attribute_mapping,
					protocol_config,
					...(idpCertPem.trim() ? { idp_cert_pem: idpCertPem.trim() } : {})
				});
				notice = 'Upstream IdP registered.';
			}
			idpDrawerOpen = false;
			await loadAll();
		} catch (err) {
			drawerError = err instanceof Error ? err.message : 'Failed to save IdP';
		} finally {
			busy = false;
		}
	}

	async function handleTestIdp(id: string) {
		error = null;
		try {
			const res = await testOrgIdp(id);
			notice = res.ok
				? 'IdP validation checks passed.'
				: `IdP check failed: ${JSON.stringify(res.checks)}`;
		} catch (err) {
			error = err instanceof Error ? err.message : 'IdP validation failed';
		}
	}

	async function handleDeleteIdp(id: string) {
		if (confirmDeleteIdpId !== id) {
			confirmDeleteIdpId = id;
			return;
		}
		confirmDeleteIdpId = null;
		busy = true;
		error = null;
		try {
			await deleteOrgIdp(id);
			notice = 'Identity provider removed.';
			await loadAll();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to remove identity provider';
		} finally {
			busy = false;
		}
	}

	async function handleGenerateCert(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		drawerError = null;
		try {
			await generateSamlCert({
				name: certName.trim(),
				algorithm: certAlg,
				validity_days: certValidityDays,
				common_name: certCommonName.trim() || undefined,
				activate: certActivate
			});
			certGenDrawerOpen = false;
			certName = '';
			certCommonName = '';
			notice = 'Generated new X.509 SAML signing certificate.';
			await loadAll();
		} catch (err) {
			drawerError = err instanceof Error ? err.message : 'Failed to generate certificate';
		} finally {
			busy = false;
		}
	}

	async function handleImportCert(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		drawerError = null;
		try {
			await importSamlCert({
				name: importName.trim(),
				cert_pem: importCertPem,
				private_key_pem: importPrivKeyPem,
				activate: importActivate
			});
			certImportDrawerOpen = false;
			importName = '';
			importCertPem = '';
			importPrivKeyPem = '';
			notice = 'Imported X.509 certificate and verified private key match.';
			await loadAll();
		} catch (err) {
			drawerError = err instanceof Error ? err.message : 'Failed to import certificate';
		} finally {
			busy = false;
		}
	}

	async function handleActivateCert(id: string) {
		busy = true;
		error = null;
		try {
			await activateSamlCert(id);
			notice = 'Active SAML signing certificate rotated.';
			await loadAll();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to activate certificate';
		} finally {
			busy = false;
		}
	}

	async function handleDeleteCert(id: string) {
		if (confirmDeleteCertId !== id) {
			confirmDeleteCertId = id;
			return;
		}
		confirmDeleteCertId = null;
		busy = true;
		error = null;
		try {
			await deleteSamlCert(id);
			notice = 'SAML certificate removed.';
			await loadAll();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to delete certificate';
		} finally {
			busy = false;
		}
	}

	async function handleAddSamlSp(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		drawerError = null;
		try {
			await createSamlSp({
				name: spName.trim(),
				audience: spAudience.trim(),
				acs_url: spAcsUrl.trim(),
				name_id_format: spNameIdFormat.trim()
			});
			samlSpDrawerOpen = false;
			spName = '';
			spAudience = '';
			spAcsUrl = '';
			notice = 'SAML Service Provider registered.';
			await loadAll();
		} catch (err) {
			drawerError = err instanceof Error ? err.message : 'Failed to register SAML SP';
		} finally {
			busy = false;
		}
	}

	async function handleDeleteSamlSp(id: string) {
		if (confirmDeleteSpId !== id) {
			confirmDeleteSpId = id;
			return;
		}
		confirmDeleteSpId = null;
		busy = true;
		error = null;
		try {
			await deleteSamlSp(id);
			notice = 'SAML Service Provider removed.';
			await loadAll();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to delete SAML SP';
		} finally {
			busy = false;
		}
	}

	async function handleMintScimToken(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = null;
		try {
			const res = await createScimToken(scimTokenName.trim() || 'SCIM Sync');
			issuedScimToken = res.token;
			scimTokenName = '';
		} catch (err) {
			error = err instanceof Error ? err.message : 'Could not mint SCIM token';
		} finally {
			busy = false;
		}
	}

	async function copyText(text: string, label: string) {
		await navigator.clipboard?.writeText(text).catch(() => {});
		notice = `${label} copied to clipboard.`;
	}
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-foreground">Organization &amp; SSO</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Configure domain policies, upstream OIDC / Azure AD / SAML 2.0 providers, X.509 signing
				certs, and SCIM tokens.
			</p>
		</div>
		{#if tab === 'policy'}
			<Button
				onclick={() => {
					drawerError = null;
					domainDrawerOpen = true;
				}}
			>
				<Plus class="size-4" />
				Add Domain
			</Button>
		{:else if tab === 'idps'}
			<Button onclick={openCreateIdpDrawer}>
				<Plus class="size-4" />
				Add Identity Provider
			</Button>
		{:else if tab === 'saml' && samlEnabled}
			<div class="flex flex-wrap gap-2">
				<Button
					variant="outline"
					onclick={() => {
						drawerError = null;
						certImportDrawerOpen = true;
					}}
				>
					<Upload class="size-4" />
					Import PEM
				</Button>
				<Button
					onclick={() => {
						drawerError = null;
						certGenDrawerOpen = true;
					}}
				>
					<ShieldCheck class="size-4" />
					Generate Certificate
				</Button>
			</div>
		{/if}
	</div>

	{#if error}
		<Alert variant="destructive">
			<AlertDescription>{error}</AlertDescription>
		</Alert>
	{/if}
	{#if notice}
		<Alert variant="success" role="status">
			<AlertDescription>{notice}</AlertDescription>
		</Alert>
	{/if}

	<Tabs value={tab} onValueChange={switchTab}>
		<TabsList>
			<TabsTrigger value="policy">Policy &amp; Domains</TabsTrigger>
			<TabsTrigger value="idps">Identity Providers</TabsTrigger>
			{#if samlEnabled}
				<TabsTrigger value="saml">SAML IdP &amp; Certs</TabsTrigger>
			{/if}
			<TabsTrigger value="scim">SCIM Tokens</TabsTrigger>
		</TabsList>
	</Tabs>

	{#if loading}
		<Card>
			<CardContent class="py-8">
				<div role="status" aria-busy="true" class="text-sm text-muted-foreground">
					Loading organization configuration...
				</div>
			</CardContent>
		</Card>
	{:else if tab === 'policy'}
		<Card>
			<CardHeader>
				<CardTitle>Email &amp; Session Policy</CardTitle>
			</CardHeader>
			<CardContent>
				<form onsubmit={savePolicy} class="grid gap-4 md:grid-cols-2">
					<div class="space-y-1.5">
						<Label for="email-policy">Allowed Email Accounts</Label>
						<NativeSelect id="email-policy" bind:value={policy.email_policy}>
							<option value="allow_public">Allow Public Accounts</option>
							<option value="business_domains_only">Business Domains Only</option>
							<option value="verified_domains_only">Verified Company Domains Only</option>
						</NativeSelect>
					</div>
					<div class="flex flex-wrap items-center gap-5 pt-5 text-xs">
						<div class="flex items-center gap-2">
							<Checkbox id="session-sliding" bind:checked={policy.session_sliding} />
							<Label for="session-sliding" class="cursor-pointer font-normal">
								Sliding session expiry
							</Label>
						</div>
						<div class="flex items-center gap-2">
							<Checkbox id="break-glass" bind:checked={policy.break_glass_enabled} />
							<Label for="break-glass" class="cursor-pointer font-normal">
								Allow break-glass password login
							</Label>
						</div>
					</div>
					<div class="space-y-1.5">
						<Label for="idle-secs">Idle Timeout (seconds)</Label>
						<Input id="idle-secs" type="number" min={60} bind:value={policy.session_idle_secs} />
					</div>
					<div class="space-y-1.5">
						<Label for="abs-secs">Max Lifetime (seconds)</Label>
						<Input id="abs-secs" type="number" min={60} bind:value={policy.session_absolute_secs} />
					</div>
					<div class="flex justify-end md:col-span-2">
						<Button type="submit" disabled={busy}>Save Policy</Button>
					</div>
				</form>
			</CardContent>
		</Card>

		<Card>
			<CardHeader>
				<CardTitle>Profile, Alias &amp; Lifecycle Policy</CardTitle>
				<CardDescription>
					Configure required user attributes, pseudonym sign-in, Gravatar, and inactivity
					auto-disablement.
				</CardDescription>
			</CardHeader>
			<CardContent>
				<form onsubmit={saveProfilePolicy} class="grid gap-4 md:grid-cols-2">
					<div class="flex flex-wrap gap-4 text-xs md:col-span-2">
						<div class="flex items-center gap-2">
							<Checkbox id="pp-req-name" bind:checked={profilePolicy.require_name} />
							<Label for="pp-req-name" class="cursor-pointer font-normal">
								Require first &amp; last name
							</Label>
						</div>
						<div class="flex items-center gap-2">
							<Checkbox id="pp-req-dob" bind:checked={profilePolicy.require_dob} />
							<Label for="pp-req-dob" class="cursor-pointer font-normal">
								Require date of birth
							</Label>
						</div>
						<div class="flex items-center gap-2">
							<Checkbox id="pp-req-phone" bind:checked={profilePolicy.require_phone} />
							<Label for="pp-req-phone" class="cursor-pointer font-normal">Require phone</Label>
						</div>
						<div class="flex items-center gap-2">
							<Checkbox id="pp-req-addr" bind:checked={profilePolicy.require_address} />
							<Label for="pp-req-addr" class="cursor-pointer font-normal">Require address</Label>
						</div>
						<div class="flex items-center gap-2">
							<Checkbox id="pp-req-country" bind:checked={profilePolicy.require_country} />
							<Label for="pp-req-country" class="cursor-pointer font-normal">Require country</Label>
						</div>
						<div class="flex items-center gap-2">
							<Checkbox id="pp-req-pseudo" bind:checked={profilePolicy.require_pseudonym} />
							<Label for="pp-req-pseudo" class="cursor-pointer font-normal">
								Require pseudonym
							</Label>
						</div>
						<div class="flex items-center gap-2">
							<Checkbox id="pp-allow-pseudo" bind:checked={profilePolicy.allow_pseudonym_login} />
							<Label for="pp-allow-pseudo" class="cursor-pointer font-normal">
								Allow pseudonym login
							</Label>
						</div>
						<div class="flex items-center gap-2">
							<Checkbox id="pp-allow-grav" bind:checked={profilePolicy.allow_gravatar} />
							<Label for="pp-allow-grav" class="cursor-pointer font-normal">Allow Gravatar</Label>
						</div>
					</div>
					<div class="space-y-1.5">
						<Label for="pp-inactivity">Inactivity Disablement (days, 0 = off)</Label>
						<Input
							id="pp-inactivity"
							type="number"
							min={0}
							max={3650}
							bind:value={profilePolicy.inactivity_disable_days}
						/>
					</div>
					<div class="space-y-1.5">
						<Label for="pp-del-mode">Default Admin Delete Mode</Label>
						<NativeSelect id="pp-del-mode" bind:value={profilePolicy.default_delete_mode}>
							<option value="soft">Soft delete (reversible + forensic hashes)</option>
							<option value="hard">Hard delete (GDPR forget + forensic hashes)</option>
						</NativeSelect>
					</div>
					<div class="flex justify-end md:col-span-2">
						<Button type="submit" disabled={busy}>Save Profile Policy</Button>
					</div>
				</form>
			</CardContent>
		</Card>

		<Card>
			<CardHeader>
				<CardTitle>Verified Domains ({domains.length})</CardTitle>
			</CardHeader>
			<CardContent>
				{#if domains.length === 0}
					<p class="text-sm text-muted-foreground">No domains added yet.</p>
				{:else}
					<div class="hidden md:block">
						<Table>
							<TableHeader>
								<TableRow>
									<TableHead>Domain</TableHead>
									<TableHead>TXT Record</TableHead>
									<TableHead>Status</TableHead>
									<TableHead class="text-right">Action</TableHead>
								</TableRow>
							</TableHeader>
							<TableBody>
								{#each domains as d (d.id)}
									<TableRow>
										<TableCell class="font-medium text-foreground">{d.domain}</TableCell>
										<TableCell class="font-mono text-xs break-all text-muted-foreground">
											{d.txt_record_name} = {d.verification_token}
										</TableCell>
										<TableCell>
											<Badge variant={d.verified ? 'success' : 'warning'}>
												{d.verified ? 'Verified' : 'Pending'}
											</Badge>
										</TableCell>
										<TableCell class="text-right">
											{#if !d.verified}
												<Button
													variant="outline"
													size="sm"
													disabled={busy}
													onclick={() => handleVerifyDomain(d)}
												>
													Verify DNS
												</Button>
											{/if}
										</TableCell>
									</TableRow>
								{/each}
							</TableBody>
						</Table>
					</div>

					<div class="divide-y divide-border md:hidden">
						{#each domains as d (d.id)}
							<div class="space-y-2 py-3">
								<div class="flex items-center justify-between gap-2">
									<span class="font-medium break-all text-foreground">{d.domain}</span>
									<Badge variant={d.verified ? 'success' : 'warning'} class="shrink-0">
										{d.verified ? 'Verified' : 'Pending'}
									</Badge>
								</div>
								<div class="font-mono text-xs break-all text-muted-foreground">
									{d.txt_record_name} = {d.verification_token}
								</div>
								{#if !d.verified}
									<Button
										variant="outline"
										size="sm"
										disabled={busy}
										onclick={() => handleVerifyDomain(d)}
									>
										Verify DNS
									</Button>
								{/if}
							</div>
						{/each}
					</div>
				{/if}
			</CardContent>
		</Card>
	{:else if tab === 'idps'}
		<Card>
			<CardHeader>
				<CardTitle>Upstream Identity Providers ({idps.length})</CardTitle>
			</CardHeader>
			<CardContent>
				{#if idps.length === 0}
					<p class="text-sm text-muted-foreground">No identity providers configured.</p>
				{:else}
					<div class="hidden md:block">
						<Table>
							<TableHeader>
								<TableRow>
									<TableHead>Provider</TableHead>
									<TableHead>Protocol</TableHead>
									<TableHead>Issuer / EntityID</TableHead>
									<TableHead>Status</TableHead>
									<TableHead class="text-right">Actions</TableHead>
								</TableRow>
							</TableHeader>
							<TableBody>
								{#each idps as idp (idp.id)}
									<TableRow>
										<TableCell class="font-medium text-foreground">{idp.name}</TableCell>
										<TableCell>
											<Badge variant="outline">{formatProtocolLabel(idp.protocol)}</Badge>
										</TableCell>
										<TableCell class="max-w-xs truncate text-xs text-muted-foreground">
											{idp.issuer_url}
										</TableCell>
										<TableCell>
											<Badge variant={idp.enabled ? 'success' : 'secondary'}>
												{idp.enabled ? 'Enabled' : 'Disabled'}
											</Badge>
										</TableCell>
										<TableCell class="space-x-2 text-right">
											<Button variant="outline" size="sm" onclick={() => openEditIdpDrawer(idp)}>
												Edit
											</Button>
											<Button variant="outline" size="sm" onclick={() => handleTestIdp(idp.id)}>
												Test
											</Button>
											<Button
												variant="destructive"
												size="sm"
												onclick={() => handleDeleteIdp(idp.id)}
											>
												{confirmDeleteIdpId === idp.id ? 'Confirm Delete' : 'Delete'}
											</Button>
										</TableCell>
									</TableRow>
								{/each}
							</TableBody>
						</Table>
					</div>

					<div class="divide-y divide-border md:hidden">
						{#each idps as idp (idp.id)}
							<div class="space-y-2 py-3">
								<div class="font-medium text-foreground">
									{idp.name} ({formatProtocolLabel(idp.protocol)})
								</div>
								<div class="text-xs break-all text-muted-foreground">{idp.issuer_url}</div>
								<div class="flex flex-wrap gap-2">
									<Button variant="outline" size="sm" onclick={() => openEditIdpDrawer(idp)}>
										Edit
									</Button>
									<Button variant="outline" size="sm" onclick={() => handleTestIdp(idp.id)}>
										Test
									</Button>
									<Button variant="destructive" size="sm" onclick={() => handleDeleteIdp(idp.id)}>
										{confirmDeleteIdpId === idp.id ? 'Confirm Delete' : 'Delete'}
									</Button>
								</div>
							</div>
						{/each}
					</div>
				{/if}
			</CardContent>
		</Card>
	{:else if tab === 'saml'}
		<Card>
			<CardHeader>
				<CardTitle>SAML 2.0 Signing Certificates</CardTitle>
				<CardDescription>
					X.509 certificates advertised in
					<a
						href={apiUrl('/saml/metadata')}
						target="_blank"
						rel="noopener noreferrer"
						class="text-[var(--vael-accent-text)] underline"
					>
						/saml/metadata
					</a>
					.
				</CardDescription>
			</CardHeader>
			<CardContent>
				<Table>
					<TableHeader>
						<TableRow>
							<TableHead>Label</TableHead>
							<TableHead>Algorithm</TableHead>
							<TableHead>SHA-256 Fingerprint</TableHead>
							<TableHead>Expires</TableHead>
							<TableHead>Status</TableHead>
							<TableHead class="text-right">Actions</TableHead>
						</TableRow>
					</TableHeader>
					<TableBody>
						{#each samlCerts as c (c.id)}
							<TableRow>
								<TableCell class="font-medium text-foreground">{c.name}</TableCell>
								<TableCell class="font-mono text-xs text-muted-foreground">{c.algorithm}</TableCell>
								<TableCell
									class="font-mono text-xs text-muted-foreground"
									title={c.fingerprint_sha256}
								>
									{c.fingerprint_sha256.slice(0, 16)}...
								</TableCell>
								<TableCell class="text-xs text-muted-foreground">
									{c.not_after.slice(0, 10)}
								</TableCell>
								<TableCell>
									<Badge variant={c.is_active ? 'success' : 'secondary'}>
										{c.is_active ? 'Active' : 'Standby'}
									</Badge>
								</TableCell>
								<TableCell class="space-x-2 text-right">
									{#if !c.is_active}
										<Button
											variant="outline"
											size="sm"
											disabled={busy}
											onclick={() => handleActivateCert(c.id)}
										>
											Activate
										</Button>
									{/if}
									<Button
										variant="outline"
										size="sm"
										disabled={busy}
										onclick={() => copyText(c.cert_pem, 'Certificate PEM')}
									>
										<Copy class="size-3.5" />
										Copy PEM
									</Button>
									<Button
										variant="destructive"
										size="sm"
										disabled={busy}
										onclick={() => handleDeleteCert(c.id)}
									>
										{confirmDeleteCertId === c.id ? 'Confirm Delete' : 'Delete'}
									</Button>
								</TableCell>
							</TableRow>
						{/each}
						{#if defaultSamlCert}
							<TableRow>
								<TableCell class="font-medium text-foreground">{defaultSamlCert.name}</TableCell>
								<TableCell class="font-mono text-xs text-muted-foreground">
									{defaultSamlCert.algorithm}
								</TableCell>
								<TableCell
									class="font-mono text-xs text-muted-foreground"
									title={defaultSamlCert.fingerprint_sha256}
								>
									{defaultSamlCert.fingerprint_sha256.slice(0, 16)}...
								</TableCell>
								<TableCell class="text-xs text-muted-foreground">
									{defaultSamlCert.not_after.slice(0, 10)}
								</TableCell>
								<TableCell>
									<Badge variant={defaultSamlCert.is_active ? 'success' : 'secondary'}>
										{defaultSamlCert.is_active ? 'Active Fallback' : 'Standby'}
									</Badge>
								</TableCell>
								<TableCell class="text-right">
									<Button
										variant="outline"
										size="sm"
										onclick={() =>
											defaultSamlCert && copyText(defaultSamlCert.cert_pem, 'Default PEM')}
									>
										<Copy class="size-3.5" />
										Copy PEM
									</Button>
								</TableCell>
							</TableRow>
						{/if}
					</TableBody>
				</Table>
			</CardContent>
		</Card>

		<Card>
			<CardHeader class="flex flex-row flex-wrap items-center justify-between gap-2">
				<CardTitle>Registered SAML Service Providers ({samlSps.length})</CardTitle>
				<Button
					variant="outline"
					size="sm"
					onclick={() => {
						drawerError = null;
						samlSpDrawerOpen = true;
					}}
				>
					<Plus class="size-3.5" />
					Add Service Provider
				</Button>
			</CardHeader>
			<CardContent>
				{#if samlSps.length === 0}
					<p class="text-sm text-muted-foreground">
						No downstream SAML Service Providers registered yet.
					</p>
				{:else}
					<Table>
						<TableHeader>
							<TableRow>
								<TableHead>Name</TableHead>
								<TableHead>Audience (EntityID)</TableHead>
								<TableHead>ACS URL</TableHead>
								<TableHead class="text-right">Action</TableHead>
							</TableRow>
						</TableHeader>
						<TableBody>
							{#each samlSps as sp (sp.id)}
								<TableRow>
									<TableCell class="font-medium text-foreground">
										{sp.name || sp.audience}
									</TableCell>
									<TableCell class="font-mono text-xs break-all text-muted-foreground">
										{sp.audience}
									</TableCell>
									<TableCell class="text-xs break-all text-muted-foreground">
										{sp.acs_url}
									</TableCell>
									<TableCell class="text-right">
										<Button
											variant="destructive"
											size="sm"
											onclick={() => handleDeleteSamlSp(sp.id)}
										>
											{confirmDeleteSpId === sp.id ? 'Confirm Delete' : 'Delete'}
										</Button>
									</TableCell>
								</TableRow>
							{/each}
						</TableBody>
					</Table>
				{/if}
			</CardContent>
		</Card>
	{:else}
		<Card class="max-w-xl">
			<CardHeader>
				<CardTitle>Mint SCIM 2.0 Bearer Token</CardTitle>
				<CardDescription>
					Used by external directories syncing into SCIM 2.0 User and Group endpoints.
				</CardDescription>
			</CardHeader>
			<CardContent class="space-y-4">
				{#if issuedScimToken}
					<Alert variant="success">
						<AlertTitle>Copy Now — Shown Once</AlertTitle>
						<AlertDescription class="space-y-2 pt-1">
							<div class="flex flex-wrap gap-2">
								<Button
									variant="outline"
									size="sm"
									onclick={() => issuedScimToken && copyText(issuedScimToken, 'SCIM token')}
								>
									<Copy class="size-3.5" />
									Copy
								</Button>
								<Button variant="outline" size="sm" onclick={() => (issuedScimToken = null)}>
									Dismiss
								</Button>
							</div>
							<code
								class="block rounded border border-border bg-muted p-2.5 font-mono text-xs break-all text-foreground"
							>
								{issuedScimToken}
							</code>
						</AlertDescription>
					</Alert>
				{/if}
				<form onsubmit={handleMintScimToken} class="space-y-3">
					<div class="space-y-1.5">
						<Label for="scim-token-name">Token Name</Label>
						<div class="flex gap-3">
							<Input
								id="scim-token-name"
								type="text"
								required
								bind:value={scimTokenName}
								placeholder="e.g. Okta Directory Sync"
							/>
							<Button type="submit" disabled={busy} class="shrink-0">
								<KeyRound class="size-4" />
								Mint Token
							</Button>
						</div>
					</div>
				</form>
			</CardContent>
		</Card>
	{/if}
</div>

<SlideDrawer
	open={domainDrawerOpen}
	title="Add Domain"
	subtitle="Register a corporate domain for Home Realm Discovery"
	error={drawerError}
	onClose={() => (domainDrawerOpen = false)}
>
	<form onsubmit={handleAddDomain} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="org-domain-input">Domain Name</Label>
			<Input
				id="org-domain-input"
				type="text"
				required
				bind:value={newDomain}
				placeholder="e.g. example.com"
			/>
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button type="button" variant="outline" onclick={() => (domainDrawerOpen = false)}>
				Cancel
			</Button>
			<Button type="submit" disabled={busy}>Add Domain</Button>
		</div>
	</form>
</SlideDrawer>

<SlideDrawer
	open={idpDrawerOpen}
	title={editingIdp ? 'Edit Identity Provider' : 'Add Upstream Identity Provider'}
	subtitle="Configure OIDC, Azure AD / Entra ID, SAML 2.0, LDAP/LDAPS, WS-Federation, OAuth 2.0, or Federated JWT"
	error={drawerError}
	onClose={() => (idpDrawerOpen = false)}
>
	<form onsubmit={handleSaveIdp} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="idp-name">Provider Name</Label>
			<Input id="idp-name" required bind:value={idpName} placeholder="e.g. Corporate SSO" />
		</div>
		<div class="space-y-1.5">
			<Label for="idp-proto">Protocol</Label>
			<NativeSelect
				id="idp-proto"
				bind:value={idpProtocol}
				disabled={Boolean(editingIdp)}
				onchange={() => {
					if (!editingIdp) applyProtocolPreset(idpProtocol);
				}}
			>
				<option value="oidc">OIDC</option>
				<option value="azure_ad">Azure AD / Microsoft Entra ID</option>
				<option value="saml">SAML 2.0 (SAMLP)</option>
				<option value="ldap">LDAP / LDAPS Directory</option>
				<option value="wsfed">WS-Federation (ADFS / Passive)</option>
				<option value="jwt">Federated JWT (Signed Token)</option>
				<option value="github">GitHub (OAuth 2.0)</option>
				<option value="x">X / Twitter (OAuth 2.0)</option>
				<option value="oauth2">Generic OAuth 2.0</option>
			</NativeSelect>
		</div>

		{#if idpProtocol === 'azure_ad'}
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="az-tid">Entra Tenant ID</Label>
					<Input id="az-tid" bind:value={azureTenantId} placeholder="common or tenant GUID" />
				</div>
				<div class="space-y-1.5">
					<Label for="az-cloud">Azure Cloud</Label>
					<NativeSelect id="az-cloud" bind:value={azureCloud}>
						<option value="global">Global (login.microsoftonline.com)</option>
						<option value="usgov">US Gov (login.microsoftonline.us)</option>
						<option value="china">China (login.chinacloudapi.cn)</option>
					</NativeSelect>
				</div>
			</div>
			<div class="space-y-1.5">
				<Label for="az-allowed">Allowed Tenant IDs (optional, comma-separated)</Label>
				<Input
					id="az-allowed"
					bind:value={azureAllowedTenants}
					placeholder="Leave blank for any matching issuer tenant"
				/>
			</div>
			<div class="space-y-1.5">
				<Label for="idp-issuer">Issuer URL Override (optional)</Label>
				<Input
					id="idp-issuer"
					bind:value={idpIssuer}
					placeholder="Auto-filled from Tenant ID & Cloud"
				/>
			</div>
			<div class="space-y-1.5">
				<Label for="idp-cid">Application (Client) ID</Label>
				<Input id="idp-cid" required bind:value={idpClientId} placeholder="Entra app client ID" />
			</div>
			<div class="space-y-1.5">
				<Label for="idp-secret">
					Client Secret {editingIdp?.has_client_secret ? '(leave blank to keep)' : ''}
				</Label>
				<Input
					id="idp-secret"
					type="password"
					bind:value={idpClientSecret}
					placeholder="Client secret"
				/>
			</div>
		{:else if idpProtocol === 'oidc'}
			<div class="space-y-1.5">
				<Label for="idp-issuer">Issuer URL</Label>
				<Input
					id="idp-issuer"
					required
					bind:value={idpIssuer}
					placeholder="e.g. https://idp.example.com"
				/>
			</div>
			<div class="space-y-1.5">
				<Label for="idp-cid">Client ID</Label>
				<Input id="idp-cid" required bind:value={idpClientId} placeholder="Provider client ID" />
			</div>
			<div class="space-y-1.5">
				<Label for="idp-secret">
					Client Secret {editingIdp?.has_client_secret ? '(leave blank to keep)' : ''}
				</Label>
				<Input
					id="idp-secret"
					type="password"
					bind:value={idpClientSecret}
					placeholder="Optional client secret"
				/>
			</div>
		{:else if idpProtocol === 'saml'}
			{#if editingIdp?.sp_metadata_url && editingIdp?.acs_url}
				<div class="space-y-1 rounded-lg border border-border bg-muted p-3 text-xs">
					<div class="font-medium text-foreground">Vaelspire Service Provider URLs</div>
					<div class="break-all text-muted-foreground">
						SP EntityID / Metadata: <code class="text-foreground">
							{editingIdp.sp_metadata_url}
						</code>
					</div>
					<div class="break-all text-muted-foreground">
						ACS URL (POST): <code class="text-foreground">{editingIdp.acs_url}</code>
					</div>
				</div>
			{/if}
			<div class="space-y-1.5">
				<Label for="idp-xml">
					IdP Metadata XML {editingIdp?.has_metadata_xml
						? '(optional update)'
						: '(auto-extracts EntityID, SSO URL & Cert)'}
				</Label>
				<Textarea
					id="idp-xml"
					rows={3}
					bind:value={idpMetadataXml}
					placeholder="Paste IdP SAML EntityDescriptor XML"
				/>
			</div>
			<div class="space-y-1.5">
				<Label for="idp-issuer">IdP EntityID / Issuer</Label>
				<Input
					id="idp-issuer"
					bind:value={idpIssuer}
					placeholder="https://idp.partner.example/saml"
				/>
			</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="saml-sso-url">IdP SSO URL</Label>
					<Input
						id="saml-sso-url"
						bind:value={samlSsoUrl}
						placeholder="https://idp.partner.example/sso"
					/>
				</div>
				<div class="space-y-1.5">
					<Label for="saml-binding">AuthnRequest Binding</Label>
					<NativeSelect id="saml-binding" bind:value={samlBinding}>
						<option value="redirect">HTTP-Redirect (DEFLATE)</option>
						<option value="post">HTTP-POST</option>
					</NativeSelect>
				</div>
			</div>
			<div class="space-y-1.5">
				<Label for="saml-cert-pem">
					IdP Signing Certificate PEM {editingIdp?.has_idp_cert ? '(leave blank to keep)' : ''}
				</Label>
				<Textarea
					id="saml-cert-pem"
					rows={3}
					bind:value={idpCertPem}
					placeholder="-----BEGIN CERTIFICATE-----"
					class="font-mono text-xs"
				/>
			</div>
			<div class="flex items-center gap-2">
				<Checkbox id="saml-idp-init" bind:checked={samlAllowIdpInitiated} />
				<Label for="saml-idp-init" class="cursor-pointer text-xs font-normal">
					Allow unsolicited IdP-initiated SAML assertions
				</Label>
			</div>
		{:else if idpProtocol === 'ldap'}
			<div class="grid gap-3 sm:grid-cols-3">
				<div class="space-y-1.5 sm:col-span-2">
					<Label for="ldap-host">Directory Host</Label>
					<Input
						id="ldap-host"
						required
						bind:value={ldapHost}
						placeholder="ldap.company.internal"
					/>
				</div>
				<div class="space-y-1.5">
					<Label for="ldap-port">Port</Label>
					<Input id="ldap-port" type="number" min={1} max={65535} bind:value={ldapPort} />
				</div>
			</div>
			<div class="space-y-1.5">
				<Label for="ldap-tls">Transport Security</Label>
				<NativeSelect
					id="ldap-tls"
					bind:value={ldapTlsMode}
					onchange={() => {
						if (!editingIdp) ldapPort = ldapTlsMode === 'ldaps' ? 636 : 389;
					}}
				>
					<option value="ldaps">LDAPS (TLS on connect, port 636)</option>
					<option value="starttls">LDAP + StartTLS (port 389)</option>
					<option value="none">Plaintext LDAP (testing / VPN only)</option>
				</NativeSelect>
			</div>
			{#if ldapTlsMode === 'none'}
				<div class="flex items-center gap-2">
					<Checkbox id="ldap-allow-plain" bind:checked={ldapAllowPlain} />
					<Label for="ldap-allow-plain" class="cursor-pointer text-xs font-normal text-destructive">
						Explicitly allow plaintext LDAP without TLS
					</Label>
				</div>
			{/if}
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="ldap-base-dn">Base DN</Label>
					<Input id="ldap-base-dn" bind:value={ldapBaseDn} placeholder="dc=acme,dc=com" />
				</div>
				<div class="space-y-1.5">
					<Label for="ldap-dn-tpl">Direct Bind DN Template (optional)</Label>
					<Input
						id="ldap-dn-tpl"
						bind:value={ldapUserDnTemplate}
						placeholder="uid=&#123;username&#125;,ou=users,dc=acme,dc=com"
					/>
				</div>
			</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="ldap-bind-dn">Service Bind DN (for user search)</Label>
					<Input
						id="ldap-bind-dn"
						bind:value={ldapBindDn}
						placeholder="cn=readonly,dc=acme,dc=com"
					/>
				</div>
				<div class="space-y-1.5">
					<Label for="idp-secret">
						Service Bind Password {editingIdp?.has_client_secret ? '(leave blank to keep)' : ''}
					</Label>
					<Input
						id="idp-secret"
						type="password"
						bind:value={idpClientSecret}
						placeholder="Optional bind password"
					/>
				</div>
			</div>
			<div class="space-y-1.5">
				<Label for="ldap-user-filter">User Search Filter</Label>
				<Input id="ldap-user-filter" bind:value={ldapUserFilter} class="font-mono text-xs" />
			</div>
			<div class="grid gap-3 sm:grid-cols-3">
				<div class="space-y-1.5">
					<Label for="ldap-group-base">Group Base DN</Label>
					<Input
						id="ldap-group-base"
						bind:value={ldapGroupBaseDn}
						placeholder="ou=groups,dc=acme,dc=com"
					/>
				</div>
				<div class="space-y-1.5">
					<Label for="ldap-group-filter">Group Filter</Label>
					<Input id="ldap-group-filter" bind:value={ldapGroupFilter} class="font-mono text-xs" />
				</div>
				<div class="space-y-1.5">
					<Label for="ldap-group-attr">Group Name Attr</Label>
					<Input id="ldap-group-attr" bind:value={ldapGroupNameAttr} placeholder="cn" />
				</div>
			</div>
			<div class="space-y-1.5">
				<Label for="ldap-ca-pem">Directory CA Certificate PEM (optional)</Label>
				<Textarea
					id="ldap-ca-pem"
					rows={2}
					bind:value={ldapCaCertPem}
					placeholder="-----BEGIN CERTIFICATE-----"
					class="font-mono text-xs"
				/>
			</div>
		{:else if idpProtocol === 'wsfed'}
			{#if editingIdp?.callback_url}
				<div class="space-y-1 rounded-lg border border-border bg-muted p-3 text-xs">
					<div class="font-medium text-foreground">
						Vaelspire Passive Callback / Default wtrealm
					</div>
					<div class="break-all text-muted-foreground">
						<code class="text-foreground">{editingIdp.callback_url}</code>
					</div>
				</div>
			{/if}
			<div class="space-y-1.5">
				<Label for="idp-xml">
					FederationMetadata.xml {editingIdp?.has_metadata_xml
						? '(optional update)'
						: '(auto-extracts Issuer, Sign-In URL & Cert)'}
				</Label>
				<Textarea
					id="idp-xml"
					rows={3}
					bind:value={idpMetadataXml}
					placeholder="Paste ADFS / WS-Fed FederationMetadata XML"
				/>
			</div>
			<div class="space-y-1.5">
				<Label for="idp-issuer">Expected Issuer URI</Label>
				<Input
					id="idp-issuer"
					bind:value={idpIssuer}
					placeholder="http://adfs.company.com/adfs/services/trust"
				/>
			</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="wsfed-signin">Passive Sign-In URL</Label>
					<Input
						id="wsfed-signin"
						bind:value={wsfedSigninUrl}
						placeholder="https://adfs.company.com/adfs/ls/"
					/>
				</div>
				<div class="space-y-1.5">
					<Label for="wsfed-realm">Relying Party Realm (wtrealm, optional)</Label>
					<Input id="wsfed-realm" bind:value={wsfedRealm} placeholder="Defaults to callback URL" />
				</div>
			</div>
			<div class="space-y-1.5">
				<Label for="wsfed-cert-pem">
					Signing Certificate PEM {editingIdp?.has_idp_cert ? '(leave blank to keep)' : ''}
				</Label>
				<Textarea
					id="wsfed-cert-pem"
					rows={3}
					bind:value={idpCertPem}
					placeholder="-----BEGIN CERTIFICATE-----"
					class="font-mono text-xs"
				/>
			</div>
			<div class="flex items-center gap-2">
				<Checkbox id="wsfed-unsolicited" bind:checked={wsfedAllowUnsolicited} />
				<Label for="wsfed-unsolicited" class="cursor-pointer text-xs font-normal">
					Allow unsolicited IdP-initiated WS-Federation POST tokens
				</Label>
			</div>
		{:else if idpProtocol === 'github' || idpProtocol === 'x' || idpProtocol === 'oauth2'}
			{#if editingIdp?.callback_url}
				<div class="space-y-1 rounded-lg border border-border bg-muted p-3 text-xs">
					<div class="font-medium text-foreground">OAuth 2.0 Redirect URI</div>
					<div class="break-all text-muted-foreground">
						<code class="text-foreground">{editingIdp.callback_url}</code>
					</div>
				</div>
			{/if}
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="idp-cid">Client ID</Label>
					<Input id="idp-cid" required bind:value={idpClientId} placeholder="OAuth App Client ID" />
				</div>
				<div class="space-y-1.5">
					<Label for="idp-secret">
						Client Secret {editingIdp?.has_client_secret ? '(leave blank to keep)' : ''}
					</Label>
					<Input
						id="idp-secret"
						type="password"
						bind:value={idpClientSecret}
						placeholder="Client Secret"
					/>
				</div>
			</div>
			<div class="space-y-1.5">
				<Label for="oa-auth-ep">Authorization Endpoint</Label>
				<Input
					id="oa-auth-ep"
					required
					bind:value={oauth2AuthEndpoint}
					placeholder="https://provider.example/oauth/authorize"
				/>
			</div>
			<div class="space-y-1.5">
				<Label for="oa-tok-ep">Token Endpoint</Label>
				<Input
					id="oa-tok-ep"
					required
					bind:value={oauth2TokenEndpoint}
					placeholder="https://provider.example/oauth/token"
				/>
			</div>
			<div class="space-y-1.5">
				<Label for="oa-ui-ep">UserInfo Endpoint</Label>
				<Input
					id="oa-ui-ep"
					required
					bind:value={oauth2UserinfoEndpoint}
					placeholder="https://api.provider.example/user"
				/>
			</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="oa-scopes">Scopes (comma-separated)</Label>
					<Input id="oa-scopes" bind:value={oauth2Scopes} placeholder="read:user, user:email" />
				</div>
				<div class="space-y-1.5">
					<Label for="oa-auth-method">Token Auth Method</Label>
					<NativeSelect id="oa-auth-method" bind:value={oauth2TokenAuthMethod}>
						<option value="client_secret_post">client_secret_post (GitHub / default)</option>
						<option value="client_secret_basic">client_secret_basic (X / HTTP Basic)</option>
					</NativeSelect>
				</div>
			</div>
			<div class="space-y-1.5">
				<Label for="oa-emails-ep">
					Verified Emails Endpoint (optional, e.g. GitHub /user/emails)
				</Label>
				<Input
					id="oa-emails-ep"
					bind:value={oauth2EmailsEndpoint}
					placeholder="https://api.github.com/user/emails"
				/>
			</div>
		{:else}
			{#if editingIdp?.callback_url}
				<div class="space-y-1 rounded-lg border border-border bg-muted p-3 text-xs">
					<div class="font-medium text-foreground">Federated JWT Endpoints</div>
					<div class="break-all text-muted-foreground">
						Browser Callback: <code class="text-foreground">{editingIdp.callback_url}</code>
					</div>
					<div class="break-all text-muted-foreground">
						Direct API Exchange: <code class="text-foreground">
							POST /auth/sso/{editingIdp.id}/jwt
						</code>
					</div>
				</div>
			{/if}
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="idp-issuer">Expected JWT Issuer (iss)</Label>
					<Input
						id="idp-issuer"
						required
						bind:value={idpIssuer}
						placeholder="https://auth.partner.example"
					/>
				</div>
				<div class="space-y-1.5">
					<Label for="jwt-aud">Expected Audience (aud, optional)</Label>
					<Input id="jwt-aud" bind:value={jwtAudience} placeholder="Defaults to Client ID" />
				</div>
			</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="jwt-login-url">External Login Redirect URL (optional)</Label>
					<Input
						id="jwt-login-url"
						bind:value={jwtLoginUrl}
						placeholder="https://partner.example/login"
					/>
				</div>
				<div class="space-y-1.5">
					<Label for="jwt-jwks-uri">Remote JWKS URI (optional)</Label>
					<Input
						id="jwt-jwks-uri"
						bind:value={jwtJwksUri}
						placeholder="https://partner.example/.well-known/jwks.json"
					/>
				</div>
			</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="jwt-param">Callback Token Parameter</Label>
					<Input id="jwt-param" bind:value={jwtTokenParam} placeholder="token" />
				</div>
				<div class="space-y-1.5">
					<Label for="jwt-algs">Allowed Algorithms</Label>
					<Input id="jwt-algs" bind:value={jwtAllowedAlgs} placeholder="RS256, ES384, EdDSA" />
				</div>
			</div>
			<div class="space-y-1.5">
				<Label for="jwt-cert-pem">
					Pinned Public Key / X.509 Cert PEM {editingIdp?.has_idp_cert
						? '(leave blank to keep)'
						: ''}
				</Label>
				<Textarea
					id="jwt-cert-pem"
					rows={3}
					bind:value={idpCertPem}
					placeholder="-----BEGIN CERTIFICATE----- or -----BEGIN PUBLIC KEY-----"
					class="font-mono text-xs"
				/>
			</div>
			<div class="space-y-1.5">
				<Label for="idp-secret">
					HMAC Shared Secret (only if HS256/384/512 allowed) {editingIdp?.has_client_secret
						? '(leave blank to keep)'
						: ''}
				</Label>
				<Input
					id="idp-secret"
					type="password"
					bind:value={idpClientSecret}
					placeholder="Optional HMAC secret"
				/>
			</div>
			<div class="flex items-center gap-2">
				<Checkbox id="jwt-require-jti" bind:checked={jwtRequireJti} />
				<Label for="jwt-require-jti" class="cursor-pointer text-xs font-normal">
					Require unique <code class="text-[var(--vael-accent-text)]">jti</code> replay-protection claim
					on every JWT
				</Label>
			</div>
		{/if}

		<div class="grid gap-3 sm:grid-cols-2">
			<div class="space-y-1.5">
				<Label for="idp-default-role">Default JIT Role</Label>
				<Input id="idp-default-role" bind:value={idpDefaultRole} placeholder="member" />
			</div>
			<div class="flex flex-col justify-end gap-2.5 pb-1 text-xs">
				<div class="flex items-center gap-2">
					<Checkbox id="idp-jit" bind:checked={idpJitProvisioning} />
					<Label for="idp-jit" class="cursor-pointer font-normal">
						Auto-provision (JIT) new users
					</Label>
				</div>
				<div class="flex items-center gap-2">
					<Checkbox id="idp-enabled" bind:checked={idpEnabled} />
					<Label for="idp-enabled" class="cursor-pointer font-normal">
						Enable provider immediately
					</Label>
				</div>
			</div>
		</div>

		<details class="space-y-3 rounded-lg border border-border bg-muted p-3">
			<summary class="cursor-pointer text-xs font-semibold text-foreground">
				Attribute &amp; Claim Mapping
			</summary>
			<div class="grid gap-3 pt-2">
				<div class="space-y-1.5">
					<Label for="map-email">Email Claims (comma-separated fallback order)</Label>
					<Input id="map-email" bind:value={mapEmail} class="text-xs" />
				</div>
				<div class="grid gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<Label for="map-ext-id">External ID Claims</Label>
						<Input id="map-ext-id" bind:value={mapExternalId} class="text-xs" />
					</div>
					<div class="space-y-1.5">
						<Label for="map-disp">Display Name Claims</Label>
						<Input id="map-disp" bind:value={mapDisplayName} class="text-xs" />
					</div>
				</div>
				<div class="grid gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<Label for="map-groups">Group Claims</Label>
						<Input id="map-groups" bind:value={mapGroups} class="text-xs" />
					</div>
					<div class="space-y-1.5">
						<Label for="map-roles">Role Claims</Label>
						<Input id="map-roles" bind:value={mapRoles} class="text-xs" />
					</div>
				</div>
				<div class="space-y-1.5">
					<Label for="map-group-roles">
						Group -> Vaelspire Role Map (one <code>upstream=role</code> per line)
					</Label>
					<Textarea
						id="map-group-roles"
						rows={2}
						bind:value={mapGroupRolesText}
						placeholder="engineering=developer"
						class="font-mono text-xs"
					/>
				</div>
				<div class="space-y-1.5">
					<Label for="map-custom-attrs">
						Custom Attributes (one <code>key=claim</code> per line)
					</Label>
					<Textarea
						id="map-custom-attrs"
						rows={2}
						bind:value={mapCustomAttrsText}
						placeholder="department=extension_dept"
						class="font-mono text-xs"
					/>
				</div>
				<div class="grid gap-2 text-xs sm:grid-cols-2">
					<div class="flex items-center gap-2">
						<Checkbox id="map-trust-verified" bind:checked={mapTrustVerified} />
						<Label for="map-trust-verified" class="cursor-pointer font-normal">
							Trust IdP email verification
						</Label>
					</div>
					<div class="flex items-center gap-2">
						<Checkbox id="map-sync-roles" bind:checked={mapSyncRolesOnLogin} />
						<Label for="map-sync-roles" class="cursor-pointer font-normal">
							Sync mapped roles every login
						</Label>
					</div>
					{#if idpProtocol === 'saml' || idpProtocol === 'wsfed'}
						<div class="flex items-center gap-2 sm:col-span-2">
							<Checkbox id="map-nameid-fallback" bind:checked={mapNameIdFallback} />
							<Label for="map-nameid-fallback" class="cursor-pointer font-normal">
								Use SAML NameID as email fallback
							</Label>
						</div>
					{/if}
				</div>
			</div>
		</details>

		<div class="flex justify-end gap-2 pt-2">
			<Button type="button" variant="outline" onclick={() => (idpDrawerOpen = false)}>
				Cancel
			</Button>
			<Button type="submit" disabled={busy}>{editingIdp ? 'Save Changes' : 'Register IdP'}</Button>
		</div>
	</form>
</SlideDrawer>

<SlideDrawer
	open={certGenDrawerOpen}
	title="Generate SAML Signing Certificate"
	subtitle="Create a new tenant X.509 certificate for outbound SAML assertions"
	error={drawerError}
	onClose={() => (certGenDrawerOpen = false)}
>
	<form onsubmit={handleGenerateCert} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="cert-name">Certificate Label</Label>
			<Input id="cert-name" required bind:value={certName} placeholder="e.g. Primary SAML 2026" />
		</div>
		<div class="grid gap-3 sm:grid-cols-2">
			<div class="space-y-1.5">
				<Label for="cert-alg">Algorithm</Label>
				<NativeSelect id="cert-alg" bind:value={certAlg}>
					<option value="ecdsa-p384">ECDSA P-384 (SHA-384)</option>
					<option value="ecdsa-p256">ECDSA P-256 (SHA-256)</option>
					<option value="ed25519">Ed25519</option>
				</NativeSelect>
			</div>
			<div class="space-y-1.5">
				<Label for="cert-days">Validity (Days)</Label>
				<Input id="cert-days" type="number" min={1} max={3650} bind:value={certValidityDays} />
			</div>
		</div>
		<div class="space-y-1.5">
			<Label for="cert-cn">Common Name (optional)</Label>
			<Input id="cert-cn" bind:value={certCommonName} placeholder="Defaults to issuer hostname" />
		</div>
		<div class="flex items-center gap-2">
			<Checkbox id="cert-activate" bind:checked={certActivate} />
			<Label for="cert-activate" class="cursor-pointer text-xs font-normal">
				Activate immediately for signing
			</Label>
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button type="button" variant="outline" onclick={() => (certGenDrawerOpen = false)}>
				Cancel
			</Button>
			<Button type="submit" disabled={busy}>Generate Certificate</Button>
		</div>
	</form>
</SlideDrawer>

<SlideDrawer
	open={certImportDrawerOpen}
	title="Import X.509 PEM Certificate"
	subtitle="Upload an existing certificate and PKCS#8 private key (RSA, ECDSA, Ed25519)"
	error={drawerError}
	onClose={() => (certImportDrawerOpen = false)}
>
	<form onsubmit={handleImportCert} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="imp-name">Certificate Label</Label>
			<Input id="imp-name" required bind:value={importName} placeholder="e.g. Imported RSA Cert" />
		</div>
		<div class="space-y-1.5">
			<Label for="imp-cert">X.509 Certificate PEM</Label>
			<Textarea
				id="imp-cert"
				rows={4}
				required
				bind:value={importCertPem}
				placeholder="-----BEGIN CERTIFICATE-----"
				class="font-mono text-xs"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="imp-key">PKCS#8 Private Key PEM</Label>
			<Textarea
				id="imp-key"
				rows={4}
				required
				bind:value={importPrivKeyPem}
				placeholder="-----BEGIN PRIVATE KEY-----"
				class="font-mono text-xs"
			/>
		</div>
		<div class="flex items-center gap-2">
			<Checkbox id="imp-activate" bind:checked={importActivate} />
			<Label for="imp-activate" class="cursor-pointer text-xs font-normal">
				Activate immediately for signing
			</Label>
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button type="button" variant="outline" onclick={() => (certImportDrawerOpen = false)}>
				Cancel
			</Button>
			<Button type="submit" disabled={busy}>Import Certificate</Button>
		</div>
	</form>
</SlideDrawer>

<SlideDrawer
	open={samlSpDrawerOpen}
	title="Register SAML Service Provider"
	subtitle="Allowlist a downstream SAML 2.0 application for /saml/sso"
	error={drawerError}
	onClose={() => (samlSpDrawerOpen = false)}
>
	<form onsubmit={handleAddSamlSp} class="space-y-4">
		<div class="space-y-1.5">
			<Label for="sp-name">Application Name</Label>
			<Input id="sp-name" bind:value={spName} placeholder="e.g. Internal Wiki" />
		</div>
		<div class="space-y-1.5">
			<Label for="sp-aud">Audience (EntityID)</Label>
			<Input
				id="sp-aud"
				required
				bind:value={spAudience}
				placeholder="https://app.example.com/saml"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="sp-acs">ACS URL</Label>
			<Input
				id="sp-acs"
				required
				bind:value={spAcsUrl}
				placeholder="https://app.example.com/saml/acs"
			/>
		</div>
		<div class="space-y-1.5">
			<Label for="sp-fmt">NameID Format URI</Label>
			<Input id="sp-fmt" bind:value={spNameIdFormat} class="font-mono text-xs" />
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<Button type="button" variant="outline" onclick={() => (samlSpDrawerOpen = false)}>
				Cancel
			</Button>
			<Button type="submit" disabled={busy}>Register SP</Button>
		</div>
	</form>
</SlideDrawer>
