<script lang="ts">
	import { resolve } from '$app/paths';
	import SlideDrawer from './SlideDrawer.svelte';

	interface Props {
		open: boolean;
		pathname: string;
		onClose: () => void;
	}

	let { open, pathname, onClose }: Props = $props();

	interface HelpTopic {
		title: string;
		summary: string;
		bullets: string[];
	}

	function topicFor(path: string): HelpTopic {
		const uiBase = resolve('/').replace(/\/$/, '');
		const p = (uiBase ? path.replace(uiBase, '') : path) || '/';
		if (p.startsWith('/dashboard')) {
			return {
				title: 'Admin Overview',
				summary: 'High-level directory, access, and application counts for the active tenant.',
				bullets: [
					'Summary metrics load only counts so the default screen remains fast on large directories.',
					'Super admins can switch tenants from the top bar to inspect any organization.',
					'Click any metric card to open its filtered management view.'
				]
			};
		}
		if (p.startsWith('/super/tenants')) {
			return {
				title: 'Platform Tenants',
				summary: 'Create, search, suspend, or switch into any tenant organization.',
				bullets: [
					'Select Manage Tenant to scope all Tenant Admin screens to that organization.',
					'Suspending a tenant blocks future sign-ins while retaining existing records.',
					'Your active home platform tenant cannot be suspended.'
				]
			};
		}
		if (p.startsWith('/apps')) {
			return {
				title: 'My Applications',
				summary: 'Launch applications authorized for your account in the active tenant.',
				bullets: [
					'Applications with role or group restrictions only appear when your account meets the policy.',
					'Use the search field to filter large application lists.'
				]
			};
		}
		if (p.startsWith('/admin/users')) {
			return {
				title: 'User Directory',
				summary: 'Searchable, sortable, capped user list for the active tenant.',
				bullets: [
					'Pages are capped at 100 rows; use Search, Status, and Kind filters to narrow results.',
					'Select Manage on any row to inspect effective access, adjust status, or assign roles.'
				]
			};
		}
		if (p.startsWith('/admin/groups')) {
			return {
				title: 'Groups & Memberships',
				summary: 'Organize accounts into groups and attach shared roles.',
				bullets: [
					'Roles attached to a group apply to all current and future group members.',
					'Select Manage on a group to add or remove members and view assigned roles.'
				]
			};
		}
		if (p.startsWith('/rbac')) {
			return {
				title: 'Roles & Permissions',
				summary: 'Manage tenant permissions and roles or inspect application-synced definitions.',
				bullets: [
					'Entries marked App-managed are synchronized by an application and locked against manual edits.',
					'Admins can still view app-managed roles and assign them to users or groups.',
					'Org-wide entries apply across the whole tenant; app-scoped entries apply only to that client.'
				]
			};
		}
		if (p.startsWith('/admin/apps')) {
			return {
				title: 'Applications & Sync Registry',
				summary: 'Configure OIDC applications, protected web sites, and declarative app sync.',
				bullets: [
					'OIDC Clients manage authentication flows, scopes, and PKCE enforcement.',
					'Protected Sites route external hosts behind tenant access policies.',
					'App Sync Registry tracks applications that lock and push their own roles or permissions.'
				]
			};
		}
		if (p.startsWith('/admin/bots')) {
			return {
				title: 'Bot Controls & Email Rules',
				summary:
					'Identify bot accounts by email domain, configure blocklists, and cap agent privileges.',
				bullets: [
					'Bot domain rules detect non-human accounts without disabling them unless blocking is enabled.',
					'Forbidden scopes and token lifetime caps enforce safety limits across agent grants.'
				]
			};
		}
		if (p.startsWith('/admin/branding')) {
			return {
				title: 'Universal Login Customization',
				summary:
					'Tailor the organization sign-in experience with logo, colors, layout, and sign-in toggles.',
				bullets: [
					'Use structured palette colors and safe CSS tokens without raw scripts or HTML templates.',
					'Switch between Centered, Split, and Minimal layouts and preview changes live before saving.',
					'Hide or reorder sign-in methods while preserving at least one way to authenticate.'
				]
			};
		}
		if (p.startsWith('/admin/mail')) {
			return {
				title: 'Mail Providers',
				summary:
					'Configure transactional email delivery for invitations, verification, and notifications.',
				bullets: [
					'Choose SMTP/STARTTLS, Resend, Postmark, SendGrid, Mailgun, Webhook, or local Console logging.',
					'API keys and SMTP credentials are encrypted at rest and never returned in responses.',
					'Use Test Email to confirm live delivery and update the verified provider status.'
				]
			};
		}
		if (p.startsWith('/org')) {
			return {
				title: 'Organization, Federation & SAML Certs',
				summary:
					'Manage email policies, domain verification, OIDC, Azure AD, SAML 2.0, LDAP/LDAPS, WS-Federation, Federated JWT providers, claim mapping, X.509 signing certs, and SCIM tokens.',
				bullets: [
					'Verified domains enable automatic Home Realm Discovery on the sign-in screen.',
					'Azure AD / Entra ID supports {tenantid} multi-tenant issuers, allowed tenant filters, and oid/upn fallbacks.',
					'SAML & WS-Federation validate XML-DSig assertions against pinned X.509 certs; LDAP binds over LDAPS or StartTLS with RFC 4515 filter escaping; Federated JWT validates pinned X.509/JWKS or HMAC tokens.'
				]
			};
		}
		if (p.startsWith('/alerts')) {
			return {
				title: 'Alerts & Metrics',
				summary: 'Monitor configured security alert sinks, privacy posture, and server telemetry.',
				bullets: [
					'Send a synthetic test alert to verify active webhook, email, or chat notification sinks.',
					'Metrics display up to 100 matching series at a time for fast inspection.'
				]
			};
		}
		if (p.startsWith('/account')) {
			return {
				title: 'Account Security',
				summary: 'Manage passkeys, browser sessions, personal API keys, and privacy data requests.',
				bullets: [
					'Passkeys appear when enabled on the server; security keys work across supported browsers.',
					'API keys display their secret once at issuance and should be stored securely.'
				]
			};
		}
		return {
			title: 'Vaelspire Console Help',
			summary: 'Role-scoped navigation and focused administration for Vaelspire Identity.',
			bullets: [
				'Portal and Account pages are available to all signed-in users.',
				'Tenant Admin manages users, groups, access policies, applications, bots, and SSO.',
				'Super Admin adds cross-tenant switching and platform tenant lifecycle management.'
			]
		};
	}

	const topic = $derived(topicFor(pathname));
</script>

<SlideDrawer {open} title={topic.title} subtitle="Contextual guide" {onClose}>
	<p class="text-sm leading-relaxed text-secondary-foreground">{topic.summary}</p>
	<ul class="list-disc space-y-2.5 pl-5 text-sm text-muted-foreground">
		{#each topic.bullets as bullet (bullet)}
			<li class="leading-relaxed">{bullet}</li>
		{/each}
	</ul>
</SlideDrawer>
