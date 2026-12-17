export function formatTier(tier: string): string {
	switch (tier) {
		case 'super_admin':
			return 'Super Admin';
		case 'tenant_admin':
			return 'Tenant Admin';
		case 'user':
			return 'Member';
		default:
			return tier;
	}
}

export function formatAccountKind(kind: string): string {
	switch (kind) {
		case 'human':
			return 'Human';
		case 'bot':
			return 'Bot';
		case 'service_account':
			return 'Service Account';
		default:
			return kind;
	}
}

export function formatAppKind(kind: string): string {
	switch (kind) {
		case 'oidc':
			return 'OIDC';
		case 'proxy':
			return 'Proxy';
		case 'hybrid':
			return 'OIDC + Proxy';
		default:
			return kind;
	}
}

export function formatRuleKind(kind: string): string {
	switch (kind) {
		case 'block_domain':
			return 'Block domain';
		case 'block_email':
			return 'Block email';
		case 'bot_domain':
			return 'Bot domain';
		default:
			return kind;
	}
}
