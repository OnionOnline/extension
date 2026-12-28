export interface ProviderSettings {
	preferred: string;
	only: boolean;
	disabled: string[];
	policy: {
		format: 'auto' | 'v4' | 'v5' | 'v6';
		encryption: 'auto' | 'classical' | 'pq' | 'hybrid';
		signatures: 'auto' | 'classical' | 'pq' | 'hybrid';
		hardware: boolean;
	};
}

export interface ProviderReport {
	providers: {
		id: string; name: string; engine: string; version: string; database: string;
		location: string; executable: string; available: boolean; error?: string;
		keyCount: number; secretCount: number; keyVersions: number[]; algorithms: string[];
		pqEncryption: boolean; pqSignatures: boolean; hardware: boolean; operations: string[]; needsZenity?: boolean;
	}[];
	unavailable: { name: string; reason: string }[];
}

export type KeyImportResult = { status: 'cancelled' } | {
	status: 'imported'; fingerprint: string; version: 4 | 6; kind: 'public' | 'secret';
};

export function providerCount(p: ProviderReport['providers'][number]): string {
	if (!p.available) return 'Unavailable · check key database';
	if (p.engine === 'rpgp' && p.keyCount === 0) return 'No keys imported yet';
	return p.keyCount + (p.keyCount === 1 ? ' key · ' : ' keys · ') + p.secretCount + ' private';
}

export function providerSettings(value?: ProviderSettings): ProviderSettings {
	if (value === undefined) return {
		preferred: 'auto', only: false, disabled: [],
		policy: { format: 'auto', encryption: 'auto', signatures: 'auto', hardware: false },
	};
	const { preferred, only, disabled, policy } = value;
	const valid = (id: string) => typeof id === 'string' && /^[a-z0-9-]{1,100}$/.test(id);
	if (!valid(preferred) || !Array.isArray(disabled) || !disabled.every(valid) || disabled.includes(preferred) ||
		typeof only !== 'boolean' || (only && preferred === 'auto') || typeof policy?.hardware !== 'boolean' ||
		!['auto', 'v4', 'v5', 'v6'].includes(policy.format) ||
		![policy.encryption, policy.signatures].every(v => ['auto', 'classical', 'pq', 'hybrid'].includes(v))) {
		throw new Error('Review your OpenPGP application and security settings.');
	}
	return { preferred, only, disabled: [...new Set(disabled)], policy };
}

export function routingFields(settings: ProviderSettings, supported: boolean) {
	const { preferred, disabled, only, policy } = providerSettings(settings);
	if (!supported) {
		if (preferred !== 'auto' || disabled.length || policy.hardware ||
			[policy.format, policy.encryption, policy.signatures].some(x => x !== 'auto')) {
			throw new Error('Update the native connector to enforce your OpenPGP settings.');
		}
		return {};
	}
	return {
		protocolVersion: 2, policy, disabledProviders: disabled,
		...(preferred === 'auto' ? {} : { preferredProvider: preferred }),
		...(only ? { providerId: preferred } : {}),
	};
}
