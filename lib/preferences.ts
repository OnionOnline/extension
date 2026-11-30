import { browser } from 'wxt/browser';
import { keyDetectionOrder } from './key-sources';
import type { Preferences } from './types';
import type { RotationState } from './rotations';

export const DEFAULT_SERVERS = [
	'https://keys.openpgp.org',
	'hkps://keyserver.ubuntu.com',
	'hkps://pgp.surfnet.nl',
	'hkps://pgp.mailbox.org',
];
const KEY = 'preferences';
const REMOVED_SERVER = 'hkps://keys.mailvelope.com';

export function emailAddress(value: string): string {
	const email = value.trim().toLowerCase();
	if (!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email)) throw new Error('Enter a valid email address.');
	return email;
}

export function serverUrl(value: string): string {
	const url = new URL(value.trim());
	const host = url.hostname.toLowerCase();
	if (!['https:', 'hkps:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || url.port ||
		(url.pathname && url.pathname !== '/') ||
		!host.includes('.') || host === 'localhost' || host.endsWith('.local') ||
		/^\d+(?:\.\d+){3}$/.test(host) || host.startsWith('[')) {
		throw new Error('Key server must be a public HTTPS or HKPS host, with no path, port, or credentials.');
	}
	return `${url.protocol}//${host}`;
}

export function lookupUrls(server: string, email: string): string[] {
	const normalized = serverUrl(server);
	const origin = normalized.replace(/^hkps:\/\//, 'https://');
	const vks = `${origin}/vks/v1/by-email/${encodeURIComponent(email)}`;
	const hkp = `${origin}/pks/lookup?op=get&options=mr&search=${encodeURIComponent(email)}`;
	return normalized.startsWith('hkps://') ? [hkp, vks] : [vks, hkp];
}

export async function getPreferences(): Promise<Preferences> {
	const stored = (await browser.storage.local.get(KEY))[KEY] as (Partial<Preferences> & { backend?: 'gpg' | 'pgp'; recipientKeys?: Record<string, unknown>; recipientIdentities?: Record<string, string> }) | undefined;
	const keyServers = stored?.keyServers?.length ? [...stored.keyServers] : [...DEFAULT_SERVERS];
	const removedServer = keyServers.includes(REMOVED_SERVER);
	if (removedServer) {
		const updated = keyServers.filter((server) => server !== REMOVED_SERVER);
		for (const server of DEFAULT_SERVERS) if (!updated.includes(server)) updated.push(server);
		keyServers.splice(0, keyServers.length, ...updated);
	}
	const preferences: Preferences = {
		keyServers,
		keyDetectionOrder: keyDetectionOrder(stored?.keyDetectionOrder),
		defaultIdentity: stored?.backend === 'pgp' ? '' : stored?.defaultIdentity ?? '',
		autoDecrypt: stored?.autoDecrypt !== false,
		attachPublicKey: stored?.attachPublicKey === true,
		showEncryptOnlyForOnion: stored?.showEncryptOnlyForOnion !== false,
	};
	if (stored?.recipientKeys || stored?.recipientIdentities) {
		const state = (await browser.storage.local.get('rotationState')).rotationState as RotationState | undefined;
		if (state) {
			for (const email of Object.keys(stored.recipientKeys ?? {})) {
				delete state.alerts?.[email];
				delete state.checkedAt?.[email];
				delete state.ignored?.[email];
				delete state.trackedFingerprint?.[email];
			}
			await browser.storage.local.set({ rotationState: state });
		}
	}
	if (stored?.backend || removedServer || stored?.recipientKeys || stored?.recipientIdentities) await browser.storage.local.set({ [KEY]: preferences });
	return preferences;
}

export async function savePreferences(value: Preferences): Promise<void> {
	const keyServers = [...new Set(value.keyServers.map(serverUrl))];
	if (!keyServers.length) throw new Error('Add at least one key server.');
	const detectionOrder = keyDetectionOrder(value.keyDetectionOrder);
	await browser.storage.local.set({ [KEY]: {
		keyServers,
		keyDetectionOrder: detectionOrder,
		defaultIdentity: value.defaultIdentity,
		autoDecrypt: value.autoDecrypt,
		attachPublicKey: value.attachPublicKey,
		showEncryptOnlyForOnion: value.showEncryptOnlyForOnion,
	} satisfies Preferences });
}
