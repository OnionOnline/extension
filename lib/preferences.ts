import { browser } from 'wxt/browser';
import { keyDetectionOrder } from './key-sources';
import { keyServerPreferences, serverUrl, SERVER_LIST_VERSION } from './key-servers';
import { providerSettings } from './provider-settings';
import type { Preferences } from './types';
import type { RotationState } from './rotations';

export { DEFAULT_SERVERS, lookupUrls, serverUrl } from './key-servers';

const KEY = 'preferences';

export function emailAddress(value: string): string {
	const email = value.trim().toLowerCase();
	if (!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email)) throw new Error('Enter a valid email address.');
	return email;
}

export async function getPreferences(): Promise<Preferences> {
	const stored = (await browser.storage.local.get(KEY))[KEY] as (Partial<Preferences> & { serverListVersion?: number; backend?: 'gpg' | 'pgp'; recipientKeys?: Record<string, unknown>; recipientIdentities?: Record<string, string> }) | undefined;
	const { servers: keyServers, migrated } = keyServerPreferences(stored?.keyServers, stored?.serverListVersion);
	const preferences: Preferences = {
		providers: providerSettings(stored?.providers),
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
	if (stored?.backend || migrated || stored?.recipientKeys || stored?.recipientIdentities) await browser.storage.local.set({ [KEY]: { ...preferences, serverListVersion: SERVER_LIST_VERSION } });
	return preferences;
}

export async function savePreferences(value: Preferences): Promise<void> {
	const keyServers = [...new Set(value.keyServers.map(serverUrl))];
	if (!keyServers.length) throw new Error('Add at least one key server.');
	const detectionOrder = keyDetectionOrder(value.keyDetectionOrder);
	await browser.storage.local.set({ [KEY]: {
		serverListVersion: SERVER_LIST_VERSION,
		providers: providerSettings(value.providers),
		keyServers,
		keyDetectionOrder: detectionOrder,
		defaultIdentity: value.defaultIdentity,
		autoDecrypt: value.autoDecrypt,
		attachPublicKey: value.attachPublicKey,
		showEncryptOnlyForOnion: value.showEncryptOnlyForOnion,
	} satisfies Preferences & { serverListVersion: number } });
}
