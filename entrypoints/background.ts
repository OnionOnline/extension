import { browser } from 'wxt/browser';
import { routingFields } from '../lib/provider-settings';
import { emailAddress, getPreferences, lookupUrls, savePreferences } from '../lib/preferences';
import { domainKeyUrls, wkdLocations } from '../lib/discovery';
import { getRotationState, saveRotationState } from '../lib/rotations';
import { recordRotationCheck } from '../lib/rotation-policy';
import { firstMatchingSource } from '../lib/key-sources';
import { providerComposeLink, roundcubeComposeLink } from '../lib/compose-link';
import type { RotationAlert } from '../lib/rotations';
import type { Identity, KeyDiscoveryContext, Keyring, Preferences, RecipientKey, Request, Response } from '../lib/types';

const HOST = 'email.onion.gpg';
const NATIVE_CREDENTIAL_KEY = 'nativeCredential';
let nativeCredentialPromise: Promise<string> | null = null;
let nativePairing: Promise<void> | null = null;
let nativeAuthenticated = false;
let importingKey = false;
const MAX_TEXT = 512 * 1024;
const VIEWER_TTL = 5 * 60 * 1000;
const COMPOSE_KEY_TTL = 15 * 60 * 1000;
const ROUNDCUBE_LINK_TTL = 2 * 60 * 1000;
const ROTATION_CHECK_INTERVAL = 24 * 60 * 60 * 1000;
const ROTATION_ALARM = 'recipient-key-rotation';
const ROTATION_SOON_ALARM = 'recipient-key-rotation-soon';
let rotationScan: Promise<{ alerts: RotationAlert[]; checked: number; unavailable: number }> | null = null;

interface ComposeKeyRecord {
	key?: RecipientKey;
	expires: number;
	token?: string;
}

interface RoundcubeLinkRecord {
	keyUrl: string;
	recipients: string[];
	origin: string;
	expires: number;
}

function providerLinkSlot(tabId: number): string {
	return `provider-compose-link:${tabId}`;
}

function roundcubeLinkSlot(tabId: number): string {
	return `roundcube-compose-link:${tabId}`;
}

function isIcloudMailApp(value: string): boolean {
	try {
		const url = new URL(value);
		return url.protocol === 'https:' && ['icloud.com', 'www.icloud.com'].includes(url.hostname)
			&& url.pathname.startsWith('/applications/mail2/');
	} catch { return false; }
}

function isIcloudMailTab(value: string): boolean {
	try {
		const url = new URL(value);
		return url.protocol === 'https:' && ['icloud.com', 'www.icloud.com'].includes(url.hostname)
			&& (url.pathname === '/mail' || url.pathname.startsWith('/mail/'));
	} catch { return false; }
}

async function icloudMailFrame(tabId: number): Promise<number> {
	const frames = await browser.webNavigation.getAllFrames({ tabId });
	const frame = frames?.find((item) => isIcloudMailApp(item.url));
	if (!frame) throw new Error('Open iCloud Mail and its composer first.');
	return frame.frameId;
}

function publicUrl(value: string): URL {
	const url = new URL(value);
	if (url.protocol !== 'https:' || url.username || url.password || url.port || url.hash ||
		!url.hostname.includes('.') || url.hostname === 'localhost' || url.hostname.endsWith('.local') ||
		/^\d+(?:\.\d+){3}$/.test(url.hostname) || url.hostname.startsWith('[')) {
		throw new Error('Public key URL must use a public HTTPS host.');
	}
	return url;
}

async function fetchKeyBytes(value: string): Promise<Uint8Array> {
	const url = publicUrl(value);
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), 4000);
	try {
		const response = await fetch(url, { signal: controller.signal, redirect: 'error' });
		if (!response.ok) throw new Error(`HTTP ${response.status}`);
		if (Number(response.headers.get('content-length')) > MAX_TEXT) throw new Error('Key response is too large.');
		const chunks: Uint8Array[] = [];
		let size = 0;
		const reader = response.body?.getReader();
		if (!reader) throw new Error('Empty key response.');
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			size += value.length;
			if (size > MAX_TEXT) { await reader.cancel(); throw new Error('Key response is too large.'); }
			chunks.push(value);
		}
		const data = new Uint8Array(size);
		let offset = 0;
		for (const chunk of chunks) { data.set(chunk, offset); offset += chunk.length; }
		return data;
	} finally { clearTimeout(timer); }
}

async function keyAt(url: string, email: string): Promise<RecipientKey | null> {
	const keys = await parsePublicKeys(await fetchKeyBytes(url), url);
	return keys.find((key) => key.emails.includes(email)) ?? null;
}

async function referenceKeys(value: string): Promise<RecipientKey[]> {
	const reference = value.trim();
	if (!reference) return [];
	const url = publicUrl(/^https:\/\//i.test(reference) ? reference : `https://${reference}`);
	const candidates = [url.href];
	if (url.pathname === '/' && !url.search) {
		try {
			const response = await fetchText(url.href);
			const tags = response.match(/<(?:link|a|meta)\b[^>]*>/gi) || [];
			for (const tag of tags) {
				if (!/pgpkey|application\/pgp-keys|pgp\.asc/i.test(tag)) continue;
				const href = tag.match(/\b(?:href|content)\s*=\s*["']([^"']+)["']/i)?.[1];
				if (!href) continue;
				const target = publicUrl(new URL(href, url).href);
				if (target.origin === url.origin) candidates.push(target.href);
			}
		} catch { /* Try the common direct paths. */ }
		candidates.push(...['/pgp.asc', '/key.txt', '/.well-known/pgp-key.asc'].map((path) => new URL(path, url).href));
	}
	for (const candidate of [...new Set(candidates)]) {
		try {
			const keys = await parsePublicKeys(await fetchKeyBytes(candidate), candidate);
			if (keys.length) return keys;
		} catch { /* Try the next published key path. */ }
	}
	throw new Error(`No usable public key found at ${url.hostname}.`);
}

async function composeKeys(recipients: string[]): Promise<Record<string, RecipientKey>> {
	const names = recipients.map((email) => `compose-key:${email}`);
	const values = await browser.storage.session.get(names);
	const current: Record<string, RecipientKey> = {};
	const expired: string[] = [];
	for (const email of recipients) {
		const name = `compose-key:${email}`;
		const record = values[name] as ComposeKeyRecord | undefined;
		if (!record) continue;
		if (record.expires < Date.now()) expired.push(name);
		else if (record.key) current[email] = record.key;
		else throw new Error(`Linked key for ${email} is still loading. Try encrypting again in a moment.`);
	}
	if (expired.length) await browser.storage.session.remove(expired);
	return current;
}

async function registerComposeKey(value: string, requested: string[]): Promise<{ email: string; fingerprint: string; source: string }[]> {
	const url = publicUrl(value).href;
	const recipients = [...new Set(requested.map(emailAddress))];
	if (!recipients.length || recipients.length > 30) throw new Error('A key link needs 1 to 30 recipients.');
	const token = crypto.randomUUID();
	const names = recipients.map((email) => `compose-key:${email}`);
	await browser.storage.session.set(Object.fromEntries(names.map((name) => [name, { token, expires: Date.now() + COMPOSE_KEY_TTL }])));
	try {
		const keys = await parsePublicKeys(await fetchKeyBytes(url), url);
		const matches = recipients.map((email) => ({ email, key: keys.find((item) => item.emails.includes(email)) }))
			.filter((item): item is { email: string; key: RecipientKey } => Boolean(item.key));
		if (!matches.length) throw new Error('The linked public key does not contain a matching recipient email address.');
		const current = await browser.storage.session.get(names);
		const records: Record<string, ComposeKeyRecord> = {};
		for (const { email, key } of matches) {
			if ((current[`compose-key:${email}`] as ComposeKeyRecord | undefined)?.token === token) {
				records[`compose-key:${email}`] = { key, expires: Date.now() + COMPOSE_KEY_TTL };
			}
		}
		await browser.storage.session.set(records);
		return matches.map(({ email, key }) => ({ email, fingerprint: key.fingerprint, source: key.server }));
	} finally {
		const current = await browser.storage.session.get(names);
		const pending = names.filter((name) => (current[name] as ComposeKeyRecord | undefined)?.token === token);
		if (pending.length) await browser.storage.session.remove(pending);
	}
}

async function lookupWkd(email: string): Promise<RecipientKey | null> {
	const urls = await wkdLocations(email);
	let advanced = false;
	try { await fetchKeyBytes(urls.advancedPolicy); advanced = true; }
	catch { /* No usable advanced WKD; try the direct method. */ }
	try { return await keyAt(advanced ? urls.advancedKey : urls.directKey, email); }
	catch { return null; }
}

async function fetchText(url: string): Promise<string> {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), 8000);
	try {
		const response = await fetch(url, { signal: controller.signal });
		if (!response.ok) throw new Error(`HTTP ${response.status}`);
		const body = await response.text();
		if (body.length > MAX_TEXT) throw new Error('Key response is too large');
		return body;
	} finally {
		clearTimeout(timer);
	}
}

async function nativeCredential(): Promise<string> {
	if (!nativeCredentialPromise) nativeCredentialPromise = (async () => {
		const stored = (await browser.storage.local.get(NATIVE_CREDENTIAL_KEY))[NATIVE_CREDENTIAL_KEY];
		if (typeof stored === 'string' && /^[a-f0-9]{64}$/.test(stored)) return stored;
		const bytes = crypto.getRandomValues(new Uint8Array(32));
		const token = [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
		await browser.storage.local.set({ [NATIVE_CREDENTIAL_KEY]: token });
		return token;
	})();
	return nativeCredentialPromise;
}

let supportsProviders = false;
let port: ReturnType<typeof browser.runtime.connectNative> | undefined;
let idleTimer: ReturnType<typeof setTimeout>;
let nativeQueue = Promise.resolve();

// The native framing protocol has no request IDs. Keep one outstanding call per port.
function exchange(request: Record<string, unknown>): Promise<Response> {
	clearTimeout(idleTimer);
	const connection = port ??= browser.runtime.connectNative(HOST);
	return new Promise<Response>((resolve, reject) => {
		const timer = setTimeout(() => {
			disconnected();
			connection.disconnect();
		}, 120_000);
		function cleanup() {
			clearTimeout(timer);
			connection.onMessage.removeListener(receive);
			connection.onDisconnect.removeListener(disconnected);
		}
		function disconnected() {
			cleanup();
			port = undefined;
			nativeAuthenticated = false;
			reject(new Error(browser.runtime.lastError?.message || 'Native connector disconnected.'));
		}
		function receive(reply: unknown) {
			cleanup();
			idleTimer = setTimeout(() => {
				port = undefined;
				nativeAuthenticated = false;
				connection.disconnect();
			}, 30_000);
			resolve(reply as Response);
		}
		connection.onMessage.addListener(receive);
		connection.onDisconnect.addListener(disconnected);
		try { connection.postMessage(request); } catch { disconnected(); }
	});
}

async function nativeMessage(request: Record<string, unknown>): Promise<Response> {
	try {
		const result = nativeQueue.then(() => exchange(request));
		nativeQueue = result.then(() => {}, () => {});
		return await result;
	} catch (error) {
		throw new Error(`Copy the script from Settings → Connection, run it and restart the browser. ${error instanceof Error ? error.message : String(error)}`);
	}
}

async function ensureNativeAuthentication(token: string): Promise<void> {
	if (nativeAuthenticated) return;
	if (!nativePairing) nativePairing = (async () => {
		let reply = await nativeMessage({ action: 'ping', protocolVersion: 2, authToken: token });
		if (!reply.ok && reply.code === 'AUTH_REQUIRED') {
			reply = await nativeMessage({ action: 'register', authToken: token });
			if (!reply.ok) throw new Error(reply.error || 'Native host pairing failed. Rerun setup from Settings.');
			reply = await nativeMessage({ action: 'ping', protocolVersion: 2, authToken: token });
		}
		if (!reply.ok || (reply.data as { version?: number } | undefined)?.version !== 2) {
			throw new Error(!reply.ok && reply.code === 'AUTH_DENIED' ? reply.error : 'The native host is outdated or not paired. Rerun setup from Settings.');
		}
		supportsProviders = (reply.data as { protocolVersion?: number }).protocolVersion === 2;
		nativeAuthenticated = true;
	})();
	try { await nativePairing; }
	finally { nativePairing = null; }
}

async function native(action: string, fields: Record<string, unknown> = {}): Promise<any> {
	const token = await nativeCredential();
	await ensureNativeAuthentication(token);
	const settings = (await getPreferences()).providers;
	const call = () => nativeMessage({ action, ...fields, ...routingFields(settings, supportsProviders), authToken: token });
	let reply = await call();
	if (!reply.ok && reply.code === 'AUTH_REQUIRED') {
		nativeAuthenticated = false;
		await ensureNativeAuthentication(token);
		reply = await call();
	}
	if (!reply?.ok) {
		const error = new Error(reply?.error || 'OpenPGP host is unavailable. Install it from the README.') as Error & { code?: string };
		error.code = reply?.code;
		throw error;
	}
	return reply.data;
}

async function parsePublicKeys(data: Uint8Array, server: string): Promise<RecipientKey[]> {
	let binary = '';
	for (let offset = 0; offset < data.length; offset += 8192) {
		binary += String.fromCharCode(...data.subarray(offset, offset + 8192));
	}
	const keys = await native('parsePublicKeys', { data: btoa(binary) }) as Omit<RecipientKey, 'server'>[];
	return keys.map((key) => ({ ...key, server }));
}

async function inspectPublic(armor: string, server = ''): Promise<RecipientKey> {
	const key = await native('inspect', { armor }) as Omit<RecipientKey, 'armor' | 'server'>;
	return { ...key, armor, server };
}

async function lookupRemote(email: string, preferences: Preferences): Promise<RecipientKey> {
	const wkd = await lookupWkd(email);
	if (wkd) return wkd;
	const domainKeys = await Promise.all(domainKeyUrls(email).map((url) => keyAt(url, email).catch(() => null)));
	const domainKey = domainKeys.find((key) => key !== null);
	if (domainKey) return domainKey;
	const failures: string[] = [];
	for (const server of preferences.keyServers) {
		for (const url of lookupUrls(server, email)) {
			try {
				let targets = [url];
				if (url.includes('/pks/lookup?op=get')) {
					try {
						const index = await fetchText(url.replace('op=get', 'op=index'));
						const fingerprints = index.split(/\r?\n/).filter((line) => line.startsWith('pub:'))
							.map((line) => line.split(':'))
							.filter((parts) => /^(?:[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$/.test(parts[1] || ''))
							.map((parts) => ({ fingerprint: parts[1]!, created: Number(parts[4]) || 0 }))
							.sort((a, b) => b.created - a.created);
						if (fingerprints.length) targets = fingerprints.map(({ fingerprint }) =>
							url.replace(/search=.*/, `search=0x${fingerprint}`));
					} catch { /* Try direct lookup if the server has no index endpoint. */ }
				}
				for (const target of targets) {
					try {
						const body = await fetchText(target);
						const armors = body.match(/-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]*?-----END PGP PUBLIC KEY BLOCK-----/g) ?? [];
						for (const armor of armors) {
							try {
								const key = await inspectPublic(armor, server);
								if (key.emails.includes(email)) return { ...key, armor, server };
							} catch { /* Try another key from this response. */ }
						}
					} catch (error) {
						failures.push(`${server}: ${error instanceof Error ? error.message : String(error)}`);
					}
				}
				throw new Error('No valid key with the requested address');
			} catch (error) {
				failures.push(`${server}: ${error instanceof Error ? error.message : String(error)}`);
			}
		}
	}
	throw new Error(`No matching key for ${email}. ${failures.join('; ')}`);
}

async function discoveredKey(email: string, preferences: Preferences, discovery: KeyDiscoveryContext, linked: Record<string, RecipientKey>, cache: Map<string, Promise<RecipientKey[]>>): Promise<RecipientKey> {
	const fromReference = (value: string) => {
		const name = `url:${value}`;
		if (!cache.has(name)) cache.set(name, referenceKeys(value));
		return cache.get(name)!;
	};
	const fromAttachment = (value: string) => {
		const name = `attachment:${value}`;
		if (!cache.has(name)) cache.set(name, parsePublicKeys(Uint8Array.from(atob(value), (char) => char.charCodeAt(0)), 'Message attachment'));
		return cache.get(name)!;
	};
	const key = await firstMatchingSource(preferences.keyDetectionOrder, async (source): Promise<RecipientKey | null> => {
		if (source === 'local') {
			try {
				const key = await native('localPublic', { email }) as RecipientKey | null;
				if (key) return key;
			} catch { /* Continue to the next enabled source. */ }
		}
		if (source === 'key-parameter') {
			if (discovery.keyReference) {
				try {
					const key = (await fromReference(discovery.keyReference)).find((item) => item.emails.includes(email));
					if (key) return key;
				} catch { /* Continue to the next enabled source. */ }
			}
			if (linked[email]) return linked[email]!;
		}
		if (source === 'attachment') {
			for (const data of discovery.attachmentKeys?.slice(0, 8) ?? []) {
				try {
					const key = (await fromAttachment(data)).find((item) => item.emails.includes(email));
					if (key) return key;
				} catch { /* Continue to another attachment. */ }
			}
		}
		if (source === 'key-servers') {
			try { return await lookupRemote(email, preferences); }
			catch { /* Continue to the next enabled source. */ }
		}
		if (source === 'message-body') {
			for (const url of discovery.bodyKeyUrls?.slice(0, 8) ?? []) {
				try {
					const key = (await fromReference(url)).find((item) => item.emails.includes(email));
					if (key) return key;
				} catch { /* Continue to another URL. */ }
			}
		}
		return null;
	});
	if (key) return key;
	throw new Error(`No matching key for ${email}. Check your enabled key sources or provide a public key.`);
}

async function publishedKey(email: string, assigned: RecipientKey, preferences: Preferences): Promise<RecipientKey> {
	const sourceServer = preferences.keyServers.find((server) => server === assigned.server);
	if (!sourceServer) {
		try {
			const source = publicUrl(assigned.server);
			if (source.pathname !== '/') {
				const key = await keyAt(source.href, email);
				if (key) return key;
			}
		} catch { /* Fall back to WKD, direct domain files, and configured servers. */ }
	}
	return lookupRemote(email, sourceServer ? { ...preferences, keyServers: [sourceServer] } : preferences);
}

async function rotationAlerts(): Promise<RotationAlert[]> {
	return Object.values((await getRotationState()).alerts).sort((a, b) => b.detectedAt - a.detectedAt);
}

async function updateRotationBadge(): Promise<void> {
	const count = (await rotationAlerts()).length;
	const action = import.meta.env.FIREFOX ? browser.browserAction : browser.action;
	await action.setBadgeBackgroundColor({ color: '#b91d24' });
	await action.setBadgeText({ text: count ? String(Math.min(count, 99)) : '' });
}

async function runRotationScan(force = false): Promise<{ alerts: RotationAlert[]; checked: number; unavailable: number }> {
	if (rotationScan) {
		const active = rotationScan;
		await active;
		return force ? runRotationScan(true) : active;
	}
	rotationScan = (async () => {
		const preferences = await getPreferences();
		const state = await getRotationState();
		for (const [email, key] of Object.entries(state.usedKeys)) state.trackedFingerprint[email] = key.fingerprint;
		const emails = Object.keys(state.usedKeys)
			.filter((email) => force || Date.now() - (state.checkedAt[email] || 0) >= ROTATION_CHECK_INTERVAL)
			.sort((a, b) => (state.checkedAt[a] || 0) - (state.checkedAt[b] || 0));
		const batch = force ? emails : emails.slice(0, 6);
		let unavailable = 0;
		for (let offset = 0; offset < batch.length; offset += 3) {
			const results = await Promise.all(batch.slice(offset, offset + 3).map(async (email) => {
				const assigned = state.usedKeys[email]!;
				try { return { email, assigned, candidate: await publishedKey(email, assigned, preferences) }; }
				catch { return { email, assigned, candidate: null }; }
			}));
			for (const { email, assigned, candidate } of results) {
				if (!candidate) unavailable++;
				recordRotationCheck(state, email, assigned, candidate, Date.now());
			}
			await saveRotationState(state);
		}
		await updateRotationBadge();
		return { alerts: await rotationAlerts(), checked: batch.length, unavailable };
	})();
	try { return await rotationScan; }
	finally { rotationScan = null; }
}

async function resolveRotation(emailValue: string, action: 'use-new' | 'keep-current'): Promise<RotationAlert[]> {
	if (rotationScan) await rotationScan;
	const email = emailAddress(emailValue);
	const state = await getRotationState();
	const alert = state.alerts[email];
	if (!alert) throw new Error('This key rotation alert has already been resolved.');
	if (state.usedKeys[email]?.fingerprint !== alert.currentFingerprint) throw new Error('The previously used key changed. Refresh Settings.');
	if (action === 'use-new') {
		const valid = (await parsePublicKeys(new TextEncoder().encode(alert.candidate.armor), alert.candidate.server))
			.find((key) => key.fingerprint === alert.candidate.fingerprint && key.emails.includes(email));
		if (!valid) throw new Error('The candidate key is no longer usable for this address.');
		state.usedKeys[email] = valid;
		state.trackedFingerprint[email] = valid.fingerprint;
		delete state.ignored[email];
	} else {
		state.ignored[email] = alert.candidate.fingerprint;
	}
	delete state.alerts[email];
	state.checkedAt[email] = Date.now();
	await saveRotationState(state);
	await updateRotationBadge();
	return rotationAlerts();
}

async function dispatch(request: Request, senderUrl = '', senderTabId?: number, senderFrameId?: number): Promise<unknown> {
	if (request.type === 'preferences') return getPreferences();
	if (request.type === 'contentPreferences') {
		const preferences = await getPreferences();
		return { autoDecrypt: preferences.autoDecrypt, attachPublicKey: preferences.attachPublicKey,
			showEncryptOnlyForOnion: preferences.showEncryptOnlyForOnion,
			keyDetectionOrder: preferences.keyDetectionOrder,
			defaultIdentity: preferences.defaultIdentity };
	}
	if (request.type === 'exportPublic') {
		const preferences = await getPreferences();
		const keyring = await native('keyring') as Keyring;
		const identity = request.identity || preferences.defaultIdentity || keyring.defaultFingerprint;
		if (!keyring.identities.some((item) => item.fingerprint === identity)) throw new Error('Choose an available local OpenPGP identity.');
		return native('exportPublic', { identity });
	}
	if (request.type === 'savePreferences') {
		await savePreferences(request.preferences);
		return true;
	}
	if (request.type === 'rotationAlerts') return rotationAlerts();
	if (request.type === 'checkRotations') return runRotationScan(true);
	if (request.type === 'resolveRotation') return resolveRotation(request.email, request.action);
	if (request.type === 'providers') return native(request.refresh ? 'refreshProviders' : 'getCapabilities');
	if (request.type === 'importRpgpKey') {
		if (senderUrl.split(/[?#]/)[0] !== browser.runtime.getURL('/options.html') ||
			typeof request.targetProvider !== 'string' || !/^rpgp-[a-z0-9-]{1,95}$/.test(request.targetProvider)) {
			throw new Error('Choose an rPGP application in Onion Email Settings.');
		}
		if (importingKey) throw new Error('Finish the open key import first.');
		importingKey = true;
		try {
			return await native('importRpgpKey', { targetProvider: request.targetProvider });
		} finally { importingKey = false; }
	}
	if (request.type === 'providerDiagnostics') return native('getDiagnostics');
	if (request.type === 'keyring') return native('keyring');
	if (request.type === 'contentKeyring') {
		const keyring = await native('keyring') as Keyring;
		return { identities: keyring.identities, defaultFingerprint: keyring.defaultFingerprint };
	}
	if (request.type === 'localPublicKeys') return native('publicKeys') as Promise<Identity[]>;
	if (request.type === 'inspect') return inspectPublic(request.armor);
	if (request.type === 'lookupCandidate') {
		const email = emailAddress(request.email);
		const preferences = await getPreferences();
		await native('keyring');
		const linked = await composeKeys([email]);
		const key = await discoveredKey(email, preferences, request.discovery ?? {}, linked, new Map());
		return { fingerprint: key.fingerprint, label: key.label, emails: key.emails, server: key.server };
	}
	if (request.type === 'validateKeyReference') {
		const email = emailAddress(request.email);
		const keys = await referenceKeys(request.reference);
		const match = keys.find((key) => key.emails.includes(email));
		return { matched: Boolean(match), fingerprint: match?.fingerprint, keyCount: keys.length };
	}
	if (request.type === 'openSiteKey') {
		const page = new URL(senderUrl);
		const target = publicUrl(request.url);
		if (target.origin !== page.origin) throw new Error('Site key links must stay on the current HTTPS site.');
		const id = crypto.randomUUID();
		await browser.storage.session.set({ [`site-key:${id}`]: target.href });
		await browser.tabs.create({ url: `${new URL('key.html', browser.runtime.getURL('/')).href}#${id}` });
		return true;
	}
	if (request.type === 'siteKey') {
		if (!/^[0-9a-f-]{36}$/.test(request.id)) throw new Error('Invalid key session.');
		const key = `site-key:${request.id}`;
		const url = (await browser.storage.session.get(key))[key];
		await browser.storage.session.remove(key);
		if (typeof url !== 'string') throw new Error('Key session expired. Open the link again.');
		return parsePublicKeys(await fetchKeyBytes(url), url);
	}
	if (request.type === 'registerComposeKey') return registerComposeKey(request.url, request.recipients);
	if (request.type === 'claimRoundcubeComposeKey') {
		if (!senderTabId || !senderUrl) throw new Error('Open a Roundcube composer first.');
		const slot = roundcubeLinkSlot(senderTabId);
		const pending = (await browser.storage.session.get(slot))[slot] as RoundcubeLinkRecord | undefined;
		if (!pending) return null;
		const page = new URL(senderUrl);
		if (pending.expires < Date.now() || pending.origin !== page.origin || page.searchParams.get('_task') !== 'mail' || page.searchParams.get('_action') !== 'compose') {
			await browser.storage.session.remove(slot);
			return null;
		}
		await browser.storage.session.remove(slot);
		return registerComposeKey(pending.keyUrl, pending.recipients);
	}
	if (request.type === 'claimProviderComposeKey') {
		if (!senderTabId || !senderUrl) return null;
		const slot = providerLinkSlot(senderTabId);
		const pending = (await browser.storage.session.get(slot))[slot] as RoundcubeLinkRecord | undefined;
		const page = new URL(senderUrl);
		const direct = providerComposeLink(senderUrl);
		const record = direct ? {
			keyUrl: direct.keyUrl,
			recipients: direct.recipients,
			origin: page.origin,
			expires: Date.now() + ROUNDCUBE_LINK_TTL,
		} : pending;
		if (!record) return null;
		if (record.expires < Date.now() || record.origin !== page.origin) {
			await browser.storage.session.remove(slot);
			return null;
		}
		const visible = [...new Set(request.recipients.map(emailAddress))];
		const matched = record.recipients.filter((email) => visible.includes(email));
		if (!matched.length) return null;
		await browser.storage.session.remove(slot);
		return registerComposeKey(record.keyUrl, matched);
	}
	if (request.type === 'composeKeys') {
		const recipients = [...new Set(request.recipients.map(emailAddress))];
		if (recipients.length > 30) throw new Error('Too many recipients.');
		const keys = await composeKeys(recipients);
		return Object.entries(keys).map(([email, key]) => ({ email, fingerprint: key.fingerprint, source: key.server }));
	}
	if (request.type === 'encrypt') {
		if (typeof request.text !== 'string' || !request.text.trim()) throw new Error('Enter a message to encrypt.');
		if (new TextEncoder().encode(request.text).length > MAX_TEXT) throw new Error('Message exceeds 512 KB.');
		if (request.passphrase !== undefined && (!request.sign || typeof request.passphrase !== 'string' || !request.passphrase || request.passphrase.length > 4096)) throw new Error('Invalid signing passphrase.');
		const recipients = [...new Set(request.recipients.map(emailAddress))];
		if (!recipients.length || recipients.length > 30) throw new Error('Enter 1 to 30 recipient email addresses.');
		if (request.keyReference && request.keyData) throw new Error('Choose a key URL or a local key file.');
		const preferences = await getPreferences();
		const keyring = await native('keyring') as Keyring;
		const linked = await composeKeys(recipients);
		const discoveryCache = new Map<string, Promise<RecipientKey[]>>();
		const override = request.keyReference ? await referenceKeys(request.keyReference) : request.keyData
			? await parsePublicKeys(Uint8Array.from(atob(request.keyData), (char) => char.charCodeAt(0)), 'Selected local file') : [];
		if (override.length && !override.some((item) => recipients.some((recipient) => item.emails.includes(recipient)))) {
			throw new Error('The supplied key does not contain any recipient address.');
		}
		const rotationState = await getRotationState();
		const alerts = rotationState.alerts;
		const keys: { key: RecipientKey; nativeEmail: string }[] = [];
		for (const email of recipients) {
			if (alerts[email]) throw new Error(`Possible key rotation for ${email}: assigned ${alerts[email]!.currentFingerprint}, published ${alerts[email]!.candidate.fingerprint}. Open Settings to review before encrypting.`);
			const selected = request.recipientKeyOverrides?.[email];
			if (selected && [selected.fingerprint, selected.keyReference, selected.keyData].filter(Boolean).length > 1) throw new Error(`Choose one public key source for ${email}.`);
			let chosen: RecipientKey | undefined;
			if (selected?.fingerprint) {
				chosen = await native('localPublicFingerprint', { fingerprint: selected.fingerprint }) as RecipientKey;
				if (!chosen.emails.length) throw new Error(`The selected local key has no email User ID. Choose another key for ${email}.`);
			} else if (selected?.keyReference || selected?.keyData) {
				const candidates = selected.keyReference ? await referenceKeys(selected.keyReference)
					: await parsePublicKeys(Uint8Array.from(atob(selected.keyData!), (char) => char.charCodeAt(0)), 'Selected local file');
				chosen = candidates.find((item) => item.emails.includes(email));
				if (!chosen) throw new Error(`The supplied public key does not contain ${email}.`);
			}
			const overrideKey = chosen ?? override.find((item) => item.emails.includes(email));
			let key = overrideKey ?? await discoveredKey(email, preferences, request.discovery ?? {}, linked, discoveryCache);
			const used = rotationState.usedKeys[email];
			if (used && key.fingerprint !== used.fingerprint) {
				if (rotationState.ignored[email] === key.fingerprint && !overrideKey) {
					key = used;
				} else {
					if (rotationState.ignored[email] === key.fingerprint) delete rotationState.ignored[email];
					recordRotationCheck(rotationState, email, used, key, Date.now());
					await saveRotationState(rotationState);
					await updateRotationBadge();
					throw new Error(`Possible key rotation for ${email}. Compare the new fingerprint with the recipient and review the alert in Settings before encrypting.`);
				}
			}
			keys.push({ key, nativeEmail: chosen?.fingerprint && !key.emails.includes(email) ? key.emails[0]! : email });
		}
		const preferredIdentity = request.identity !== undefined
			? (request.identity || keyring.defaultFingerprint)
			: (preferences.defaultIdentity || keyring.defaultFingerprint);
		const identity = preferredIdentity;
		if (!keyring.identities.some((item) => item.fingerprint === identity)) throw new Error('Choose an available local OpenPGP identity.');
		if (request.sign) {
			const sender = request.sender ? emailAddress(request.sender) : '';
			if (!sender && request.signingFallback !== true) throw new Error('Choose a sender or a fallback signing key.');
			if (sender && !keyring.identities.some((item) => item.fingerprint === identity && item.emails.includes(sender))) {
				throw new Error(`The signing key must match the From address ${sender}.`);
			}
		}
		const encrypted = await native(request.sign ? 'encryptAndSign' : 'encrypt', {
			text: request.text,
			keys: keys.map(({ key, nativeEmail }) => ({ email: nativeEmail, fingerprint: key.fingerprint, armor: key.armor })),
			identity,
			...(request.sign ? { passphrase: request.passphrase } : {}),
		});
		const state = await getRotationState();
		for (let index = 0; index < recipients.length; index++) {
			const email = recipients[index]!;
			const key = keys[index]!.key;
			if (!state.usedKeys[email]) {
				state.usedKeys[email] = key;
				state.trackedFingerprint[email] = key.fingerprint;
			}
		}
		await saveRotationState(state);
		void browser.alarms.create(ROTATION_SOON_ALARM, { delayInMinutes: 2 }).catch(() => {});
		return encrypted;
	}
	if (request.type === 'decrypt') {
		if (typeof request.text !== 'string' || request.text.length > MAX_TEXT) throw new Error('Message is too large.');
		if (request.passphrase !== undefined && (typeof request.passphrase !== 'string' || !request.passphrase || request.passphrase.length > 4096)) throw new Error('Invalid passphrase.');
		return native('decrypt', { text: request.text, passphrase: request.passphrase });
	}
	if (request.type === 'sign') {
		if (typeof request.text !== 'string' || !request.text.trim() || new TextEncoder().encode(request.text).length > MAX_TEXT) throw new Error('Enter a message shorter than 512 KB.');
		if (request.passphrase !== undefined && (typeof request.passphrase !== 'string' || !request.passphrase || request.passphrase.length > 4096)) throw new Error('Invalid passphrase.');
		const sender = emailAddress(request.sender);
		const keyring = await native('keyring') as Keyring;
		if (!keyring.identities.some((key) => key.fingerprint === request.identity && key.emails.includes(sender))) {
			throw new Error(`The signing key must match the From address ${sender}.`);
		}
		return native('sign', { text: request.text, identity: request.identity, passphrase: request.passphrase });
	}
	if (request.type === 'openSigner') {
		if (!/^[0-9a-f-]{36}$/.test(request.id) || !/^(?:[A-F0-9]{40}|[A-F0-9]{64})$/.test(request.identity)) throw new Error('Invalid signing request.');
		if (!senderTabId) throw new Error('Open a webmail draft first.');
		const sender = request.sender ? emailAddress(request.sender) : '';
		const fallback = request.fallback === true && !sender;
		if (!sender && !fallback) throw new Error('The From address is unavailable. Choose a fallback signing key.');
		const keyring = await native('keyring') as Keyring;
		if (!keyring.identities.some((item) => item.fingerprint === request.identity && (fallback || item.emails.includes(sender)))) {
			throw new Error(`The signing key must match the From address ${sender}.`);
		}
		const key = `signer:${request.id}`;
		const mode = request.mode === 'encrypt-sign' ? 'encrypt-sign' : 'sign';
		await browser.storage.session.set({ [key]: { tabId: senderTabId, frameId: senderFrameId, identity: request.identity, sender, fallback, mode, expiresAt: Date.now() + VIEWER_TTL } });
		await browser.alarms.create(key, { delayInMinutes: VIEWER_TTL / 60000 });
		const url = `${new URL('viewer.html', browser.runtime.getURL('/')).href}#sign:${request.id}`;
		try { await browser.windows.create({ url, type: 'popup', width: 440, height: 460 }); }
		catch { await browser.tabs.create({ url }); }
		return true;
	}
	if (request.type === 'signerSession' || request.type === 'signWithPassphrase') {
		if (!/^[0-9a-f-]{36}$/.test(request.id)) throw new Error('Invalid signing session.');
		const key = `signer:${request.id}`;
		const session = (await browser.storage.session.get(key))[key] as { tabId: number; frameId?: number; identity: string; sender: string; fallback: boolean; mode: 'sign' | 'encrypt-sign'; expiresAt: number } | undefined;
		if (!session || session.expiresAt < Date.now()) throw new Error('Signing prompt expired. Open the draft again.');
		const frame = session.frameId === undefined ? undefined : { frameId: session.frameId };
		if (request.type === 'signerSession') {
			const keyring = await native('keyring') as Keyring;
			const identities = keyring.identities
				.filter((item) => session.fallback || item.emails.includes(session.sender))
				.map((item) => ({ fingerprint: item.fingerprint, email: session.fallback ? item.emails[0] || item.label : session.sender, keyId: item.fingerprint.slice(-16) }));
			if (!identities.some((item) => item.fingerprint === session.identity)) throw new Error('The From signing key is no longer available.');
			return { email: session.sender, identity: session.identity, identities, fallback: session.fallback, mode: session.mode };
		}
		if (typeof request.passphrase !== 'string' || (!session.fallback && !request.passphrase) || request.passphrase.length > 4096) throw new Error('Invalid passphrase.');
		if (!/^(?:[A-F0-9]{40}|[A-F0-9]{64})$/.test(request.identity)) throw new Error('Choose a signing key.');
		const keyring = await native('keyring') as Keyring;
		if (!keyring.identities.some((item) => item.fingerprint === request.identity && (session.fallback || item.emails.includes(session.sender)))) {
			throw new Error(`The signing key must match the From address ${session.sender}.`);
		}
		if (session.mode === 'encrypt-sign') {
			const pending = await browser.tabs.sendMessage(session.tabId, { type: 'getSigningEncryptRequest', id: request.id }, frame) as Extract<Request, { type: 'encrypt' }>;
			if (pending?.type !== 'encrypt' || !pending.sign || pending.identity !== session.identity || pending.sender !== session.sender || Boolean(pending.signingFallback) !== session.fallback) {
				throw new Error('The signing request changed. Try again.');
			}
			const tab = await browser.tabs.get(session.tabId);
			const encrypted = await dispatch({ ...pending, identity: request.identity, passphrase: request.passphrase || undefined }, tab.url || '', session.tabId) as string;
			await browser.tabs.sendMessage(session.tabId, { type: 'signedEncryptedPageMessage', id: request.id, encrypted, identity: request.identity }, frame);
		} else {
			const text = await browser.tabs.sendMessage(session.tabId, { type: 'getSigningText', id: request.id }, frame) as string;
			if (!text || new TextEncoder().encode(text).length > MAX_TEXT) throw new Error('Signing draft changed or expired. Try again.');
			const signed = await native('sign', { text, identity: request.identity, passphrase: request.passphrase || undefined }) as string;
			await browser.tabs.sendMessage(session.tabId, { type: 'signedPageMessage', id: request.id, signed, identity: request.identity }, frame);
		}
		await browser.storage.session.remove(key);
		await browser.alarms.clear(key);
		return true;
	}
	if (request.type === 'openViewer') {
		if (!/^[0-9a-f-]{36}$/.test(request.id) || typeof request.text !== 'string' || request.text.length > MAX_TEXT || !request.text.startsWith('-----BEGIN PGP MESSAGE-----')) throw new Error('Expected an armored PGP message.');
		if (!senderTabId) throw new Error('Open the encrypted message in a browser tab first.');
		const id = request.id;
		const key = `viewer:${id}`;
		await browser.storage.session.set({ [key]: { text: request.text, tabId: senderTabId, frameId: senderFrameId, expiresAt: Date.now() + VIEWER_TTL } });
		await browser.alarms.create(key, { delayInMinutes: VIEWER_TTL / 60000 });
		const url = `${new URL('viewer.html', browser.runtime.getURL('/')).href}#${id}`;
		try { await browser.windows.create({ url, type: 'popup', width: 440, height: 320 }); }
		catch { await browser.tabs.create({ url }); }
		return { id };
	}
	if (request.type === 'viewerText') {
		const id = request.id;
		if (!/^[0-9a-f-]{36}$/.test(id)) throw new Error('Invalid viewer session.');
		const key = `viewer:${id}`;
		const session = (await browser.storage.session.get(key))[key] as { text: string; tabId: number; frameId?: number; expiresAt: number } | undefined;
		if (!session || session.expiresAt < Date.now()) throw new Error('Passphrase prompt expired. Open the message again.');
		return session.text;
	}
	if (request.type === 'completeViewer') {
		if (!/^[0-9a-f-]{36}$/.test(request.id) || typeof request.plaintext !== 'string' || request.plaintext.length > MAX_TEXT) throw new Error('Invalid decryption result.');
		const key = `viewer:${request.id}`;
		const session = (await browser.storage.session.get(key))[key] as { text: string; tabId: number; frameId?: number; expiresAt: number } | undefined;
		if (!session || session.expiresAt < Date.now()) throw new Error('Passphrase prompt expired. Open the message again.');
		await browser.tabs.sendMessage(session.tabId, { type: 'decryptedPageMessage', id: request.id, plaintext: request.plaintext },
			session.frameId === undefined ? undefined : { frameId: session.frameId });
		await browser.storage.session.remove(key);
		await browser.alarms.clear(key);
		return true;
	}
	if (request.type === 'icloudEditor') {
		if (!senderTabId || !isIcloudMailApp(senderUrl)) throw new Error('Open the iCloud Mail composer first.');
		const tab = await browser.tabs.get(senderTabId);
		if (!isIcloudMailTab(tab.url || '')) throw new Error('The active tab is not iCloud Mail.');
		if ((request.action === 'write' || request.action === 'write-selection') && (typeof request.text !== 'string' || typeof request.expected !== 'string'
			|| new TextEncoder().encode(request.text).length > MAX_TEXT || new TextEncoder().encode(request.expected).length > MAX_TEXT)) {
			throw new Error('Invalid iCloud Mail editor update.');
		}
		const frames = await browser.webNavigation.getAllFrames({ tabId: senderTabId });
		const editors = frames?.filter((item) => {
			try {
				const url = new URL(item.url);
				return url.protocol === 'https:' && url.hostname === 'www-mail.icloud-sandbox.com'
					&& url.pathname.startsWith('/applications/mail2-rte/');
			} catch { return false; }
		}) || [];
		if (editors.length !== 1) throw new Error(editors.length ? 'Several iCloud editors are open. Close the other drafts and try again.' : 'The iCloud Mail message editor is unavailable.');
		const results = await browser.scripting.executeScript({
			target: { tabId: senderTabId, frameIds: [editors[0]!.frameId] },
			func: (action: 'read' | 'write' | 'read-selection' | 'write-selection', text: string, expected: string) => {
				if (location.hostname !== 'www-mail.icloud-sandbox.com' || !location.pathname.startsWith('/applications/mail2-rte/')) return null;
				const field = document.querySelector<HTMLElement>('[contenteditable="true"], [contenteditable=""]')
					|| (document.body.isContentEditable ? document.body : null);
				if (!field) return null;
				const current = field.innerText || field.textContent || '';
				if (action === 'read') return { text: current };
				const selected = document.getSelection();
				if (action === 'read-selection') {
					return selected?.anchorNode && field.contains(selected.anchorNode) ? { text: selected.toString() } : { text: '' };
				}
				if (action === 'write-selection') {
					if (!selected?.rangeCount || !selected.anchorNode || !field.contains(selected.anchorNode) || selected.toString() !== expected) {
						return { error: 'The selection changed. Select the draft text and try again.' };
					}
					const range = selected.getRangeAt(0);
					range.deleteContents();
					range.insertNode(document.createTextNode(text));
					field.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: text }));
					return (field.innerText || field.textContent || '').includes('-----BEGIN PGP MESSAGE-----')
						? { text } : { error: 'iCloud Mail did not accept the encrypted selection.' };
				}
				if (current !== expected) return { error: 'The draft changed. Review it and try again.' };
				field.focus();
				const selection = document.getSelection();
				const range = document.createRange();
				range.selectNodeContents(field);
				selection?.removeAllRanges();
				selection?.addRange(range);
				let inserted = false;
				try { inserted = document.execCommand('insertText', false, text); }
				catch { /* The editor may require an input event instead. */ }
				if (!inserted) {
					field.textContent = text;
					field.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: text }));
				}
				return (field.innerText || field.textContent || '').includes('-----BEGIN PGP MESSAGE-----')
					? { text: text } : { error: 'iCloud Mail did not accept the encrypted text.' };
			},
			args: [request.action, request.text || '', request.expected || ''],
		});
		const result = results[0]?.result as { text?: string; error?: string } | null | undefined;
		if (!result) throw new Error('The iCloud Mail message editor is unavailable.');
		if (result.error) throw new Error(result.error);
		return result.text || '';
	}
	if (request.type === 'icloudPageContext') {
		const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
		if (!tab?.id || !isIcloudMailTab(tab.url || '')) throw new Error('Open iCloud Mail first.');
		const frameId = await icloudMailFrame(tab.id);
		return browser.tabs.sendMessage(tab.id, { type: 'pageContext' }, { frameId });
	}
	if (request.type === 'pageAction') {
		const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
		if (!tab?.id) throw new Error('Open a web page first.');
		if (isIcloudMailTab(tab.url || '')) {
			let frameId = await icloudMailFrame(tab.id);
			if (request.action === 'decrypt' || request.action === 'decrypt-selection') {
				const frames = await browser.webNavigation.getAllFrames({ tabId: tab.id });
				const messageFrame = frames?.find((item) => {
					try {
						const url = new URL(item.url);
						return url.protocol === 'https:' && url.hostname === 'www-mail.icloud-sandbox.com'
							&& url.pathname.startsWith('/applications/mail2-message/');
					} catch { return false; }
				});
				if (!messageFrame) throw new Error('Open an encrypted message in iCloud Mail first.');
				frameId = messageFrame.frameId;
			}
			await browser.tabs.sendMessage(tab.id, { type: 'pageAction', action: request.action, sign: request.sign }, { frameId });
			return true;
		}
		try {
			await browser.tabs.sendMessage(tab.id, { type: 'pageAction', action: request.action, sign: request.sign });
		} catch (error) {
			if (!/receiving end does not exist|could not establish connection/i.test(error instanceof Error ? error.message : String(error))) throw error;
			await browser.scripting.executeScript({ target: { tabId: tab.id }, func: () => {
				for (const source of document.querySelectorAll<HTMLElement>('[data-onion-pgp]')) {
					const control = source.nextElementSibling;
					if (control?.hasAttribute('data-onion-control')) control.remove();
					source.removeAttribute('data-onion-pgp');
					if (source.style.display === 'none') source.style.display = '';
				}
				document.documentElement.setAttribute('data-onion-manual-recovery', '');
			} });
			await browser.scripting.executeScript({ target: { tabId: tab.id }, files: ['/content-scripts/content.js'] });
			await browser.tabs.sendMessage(tab.id, { type: 'pageAction', action: request.action, sign: request.sign });
		}
		return true;
	}
	throw new Error('Unknown request.');
}

export default defineBackground(() => {
	const stageComposeLink = (details: { frameId: number; tabId: number; url: string }): void => {
		if (details.frameId !== 0 || details.tabId < 0) return;
		let compose;
		try { compose = roundcubeComposeLink(details.url); }
		catch { return; }
		const slot = compose ? roundcubeLinkSlot(details.tabId) : providerLinkSlot(details.tabId);
		if (!compose) {
			try { compose = providerComposeLink(details.url); }
			catch { return; }
		}
		if (!compose) return;
		void browser.storage.session.set({ [slot]: {
			keyUrl: compose.keyUrl,
			recipients: compose.recipients,
			origin: new URL(details.url).origin,
			expires: Date.now() + ROUNDCUBE_LINK_TTL,
		} satisfies RoundcubeLinkRecord }).catch(() => {});
	};
	browser.webNavigation.onBeforeNavigate.addListener(stageComposeLink);
	browser.webNavigation.onHistoryStateUpdated.addListener(stageComposeLink);
	void browser.alarms.get(ROTATION_ALARM).then((alarm) => {
		if (!alarm) return browser.alarms.create(ROTATION_ALARM, { delayInMinutes: 2, periodInMinutes: 240 });
	}).catch(() => {});
	browser.alarms.onAlarm.addListener((alarm) => {
		if (alarm.name.startsWith('viewer:') || alarm.name.startsWith('signer:')) { void browser.storage.session.remove(alarm.name); return; }
		if (alarm.name === ROTATION_ALARM || alarm.name === ROTATION_SOON_ALARM) void runRotationScan().catch(() => {});
	});
	void updateRotationBadge().catch(() => {});
	browser.runtime.onMessage.addListener(async (input: unknown, sender): Promise<Response> => {
		try {
			if (!input || typeof input !== 'object' || !('type' in input)) throw new Error('Invalid request.');
			const request = input as Request;
			const fromWebPage = Boolean(sender.tab && sender.url?.startsWith('https://'));
			if (sender.tab && !fromWebPage && !sender.url?.startsWith(browser.runtime.getURL('/'))) throw new Error('Only HTTPS pages are supported.');
			if (fromWebPage && ['providers', 'providerDiagnostics', 'savePreferences', 'preferences', 'keyring', 'inspect', 'siteKey', 'rotationAlerts', 'checkRotations', 'resolveRotation', 'viewerText', 'completeViewer', 'pageAction', 'icloudPageContext', 'signerSession', 'signWithPassphrase'].includes(request.type)) {
				throw new Error('This action is only available in the extension.');
			}
			return { ok: true, data: await dispatch(request, sender.url, sender.tab?.id, sender.frameId) };
		} catch (error) {
			return { ok: false, error: error instanceof Error ? error.message : String(error),
				code: error instanceof Error ? (error as Error & { code?: string }).code : undefined };
		}
	});
});
