import { browser } from 'wxt/browser';
import { initProviders, readProviders, scanProviders } from './providers';
import { send } from '../../lib/client';
import { nativeSetupCommand } from '../../lib/native-setup';
import { KEY_SOURCE_LABELS, KEY_SOURCES } from '../../lib/key-sources';
import { defaultsFirst, serverLabel, serverUrl } from '../../lib/key-servers';
import type { NativeBrowser, NativeSystem } from '../../lib/native-setup';
import type { KeySource, Keyring, Preferences } from '../../lib/types';
import type { RotationAlert } from '../../lib/rotations';

const status = document.querySelector<HTMLElement>('#status')!;
const connection = document.querySelector<HTMLDetailsElement>('#connection')!;
const connectionState = document.querySelector<HTMLElement>('#connection-state')!;
const connectionSummary = document.querySelector<HTMLElement>('#connection-summary')!;
const utilityPanels = document.querySelector<HTMLElement>('#utility-panels')!;
const extensionId = document.querySelector<HTMLElement>('#extension-id')!;
const extensionVersion = document.querySelector<HTMLElement>('#extension-version')!;
const installSystem = document.querySelector<HTMLSelectElement>('#install-system')!;
const installBrowser = document.querySelector<HTMLSelectElement>('#install-browser')!;
const setupCommand = document.querySelector<HTMLTextAreaElement>('#setup-command')!;
const identitySelect = document.querySelector<HTMLSelectElement>('#identity')!;
const identityDetail = document.querySelector<HTMLElement>('#identity-detail')!;
const servers = document.querySelector<HTMLElement>('#servers')!;
const keySources = document.querySelector<HTMLElement>('#key-sources')!;
const addKeySource = document.querySelector<HTMLSelectElement>('#add-key-source')!;
const rotationList = document.querySelector<HTMLElement>('#rotation-alerts')!;
const rotationStatus = document.querySelector<HTMLElement>('#rotation-status')!;
let preferences: Preferences;
let keyring: Keyring | null = null;
const currentBrowser: NativeBrowser = import.meta.env.FIREFOX ? 'firefox' : /Edg\//.test(navigator.userAgent) ? 'edge' : 'chrome';

function report(error: unknown): void {
	status.textContent = error instanceof Error ? error.message : String(error);
}

function currentSystem(): NativeSystem {
	const hints = navigator as Navigator & { userAgentData?: { platform?: string } };
	const platform = `${hints.userAgentData?.platform || navigator.platform} ${navigator.userAgent}`.toLowerCase();
	if (/win32|windows|win64/.test(platform)) return 'windows';
	if (/macintosh|mac os|macintel|macos/.test(platform)) return 'macos';
	return 'linux';
}

function renderSetupCommand(): void {
	const system = installSystem.value as NativeSystem;
	const releaseTag = import.meta.env.WXT_NATIVE_RELEASE || '';
	document.querySelector('#install-method')!.textContent = releaseTag
		? 'The script downloads the ' + releaseTag + ' connector, checks its SHA-256 checksum and registers it for your account.'
		: 'Run this development script from the project folder with the connector archive and checksum in dist.';
	const selectedBrowser = installBrowser.value as NativeBrowser;
	const otherBrowser = selectedBrowser !== 'auto' && currentBrowser === 'firefox' && selectedBrowser !== 'firefox';
	document.querySelector<HTMLElement>('#install-browser-note')!.hidden = !otherBrowser;
	try {
		if (otherBrowser) throw new Error('Open Onion Email Settings in the selected browser to copy its setup script.');
		setupCommand.value = nativeSetupCommand(system, selectedBrowser, browser.runtime.id, releaseTag, import.meta.env.WXT_NATIVE_SHA256);
		document.querySelector<HTMLButtonElement>('#copy-setup-command')!.disabled = false;
	} catch (error) {
		setupCommand.value = error instanceof Error ? error.message : 'Connector unavailable. Update Onion Email and try again.';
		document.querySelector<HTMLButtonElement>('#copy-setup-command')!.disabled = true;
	}
	document.querySelector<HTMLElement>('#command-instruction')!.textContent = system === 'windows'
		? 'Paste the whole script into Windows PowerShell.'
		: 'Paste the whole script into Terminal.';
}

async function copySetting(value: string, button: HTMLButtonElement, label: string): Promise<void> {
	try {
		await navigator.clipboard.writeText(value);
		button.replaceChildren(icon('check'), document.createTextNode('Copied'));
		setTimeout(() => button.replaceChildren(icon('copy'), document.createTextNode(label)), 2200);
	} catch (error) { report(error); }
}

function icon(name: string): HTMLImageElement {
	const image = document.createElement('img');
	image.src = `/lucide/${name}.svg`;
	image.alt = '';
	image.className = 'icon';
	return image;
}

function button(label: string, iconName: string, action: () => void, title = label): HTMLButtonElement {
	const element = document.createElement('button');
	element.type = 'button';
	element.title = title;
	element.setAttribute('aria-label', title);
	element.append(document.createTextNode(label), icon(iconName));
	element.addEventListener('click', action);
	return element;
}

function primaryLabel(): string {
	const key = keyring?.identities.find((item) => item.fingerprint === keyring?.defaultFingerprint);
	return key ? `Primary local key — ${key.label || key.emails[0] || key.fingerprint}` : 'Primary local key';
}

function identityOptions(select: HTMLSelectElement, current: string): void {
	select.replaceChildren();
	const primary = document.createElement('option');
	primary.value = '';
	primary.textContent = keyring ? primaryLabel() : 'Connect a local client to load keys';
	select.append(primary);
	for (const key of keyring?.identities ?? []) {
		const option = document.createElement('option');
		option.value = key.fingerprint;
		option.textContent = `${key.version ? `v${key.version} · ` : ''}${key.label || key.emails[0] || 'Unnamed key'} · ${key.fingerprint.slice(-16)}`;
		select.append(option);
	}
	select.disabled = !keyring?.identities.length;
	if (current && !keyring?.identities.some(item => item.fingerprint === current)) {
		select.add(new Option('Saved key unavailable · ' + current.slice(-16), current));
	}
	select.value = current;
}

function updateIdentityDetail(): void {
	const fingerprint = identitySelect.value || keyring?.defaultFingerprint || '';
	const key = keyring?.identities.find(item => item.fingerprint === fingerprint);
	if (key?.version && key.pqEncryption !== undefined && key.pqSignatures !== undefined) {
		const pq = key.pqEncryption && key.pqSignatures ? 'PQ encryption and signatures'
			: key.pqEncryption ? 'PQ encryption only' : key.pqSignatures ? 'PQ signatures only' : 'No PQ support';
		identityDetail.textContent = `v${key.version} · ${pq} · Fingerprint ${fingerprint}`;
		return;
	}
	identityDetail.textContent = fingerprint
		? key
			? 'Fingerprint ' + fingerprint
			: 'Your saved identity is unavailable. Select a key from the enabled applications and save again.'
		: keyring?.identities.length ? 'Choose a key compatible with your outgoing rules.' : 'No local secret keys found.';
}

function renderServers(): void {
	servers.replaceChildren();
	preferences.keyServers.forEach((server, index) => {
		const row = document.createElement('div');
		row.className = 'item';
		const name = document.createElement('div');
		name.className = 'item-main';
		name.textContent = serverLabel(server);
		const actions = document.createElement('div');
		actions.className = 'item-actions';
		const up = button('', 'arrow-up', () => move(index, -1), `Move ${server} up`);
		const down = button('', 'arrow-down', () => move(index, 1), `Move ${server} down`);
		up.disabled = index === 0;
		down.disabled = index === preferences.keyServers.length - 1;
		actions.append(up, down, button('', 'trash-2', () => {
			if (preferences.keyServers.length === 1) return report(new Error('Keep at least one server.'));
			preferences.keyServers.splice(index, 1);
			renderServers();
		}, `Remove ${server}`));
		row.append(name, actions);
		servers.append(row);
	});
}

function move(index: number, offset: number): void {
	const target = index + offset;
	if (target < 0 || target >= preferences.keyServers.length) return;
	[preferences.keyServers[index], preferences.keyServers[target]] = [preferences.keyServers[target]!, preferences.keyServers[index]!];
	renderServers();
}

function renderKeySources(): void {
	keySources.replaceChildren();
	preferences.keyDetectionOrder.forEach((source, index) => {
		const row = document.createElement('div');
		row.className = 'item';
		const name = document.createElement('div');
		name.className = 'item-main';
		name.textContent = `${index + 1}. ${KEY_SOURCE_LABELS[source]}`;
		const actions = document.createElement('div');
		actions.className = 'item-actions';
		const up = button('', 'arrow-up', () => {
			[preferences.keyDetectionOrder[index - 1], preferences.keyDetectionOrder[index]] = [source, preferences.keyDetectionOrder[index - 1]!];
			renderKeySources();
		}, `Move ${KEY_SOURCE_LABELS[source]} up`);
		const down = button('', 'arrow-down', () => {
			[preferences.keyDetectionOrder[index], preferences.keyDetectionOrder[index + 1]] = [preferences.keyDetectionOrder[index + 1]!, source];
			renderKeySources();
		}, `Move ${KEY_SOURCE_LABELS[source]} down`);
		up.disabled = index === 0;
		down.disabled = index === preferences.keyDetectionOrder.length - 1;
		actions.append(up, down, button('', 'trash-2', () => {
			if (preferences.keyDetectionOrder.length === 1) return report(new Error('Keep at least one key detection source.'));
			preferences.keyDetectionOrder.splice(index, 1);
			renderKeySources();
		}, `Remove ${KEY_SOURCE_LABELS[source]}`));
		row.append(name, actions);
		keySources.append(row);
	});
	addKeySource.replaceChildren();
	for (const source of KEY_SOURCES.filter((item) => !preferences.keyDetectionOrder.includes(item))) {
		const option = document.createElement('option');
		option.value = source;
		option.textContent = KEY_SOURCE_LABELS[source];
		addKeySource.append(option);
	}
	addKeySource.disabled = !addKeySource.options.length;
	document.querySelector<HTMLButtonElement>('#add-key-source-button')!.disabled = addKeySource.disabled;
}

async function resolveRotation(alert: RotationAlert, action: 'use-new' | 'keep-current'): Promise<void> {
	try {
		await send({ type: 'resolveRotation', email: alert.email, action });
		await refreshRotations();
		rotationStatus.textContent = action === 'use-new' ? `New key accepted for ${alert.email}.` : `Keeping the current key for ${alert.email}.`;
	} catch (error) { rotationStatus.textContent = error instanceof Error ? error.message : String(error); }
}

async function refreshRotations(): Promise<void> {
	const alerts = await send<RotationAlert[]>({ type: 'rotationAlerts' });
	rotationList.replaceChildren();
	if (!alerts.length) {
		rotationStatus.textContent ||= 'No unresolved key rotation alerts.';
		return;
	}
	rotationStatus.textContent = `${alerts.length} key change${alerts.length === 1 ? '' : 's'} need review.`;
	for (const alert of alerts) {
		const row = document.createElement('div');
		row.className = 'item';
		const main = document.createElement('div');
		main.className = 'item-main';
		const heading = document.createElement('strong');
		heading.textContent = alert.email;
		const old = document.createElement('code');
		old.textContent = `Previously used: ${alert.currentFingerprint}`;
		const next = document.createElement('code');
		next.textContent = `Published: ${alert.candidate.fingerprint}`;
		const source = document.createElement('small');
		source.textContent = `Found on ${serverLabel(alert.candidate.server)} · ${new Date(alert.detectedAt).toLocaleString()}`;
		main.append(heading, old, next, source);
		const actions = document.createElement('div');
		actions.className = 'item-actions';
		actions.append(
			button('Use new key', 'check', () => { void resolveRotation(alert, 'use-new'); }, `Use verified new key for ${alert.email}`),
			button('Keep current key', 'shield-check', () => { void resolveRotation(alert, 'keep-current'); }),
		);
		row.append(main, actions);
		rotationList.append(row);
	}
}

async function save(): Promise<void> {
	preferences.providers = readProviders();
	if (!identitySelect.disabled) preferences.defaultIdentity = identitySelect.value;
	preferences.autoDecrypt = document.querySelector<HTMLInputElement>('#auto-decrypt')!.checked;
	preferences.showEncryptOnlyForOnion = document.querySelector<HTMLInputElement>('#encrypt-only-onion')!.checked;
	preferences.attachPublicKey = document.querySelector<HTMLInputElement>('#attach-public-key')!.checked;
	await send({ type: 'savePreferences', preferences });
	await refresh();
	status.textContent = 'Settings saved.';
}

function showConnectionFailure(error: unknown, message = 'OpenPGP unavailable. Check the local client and native host registration for this browser.'): void {
	keyring = null;
	identityOptions(identitySelect, '');
	connection.classList.add('unavailable');
	connectionSummary.textContent = 'Needs setup';
	connectionState.querySelector('span')!.textContent = `${message} ${error instanceof Error ? error.message : String(error)}`;
	connectionState.querySelector('img')!.src = '/lucide/triangle-alert.svg';
	document.querySelector('.page-header')!.after(connection);
	connection.open = true;
	connection.hidden = false;
}

async function refresh(selected = preferences.defaultIdentity): Promise<void> {
	try {
		keyring = await send<Keyring>({ type: 'keyring' });
		identityOptions(identitySelect, selected);
		updateIdentityDetail();
		connection.classList.remove('unavailable');
		connectionSummary.textContent = 'Connected';
		connectionState.querySelector('span')!.textContent = `${keyring.gpgVersion} connected · ${keyring.identities.length} secret keys`;
		connectionState.querySelector('img')!.src = '/lucide/circle-check.svg';
		if (connection.parentElement !== utilityPanels) {
			utilityPanels.prepend(connection);
			connection.open = false;
		}
		connection.hidden = false;
		status.textContent = '';
	} catch (error) {
		showConnectionFailure(error);
	}
}

async function init(): Promise<void> {
	try {
		extensionId.textContent = browser.runtime.id;
		extensionVersion.textContent = browser.runtime.getManifest().version;
		installSystem.value = currentSystem();
		installBrowser.value = 'auto';
		renderSetupCommand();
		preferences = await send<Preferences>({ type: 'preferences' });
		initProviders(preferences.providers, report, rescan);
		await scanProviders(true).catch(report);
		document.querySelector<HTMLInputElement>('#auto-decrypt')!.checked = preferences.autoDecrypt;
		document.querySelector<HTMLInputElement>('#encrypt-only-onion')!.checked = preferences.showEncryptOnlyForOnion;
		document.querySelector<HTMLInputElement>('#attach-public-key')!.checked = preferences.attachPublicKey;
		renderServers();
		renderKeySources();
		await refresh();
		await refreshRotations();
	} catch (error) {
		report(error);
		if (connection.hidden) showConnectionFailure(error, 'Could not complete the connection check.');
	}
}

installSystem.addEventListener('change', renderSetupCommand);
installBrowser.addEventListener('change', renderSetupCommand);
document.querySelector<HTMLButtonElement>('#copy-extension-id')!.addEventListener('click', (event) => {
	void copySetting(browser.runtime.id, event.currentTarget as HTMLButtonElement, 'Copy ID');
});
document.querySelector<HTMLButtonElement>('#copy-setup-command')!.addEventListener('click', (event) => {
	void copySetting(setupCommand.value, event.currentTarget as HTMLButtonElement, 'Copy script');
});

document.querySelector('#check-rotations')!.addEventListener('click', async () => {
	rotationStatus.textContent = 'Checking published keys…';
	try {
		const result = await send<{ alerts: RotationAlert[]; checked: number; unavailable: number }>({ type: 'checkRotations' });
		await refreshRotations();
		if (!result.alerts.length) rotationStatus.textContent = `Checked ${result.checked} used keys. No changes found.${result.unavailable ? ` ${result.unavailable} could not be checked.` : ''}`;
	} catch (error) { rotationStatus.textContent = error instanceof Error ? error.message : String(error); }
});
identitySelect.addEventListener('change', updateIdentityDetail);
async function rescan() {
	const selected = identitySelect.disabled ? preferences.defaultIdentity : identitySelect.value;
	await scanProviders(true);
	await refresh(selected);
}
document.querySelector('#scan')!.addEventListener('click', () => { rescan().catch(report); });
document.querySelector('#refresh')!.addEventListener('click', () => { rescan().catch(report); });
document.querySelector('#default-servers')!.addEventListener('click', () => {
	preferences.keyServers = defaultsFirst(preferences.keyServers);
	renderServers();
	status.textContent = 'Default servers listed first. Save settings to apply.';
});
document.querySelector('#add-server')!.addEventListener('click', () => {
	try {
		const input = document.querySelector<HTMLInputElement>('#new-server')!;
		const server = serverUrl(input.value);
		if (!preferences.keyServers.includes(server)) preferences.keyServers.push(server);
		input.value = '';
		renderServers();
	} catch (error) { report(error); }
});
document.querySelector('#add-key-source-button')!.addEventListener('click', () => {
	const source = addKeySource.value as KeySource;
	if (!source || preferences.keyDetectionOrder.includes(source)) return;
	preferences.keyDetectionOrder.push(source);
	renderKeySources();
});
document.querySelector('#save')!.addEventListener('click', () => { save().catch(report); });
void init();
