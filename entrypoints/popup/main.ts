import { browser } from 'wxt/browser';
import { send } from '../../lib/client';
import { serverLabel } from '../../lib/key-servers';
import { decryptWithPassphrase } from '../../lib/passphrase-prompt';
import { isMailProviderUrl } from '../../lib/mail-providers';
import { recipientAccessNote, recipientTargets } from '../../lib/recipient-targets';
import { publicKeyLabel } from '../../lib/public-key-label';
import type { Identity, KeyDiscoveryContext, KeyReferenceValidation, PageContext, RecipientKeyOverride } from '../../lib/types';

const input = document.querySelector<HTMLTextAreaElement>('#text')!;
const status = document.querySelector<HTMLElement>('#status')!;
const toolkitRecipients = document.querySelector<HTMLInputElement>('#toolkit-recipients')!;
const toolkitTarget = document.querySelector<HTMLSelectElement>('#toolkit-target')!;
const toolkitAccessNote = document.querySelector<HTMLElement>('#toolkit-access-note')!;
const toolkitReference = document.querySelector<HTMLInputElement>('#toolkit-reference')!;
const toolkitPasteReference = document.querySelector<HTMLButtonElement>('#toolkit-paste-reference')!;
const toolkitReferenceStatus = document.querySelector<HTMLElement>('#toolkit-reference-status')!;
const toolkitFile = document.querySelector<HTMLInputElement>('#toolkit-file')!;
const toolkitKeyNote = document.querySelector<HTMLElement>('#toolkit-key-note')!;
const toolkitKeyPicker = document.querySelector<HTMLElement>('#toolkit-key-picker')!;
const toolkitKeySearch = document.querySelector<HTMLInputElement>('#toolkit-key-search')!;
const toolkitKeyMenu = document.querySelector<HTMLElement>('#toolkit-key-menu')!;
const homeView = document.querySelector<HTMLElement>('#home-view')!;
const signAlso = document.querySelector<HTMLInputElement>('#sign-also')!;
const toolkitView = document.querySelector<HTMLElement>('#toolkit-view')!;
const header = document.querySelector<HTMLElement>('main > header')!;
const passphraseForm = document.querySelector<HTMLFormElement>('#passphrase-form')!;
let toolkitTimer: number | undefined;
let toolkitEpoch = 0;
let localPublicKeys: Identity[] = [];
let toolkitDiscovery: KeyDiscoveryContext = {};
let detectedKey: (Identity & { server: string }) | null = null;
let selectedRecipientKey: { source: 'detected' | 'local'; fingerprint: string } | null = null;
let keyLookupVersion = 0;
let keyLookupTimer: number | undefined;
let referenceValidationVersion = 0;
let referenceValidationTimer: number | undefined;
const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;

function recipients(): string[] {
	return [...new Set((toolkitRecipients.value.match(EMAIL) || []).map((email) => email.toLowerCase()))];
}

function validatedRecipients(): string[] {
	const remaining = toolkitRecipients.value.replace(EMAIL, '').replace(/[,;\s]+/g, '');
	if (remaining) throw new Error('Enter complete recipient email addresses separated by commas.');
	return recipients();
}

function renderTargets(): void {
	const emails = recipients();
	const previous = toolkitTarget.value;
	toolkitTarget.replaceChildren();
	const primary = document.createElement('option');
	primary.value = 'primary';
	primary.textContent = emails[0] ? `Primary — ${emails[0]}` : 'Primary recipient';
	toolkitTarget.append(primary);
	if (emails.length > 1) {
		const others = document.createElement('optgroup');
		others.label = 'Other recipients';
		for (const email of emails.slice(1)) {
			const option = document.createElement('option');
			option.value = `email:${email}`;
			option.textContent = email;
			others.append(option);
		}
		toolkitTarget.append(others);
	}
	toolkitTarget.value = [...toolkitTarget.options].some((option) => option.value === previous) ? previous : 'primary';
	toolkitAccessNote.textContent = recipientAccessNote(emails, toolkitTarget.value);
	toolkitAccessNote.hidden = emails.length < 2;
	(document.querySelector<HTMLLabelElement>('label[for="toolkit-target"]')!).hidden = emails.length < 2;
	toolkitTarget.hidden = emails.length < 2;
}

function selectedEmail(): string {
	const emails = recipients();
	return emails.length ? recipientTargets(emails, toolkitTarget.value)[0]! : '';
}

function closeKeyMenu(): void {
	toolkitKeyMenu.hidden = true;
	toolkitKeySearch.setAttribute('aria-expanded', 'false');
}

function renderKeyMenu(): void {
	toolkitKeyMenu.replaceChildren();
	const email = selectedEmail();
	const query = selectedRecipientKey ? '' : toolkitKeySearch.value.trim().toLowerCase();
	let count = 0;
	const groups: [string, Identity[]][] = [
		['Detected key', detectedKey ? [detectedKey] : []],
		['Matching local keys', localPublicKeys.filter((key) => key.emails.includes(email))],
		['Other local keys', localPublicKeys.filter((key) => !key.emails.includes(email))],
	];
	for (const [heading, keys] of groups) {
		const found = keys.filter((key) => `${key.label} ${key.emails.join(' ')} ${key.fingerprint}`.toLowerCase().includes(query));
		if (!found.length) continue;
		const caption = document.createElement('div');
		caption.className = 'key-picker-heading';
		caption.textContent = heading;
		toolkitKeyMenu.append(caption);
		for (const key of found) {
			const button = document.createElement('button');
			button.type = 'button';
			button.className = 'key-picker-option';
			button.setAttribute('role', 'option');
			button.textContent = publicKeyLabel(key, localPublicKeys, email);
			button.disabled = !key.emails.length;
			button.addEventListener('click', () => {
				selectedRecipientKey = { source: heading === 'Detected key' ? 'detected' : 'local', fingerprint: key.fingerprint };
				toolkitKeySearch.value = publicKeyLabel(key, localPublicKeys, email);
				toolkitReference.value = '';
				validateToolkitReference();
				toolkitFile.value = '';
				toolkitKeyNote.textContent = heading === 'Detected key' ? `Found using ${serverLabel(detectedKey?.server || 'the configured key sources')}.`
					: key.emails.includes(email) ? 'Using the selected local public key.' : `This key is not labelled for ${email}. Only its private-key holder can decrypt the message.`;
				closeKeyMenu();
			});
			toolkitKeyMenu.append(button);
			count++;
		}
	}
	if (!count) {
		const empty = document.createElement('div');
		empty.className = 'key-picker-heading';
		empty.textContent = email ? 'No matching local keys' : 'Enter a recipient first';
		toolkitKeyMenu.append(empty);
	}
}

function selectDetectedKey(): void {
	const email = selectedEmail();
	if (toolkitReference.value.trim() || toolkitFile.files?.length) {
		selectedRecipientKey = null;
		toolkitKeySearch.value = '';
		toolkitKeyNote.textContent = toolkitReference.value.trim() ? 'Using the supplied public key location.' : 'Using the selected public key file.';
		return;
	}
	if (document.activeElement === toolkitKeySearch && toolkitKeySearch.value.trim() && !selectedRecipientKey) return;
	if (detectedKey) {
		selectedRecipientKey = { source: 'detected', fingerprint: detectedKey.fingerprint };
		toolkitKeySearch.value = publicKeyLabel(detectedKey, localPublicKeys, email);
		toolkitKeyNote.textContent = `Found using ${serverLabel(detectedKey.server)}.`;
	} else {
		const local = localPublicKeys.find((key) => key.emails.includes(email));
		selectedRecipientKey = local ? { source: 'local', fingerprint: local.fingerprint } : null;
		toolkitKeySearch.value = local ? publicKeyLabel(local, localPublicKeys, email) : '';
		toolkitKeyNote.textContent = local ? 'Matching local public key selected.' : email ? 'No key found automatically. Choose a local key, URL, or file.' : 'Enter a recipient to find their public key.';
	}
	toolkitKeySearch.placeholder = email ? 'Search local public keys' : 'Enter a recipient to find a key';
}

function refreshRecipientKey(): void {
	const email = selectedEmail();
	const version = ++keyLookupVersion;
	clearTimeout(keyLookupTimer);
	detectedKey = null;
	selectedRecipientKey = null;
	toolkitKeySearch.value = '';
	closeKeyMenu();
	if (!email) { selectDetectedKey(); return; }
	toolkitKeyNote.textContent = `Looking up a key for ${email}…`;
	keyLookupTimer = window.setTimeout(async () => {
		try {
			const key = await send<Identity & { server: string }>({ type: 'lookupCandidate', email, discovery: toolkitDiscovery });
			if (version !== keyLookupVersion || toolkitView.hidden) return;
			detectedKey = key;
		} catch { if (version !== keyLookupVersion || toolkitView.hidden) return; }
		selectDetectedKey();
	}, 350);
}

function validateToolkitReference(): void {
	const reference = toolkitReference.value.trim();
	const email = selectedEmail();
	const version = ++referenceValidationVersion;
	clearTimeout(referenceValidationTimer);
	if (!reference) { toolkitReferenceStatus.textContent = ''; toolkitReferenceStatus.hidden = true; return; }
	toolkitReferenceStatus.hidden = false;
	toolkitReferenceStatus.style.color = 'var(--status-muted)';
	toolkitReferenceStatus.textContent = email ? 'Checking for a matching public key…' : 'Enter a recipient to check this key.';
	if (!email) return;
	referenceValidationTimer = window.setTimeout(async () => {
		try {
			const result = await send<KeyReferenceValidation>({ type: 'validateKeyReference', email, reference });
			if (version !== referenceValidationVersion || toolkitView.hidden) return;
			toolkitReferenceStatus.style.color = result.matched ? 'var(--status-ok)' : 'var(--status-error)';
			toolkitReferenceStatus.textContent = result.matched
				? `Public key found for ${email}${result.fingerprint ? ` · ${result.fingerprint.slice(-16)}` : ''}.`
				: `A public key was found, but it does not contain ${email}.`;
		} catch (error) {
			if (version !== referenceValidationVersion || toolkitView.hidden) return;
			toolkitReferenceStatus.style.color = 'var(--status-error)';
			toolkitReferenceStatus.textContent = error instanceof Error ? error.message : String(error);
		}
	}, 500);
}

async function fileData(file: File): Promise<string> {
	if (file.size > 512 * 1024) throw new Error('Public key file exceeds 512 KB.');
	const bytes = new Uint8Array(await file.arrayBuffer());
	let binary = '';
	for (let offset = 0; offset < bytes.length; offset += 8192) binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
	return btoa(binary);
}

function clearToolkit(message = ''): void {
	toolkitEpoch++;
	keyLookupVersion++;
	clearTimeout(keyLookupTimer);
	referenceValidationVersion++;
	clearTimeout(referenceValidationTimer);
	clearTimeout(toolkitTimer);
	input.value = '';
	toolkitRecipients.value = '';
	toolkitTarget.value = 'primary';
	renderTargets();
	toolkitDiscovery = {};
	detectedKey = null;
	selectedRecipientKey = null;
	toolkitKeySearch.value = '';
	closeKeyMenu();
	toolkitReference.value = '';
	toolkitReferenceStatus.textContent = '';
	toolkitReferenceStatus.hidden = true;
	toolkitFile.value = '';
	toolkitKeyNote.textContent = 'Enter a recipient to find their public key.';
	if (!passphraseForm.hidden) passphraseForm.querySelector<HTMLButtonElement>('[data-passphrase-cancel]')?.click();
	passphraseForm.reset();
	status.textContent = message;
}

function touchToolkit(): void {
	if (toolkitView.hidden) return;
	clearTimeout(toolkitTimer);
	toolkitTimer = window.setTimeout(() => clearToolkit('Toolkit cleared after five minutes of inactivity.'), 5 * 60 * 1000);
}

async function pageContext(): Promise<{ tabUrl: string; context: PageContext }> {
	const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
	const tabUrl = tab?.url?.startsWith('https://') ? tab.url : '';
	const empty: PageContext = { recipients: [], body: '', selection: '', keyReference: '', sendMenuAvailable: false };
	if (!tab?.id || !tabUrl) return { tabUrl, context: empty };
	const url = new URL(tabUrl);
	const icloud = ['icloud.com', 'www.icloud.com'].includes(url.hostname) && (url.pathname === '/mail' || url.pathname.startsWith('/mail/'));
	const received = await (icloud
		? send<PageContext>({ type: 'icloudPageContext' })
		: browser.tabs.sendMessage(tab.id, { type: 'pageContext' })).catch(() => empty) as PageContext | undefined;
	const context = received?.recipients && typeof received.body === 'string' ? received : empty;
	const key = new URL(tabUrl).searchParams.get('key')?.trim();
	if (key && /^https:\/\//i.test(key) && !context.keyReference) context.keyReference = key;
	return { tabUrl, context };
}

async function openToolkit(action?: 'encrypt' | 'decrypt' | 'encrypt-selection' | 'decrypt-selection', fallbackError?: string): Promise<void> {
	clearToolkit();
	homeView.hidden = true;
	toolkitView.hidden = false;
	header.hidden = true;
	touchToolkit();
	const epoch = toolkitEpoch;
	try {
		const { context } = await pageContext();
		if (epoch !== toolkitEpoch || toolkitView.hidden) return;
		toolkitRecipients.value = context.recipients.join(', ');
		renderTargets();
		toolkitDiscovery = { keyReference: context.keyReference || undefined };
		input.value = action?.endsWith('selection') ? context.selection : action ? context.body || context.selection : context.selection || context.body;
		refreshRecipientKey();
		const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
		if (tab?.id && tab.url?.startsWith('https://')) {
			void browser.tabs.sendMessage(tab.id, { type: 'pageDiscoveryContext' }).then((discovery: KeyDiscoveryContext) => {
				if (epoch !== toolkitEpoch || toolkitView.hidden) return;
				toolkitDiscovery = discovery;
				if (selectedRecipientKey?.source !== 'local' && !toolkitReference.value.trim() && !toolkitFile.files?.length) refreshRecipientKey();
			}).catch(() => {});
		}
	} catch { /* Manual entry remains available when the page cannot be read. */ }
	if (epoch === toolkitEpoch) status.textContent = fallbackError ? `Page action unavailable. Use the toolkit: ${fallbackError}` : '';
	input.focus();
}

document.querySelector('#open-toolkit')!.addEventListener('click', () => { void openToolkit(); });

document.querySelector('#back')!.addEventListener('click', () => {
	clearToolkit();
	toolkitView.hidden = true;
	homeView.hidden = false;
	header.hidden = false;
});

for (const eventName of ['input', 'change', 'pointerdown', 'keydown']) toolkitView.addEventListener(eventName, touchToolkit);
toolkitRecipients.addEventListener('input', () => { renderTargets(); refreshRecipientKey(); validateToolkitReference(); });
toolkitRecipients.addEventListener('change', () => { renderTargets(); refreshRecipientKey(); validateToolkitReference(); });
toolkitTarget.addEventListener('change', () => {
	toolkitAccessNote.textContent = recipientAccessNote(recipients(), toolkitTarget.value);
	refreshRecipientKey();
	validateToolkitReference();
});
toolkitReference.addEventListener('input', () => {
	if (toolkitReference.value.trim()) toolkitFile.value = '';
	selectedRecipientKey = null;
	toolkitKeySearch.value = '';
	toolkitKeyNote.textContent = toolkitReference.value.trim() ? 'This location will be checked for the selected recipient when encrypting.' : 'Choose a detected or local key, URL, or file.';
	validateToolkitReference();
});
toolkitFile.addEventListener('change', () => {
	if (toolkitFile.files?.length) toolkitReference.value = '';
	selectedRecipientKey = null;
	toolkitKeySearch.value = '';
	toolkitKeyNote.textContent = toolkitFile.files?.length ? 'This file will be checked for the selected recipient when encrypting.' : 'Choose a detected or local key, URL, or file.';
	validateToolkitReference();
});
toolkitPasteReference.addEventListener('click', async () => {
	try {
		const value = (await navigator.clipboard.readText()).trim();
		if (!value) throw new Error('The clipboard is empty.');
		toolkitReference.value = value;
		toolkitReference.dispatchEvent(new Event('input', { bubbles: true }));
	} catch (error) {
		toolkitReferenceStatus.hidden = false;
		toolkitReferenceStatus.style.color = 'var(--status-error)';
		toolkitReferenceStatus.textContent = error instanceof Error ? error.message : 'Could not read the clipboard.';
	}
});
toolkitKeySearch.addEventListener('focus', () => { renderKeyMenu(); toolkitKeyMenu.hidden = false; toolkitKeySearch.setAttribute('aria-expanded', 'true'); });
toolkitKeySearch.addEventListener('input', () => { selectedRecipientKey = null; toolkitKeyNote.textContent = 'Choose a key from the list or use automatic lookup.'; renderKeyMenu(); toolkitKeyMenu.hidden = false; toolkitKeySearch.setAttribute('aria-expanded', 'true'); });
toolkitKeySearch.addEventListener('keydown', (event) => {
	if (event.key === 'Escape') { event.preventDefault(); closeKeyMenu(); toolkitKeySearch.blur(); }
	if (event.key === 'Enter' && !toolkitKeyMenu.hidden) {
		event.preventDefault();
		toolkitKeyMenu.querySelector<HTMLButtonElement>('.key-picker-option:not(:disabled)')?.click();
	}
});
toolkitKeyPicker.addEventListener('focusout', (event) => { if (!toolkitKeyPicker.contains(event.relatedTarget as Node | null)) closeKeyMenu(); });

function report(error: unknown): void {
	status.textContent = error instanceof Error ? error.message : String(error);
}

async function init(): Promise<void> {
	void send<Identity[]>({ type: 'localPublicKeys' }).then((keys) => {
		localPublicKeys = keys;
		if (!toolkitView.hidden && !selectedRecipientKey && !toolkitReference.value.trim() && !toolkitFile.files?.length) selectDetectedKey();
	}).catch(() => {});
	void send<{ email: string }[]>({ type: 'rotationAlerts' }).then((alerts) => {
		if (alerts.length) {
			document.querySelector<HTMLElement>('#rotation-notice')!.hidden = false;
			document.querySelector<HTMLElement>('#rotation-count')!.textContent = `${alerts.length} recipient key change${alerts.length === 1 ? '' : 's'} detected.`;
		}
	}).catch(() => {});
}

for (const action of ['encrypt', 'decrypt'] as const) {
	document.querySelector(`#${action}`)!.addEventListener('click', async () => {
		const epoch = toolkitEpoch;
		touchToolkit();
		status.textContent = 'Working…';
		try {
			const result = action === 'encrypt'
				? await (async () => {
					const keyReference = toolkitReference.value.trim();
					const file = toolkitFile.files?.[0];
					if (keyReference && file) throw new Error('Choose either a public key URL or a file.');
					const targets = recipientTargets(validatedRecipients(), toolkitTarget.value);
					const recipientKeyOverrides: Record<string, RecipientKeyOverride> = {};
					if (!keyReference && !file && selectedRecipientKey?.source === 'local') recipientKeyOverrides[targets[0]!] = { fingerprint: selectedRecipientKey.fingerprint };
					return send<string>({ type: 'encrypt', text: input.value, recipients: targets,
						keyReference: file ? undefined : keyReference || undefined, keyData: file ? await fileData(file) : undefined,
						recipientKeyOverrides, discovery: toolkitDiscovery });
				})()
				: await decryptWithPassphrase(input.value, passphraseForm);
			if (epoch !== toolkitEpoch) return;
			input.value = result;
			status.textContent = action === 'encrypt' ? 'Encrypted. Review and copy the message.' : 'Decrypted locally. Verify the sender separately. Outgoing security rules do not apply to received mail.';
		} catch (error) { if (epoch === toolkitEpoch) report(error); }
	});
}

for (const action of ['encrypt', 'decrypt', 'encrypt-selection', 'decrypt-selection'] as const) {
	document.querySelector(`#page-${action}`)!.addEventListener('click', async () => {
		let tabUrl = '';
		try { ({ tabUrl } = await pageContext()); } catch { /* Use the manual toolkit. */ }
		const decryption = action === 'decrypt' || action === 'decrypt-selection';
		const sign = !decryption && signAlso.checked;
		if (tabUrl && (decryption || isMailProviderUrl(new URL(tabUrl)))) {
			try { await send({ type: 'pageAction', action, sign }); window.close(); return; }
			catch (error) {
				if (decryption || sign) { report(error); return; }
				await openToolkit(action, error instanceof Error ? error.message : String(error));
				return;
			}
		}
		if (decryption) { status.textContent = 'Open an HTTPS page and select a PGP message first.'; return; }
		if (sign) { status.textContent = 'To sign, open a draft in a supported webmail provider so its From address can be verified.'; return; }
		await openToolkit(action);
	});
}

document.querySelector('#copy')!.addEventListener('click', async () => {
	try { await navigator.clipboard.writeText(input.value); status.textContent = 'Copied.'; }
	catch (error) { report(error); }
});

document.querySelector('#paste')!.addEventListener('click', async () => {
	const epoch = toolkitEpoch;
	try {
		const value = await navigator.clipboard.readText();
		if (epoch !== toolkitEpoch) return;
		input.value = value;
		status.textContent = 'Pasted.';
	}
	catch (error) { report(error); }
});

void init();
