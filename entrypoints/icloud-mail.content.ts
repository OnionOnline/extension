import { browser } from 'wxt/browser';
import { send } from '../lib/client';
import { splitRecipients } from '../lib/recipient-policy';
import { composeSender, fallbackSigningIdentity, signingIdentityForSender } from '../lib/sender-identity';
import { svgIcon } from '../lib/svg-icon';
import chevronIcon from '../public/lucide/chevron-down.svg?raw';
import lockIcon from '../public/lucide/lock-keyhole.svg?raw';
import folderKeyIcon from '../public/lucide/folder-key.svg?raw';
import sendIcon from '../public/lucide/send-horizontal.svg?raw';
import fileLockIcon from '../public/lucide/file-lock.svg?raw';
import mailBadgeIcon from '../public/lucide/mail-badge.svg?raw';
import type { Keyring, PageContext, Preferences, RecipientKey, Request } from '../lib/types';

const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const PGP_START = '-----BEGIN PGP MESSAGE-----';
const PGP_SIGNED = '-----BEGIN PGP SIGNED MESSAGE-----';
let showOnlyForOnion = true;
let busy = false;
const encryptedScopes = new WeakSet<HTMLElement>();
const pendingSignatures = new Map<string, { text: string; apply: (signed: string, identity: string) => Promise<void>; expiresAt: number }>();
const pendingSignedEncryptions = new Map<string, { request: Extract<Request, { type: 'encrypt' }>; apply: (encrypted: string, identity: string) => Promise<void>; expiresAt: number }>();
const controls = new Map<HTMLElement, {
	dropdown: HTMLButtonElement;
	overlay: HTMLButtonElement;
	arrow: HTMLElement | null;
	lock: HTMLSpanElement;
	glyph: HTMLElement | null;
	originalLabel: string;
	originalStyle: { width: string; minWidth: string; height: string; minHeight: string; backgroundColor: string; borderRadius: string; glyphOpacity: string };
}>();
let activeMenu: { anchor: HTMLButtonElement; host: HTMLElement; dismiss: () => void } | null = null;

function visible(element: HTMLElement): boolean {
	return element.getClientRects().length > 0;
}

function backgroundBehind(element: HTMLElement): string {
	for (let parent = element.parentElement; parent; parent = parent.parentElement) {
		const color = getComputedStyle(parent).backgroundColor;
		if (color !== 'transparent' && !/^rgba\([^)]*,\s*0(?:\.0+)?\)$/.test(color)) return color;
	}
	return '#1c1c1e';
}

function sendButton(): HTMLElement | null {
	return [...document.querySelectorAll<HTMLElement>('ui-button.send-email-button[role="button"]')]
		.find((button) => visible(button) && (button.hasAttribute('data-onion-icloud-send') ||
			/^(?:send message|send)$/i.test((button.getAttribute('aria-label') || button.getAttribute('title') || '').trim()))) || null;
}

function composer(button: HTMLElement): HTMLElement {
	const pane = button.closest<HTMLElement>('.compose-pane');
	if (pane) return pane;
	let node: HTMLElement | null = button.parentElement;
	while (node && node !== document.body) {
		if (node.querySelector('.labeled-text-field') && node.querySelector('.address-autocomplete')) return node;
		node = node.parentElement;
	}
	return document.body;
}

function recipients(scope: HTMLElement): string[] {
	const values: string[] = [];
	for (const item of scope.querySelectorAll<HTMLElement>('ui-autocomplete-token-field')) {
		if (!visible(item)) continue;
		if (!/^(?:To|Cc|Bcc):?$/i.test((item.previousElementSibling?.textContent || '').trim())) continue;
		for (const token of item.querySelectorAll<HTMLElement>('ui-token')) {
			values.push(token.querySelector('ui-token-content')?.textContent || token.textContent || '');
		}
		for (const token of item.querySelectorAll<HTMLElement>('[aria-label], [title], [data-email]')) {
			values.push(token.getAttribute('aria-label') || '', token.getAttribute('title') || '', token.getAttribute('data-email') || '');
		}
	}
	return [...new Set(values.flatMap((value) => value.match(EMAIL) || []).map((value) => value.toLowerCase()))];
}

function recipientTokenCount(scope: HTMLElement): number {
	return [...scope.querySelectorAll<HTMLElement>('ui-autocomplete-token-field.address-autocomplete')]
		.filter((item) => visible(item) && /^(?:To|Cc|Bcc):?$/i.test((item.previousElementSibling?.textContent || '').trim()))
		.reduce((count, item) => count + item.querySelectorAll('ui-token').length, 0);
}

async function body(): Promise<string> {
	return send<string>({ type: 'icloudEditor', action: 'read' });
}

async function selectedBody(): Promise<string> {
	return send<string>({ type: 'icloudEditor', action: 'read-selection' });
}

async function writeBody(text: string, expected: string): Promise<void> {
	await send<string>({ type: 'icloudEditor', action: 'write', text, expected });
}

async function writeSelection(text: string, expected: string): Promise<void> {
	await send<string>({ type: 'icloudEditor', action: 'write-selection', text, expected });
}

function dialog(title: string, message: string, choices: { label: string; value: string; primary?: boolean }[]): Promise<string> {
	return new Promise((resolve) => {
		const host = document.createElement('div');
		host.style.cssText = 'position:fixed;inset:0;z-index:2147483647';
		const root = host.attachShadow({ mode: 'closed' });
		const backdrop = document.createElement('div');
		backdrop.style.cssText = 'position:absolute;inset:0;background:#0009;display:grid;place-items:center';
		const panel = document.createElement('div');
		panel.style.cssText = 'box-sizing:border-box;width:min(460px,calc(100vw - 32px));padding:22px;border-radius:14px;background:#28272b;color:#f8f6f7;box-shadow:0 12px 40px #0009;font:14px/1.45 system-ui';
		const heading = document.createElement('strong');
		heading.textContent = title;
		heading.style.cssText = 'display:block;font-size:19px;margin-bottom:10px';
		const copy = document.createElement('p');
		copy.textContent = message;
		copy.style.cssText = 'margin:0 0 20px';
		const actions = document.createElement('div');
		actions.style.cssText = 'display:flex;justify-content:flex-end;flex-wrap:wrap;gap:8px';
		for (const choice of choices) {
			const button = document.createElement('button');
			button.type = 'button';
			button.textContent = choice.label;
			button.style.cssText = `border:1px solid ${choice.primary ? '#e42a30' : '#666'};border-radius:8px;padding:8px 13px;background:${choice.primary ? '#e42a30' : '#39383d'};color:white;cursor:pointer;font:600 13px system-ui`;
			button.addEventListener('click', () => { host.remove(); resolve(choice.value); });
			actions.append(button);
		}
		panel.append(heading, copy, actions);
		backdrop.append(panel);
		root.append(backdrop);
		document.body.append(host);
	});
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

async function signingKey(scope: HTMLElement): Promise<{ sender: string; identity: string; keyring: Pick<Keyring, 'identities' | 'defaultFingerprint'> }> {
	const sender = composeSender(scope, scope.ownerDocument);
	const [keyring, preferences] = await Promise.all([
		send<Pick<Keyring, 'identities' | 'defaultFingerprint'>>({ type: 'contentKeyring' }),
		send<Pick<Preferences, 'defaultIdentity'>>({ type: 'contentPreferences' }),
	]);
	const identity = sender
		? signingIdentityForSender(keyring.identities, sender, preferences.defaultIdentity)
		: fallbackSigningIdentity(keyring.identities, preferences.defaultIdentity, keyring.defaultFingerprint);
	if (!identity) throw new Error(sender
		? `No local signing key matches the From address ${sender}. Enable the application holding its private key in Settings.`
		: 'No local private signing key is available. Enable a local application and choose a signing key in Settings.');
	return { sender, identity, keyring };
}

async function openSigningPrompt(id: string, identity: string, sender: string, mode: 'sign' | 'encrypt-sign'): Promise<void> {
	try { await send({ type: 'openSigner', id, identity, sender, fallback: !sender, mode }); }
	catch (error) {
		pendingSignatures.delete(id);
		pendingSignedEncryptions.delete(id);
		throw error;
	}
	setTimeout(() => { pendingSignatures.delete(id); pendingSignedEncryptions.delete(id); }, 5 * 60 * 1000);
}

async function signDraft(button: HTMLElement): Promise<void> {
	if (busy) return;
	busy = true;
	try {
		const scope = composer(button);
		const original = await body();
		if (!original.trim()) throw new Error('Write a message before signing it.');
		if (original.includes(PGP_START) || original.includes(PGP_SIGNED)) throw new Error('This draft is already encrypted or signed.');
		const { sender, identity, keyring } = await signingKey(scope);
		const apply = async (signed: string, chosenIdentity: string): Promise<void> => {
			if (!button.isConnected || composer(button) !== scope) throw new Error('The draft changed while signing. Try again.');
			const currentSender = composeSender(scope, scope.ownerDocument);
			if (sender && currentSender !== sender) throw new Error('The From address changed while signing. Try again.');
			if (!sender && currentSender && !keyring.identities.some((key) => key.fingerprint === chosenIdentity && key.emails.includes(currentSender))) {
				throw new Error(`The From address ${currentSender} does not match the signing key.`);
			}
			await writeBody(signed, original);
		};
		const prompt = async (): Promise<void> => {
			const id = crypto.randomUUID();
			pendingSignatures.set(id, { text: original, apply, expiresAt: Date.now() + 5 * 60 * 1000 });
			await openSigningPrompt(id, identity, sender, 'sign');
		};
		if (!sender) { await prompt(); return; }
		try { await apply(await send<string>({ type: 'sign', text: original, identity, sender }), identity); }
		catch (error) {
			if ((error as Error & { code?: string }).code !== 'PASSPHRASE_REQUIRED') throw error;
			await prompt();
		}
	} finally { busy = false; }
}

async function encryptDraft(button: HTMLElement, sendAfter = false, manual = false, selection = false, sign = false): Promise<void> {
	if (busy) return;
	busy = true;
	try { await encryptDraftAttempt(button, sendAfter, manual, selection, sign); }
	finally { busy = false; }
}

async function encryptDraftAttempt(button: HTMLElement, sendAfter: boolean, manual: boolean, selection: boolean, sign: boolean): Promise<void> {
	const scope = composer(button);
	const addresses = recipients(scope);
	if (!addresses.length) { await dialog('Recipient needed', 'Enter a recipient in the iCloud Mail composer first.', [{ label: 'OK', value: 'ok', primary: true }]); return; }
	let target = addresses[0]!;
	if (recipientTokenCount(scope) > 1) {
		const answer = await dialog('Encrypt multiple recipients', `The message will use the key for ${target}. Other recipients may not be able to read it unless they share that private key. iCloud may hide the email address of a named contact.`, [
			{ label: 'Cancel', value: 'cancel' }, { label: 'Encrypt for all', value: 'continue', primary: true },
		]);
		if (answer !== 'continue') return;
	}
	let keyReference = '';
	let keyData = '';
	let fingerprint = '';
	if (manual) {
		const chosen = await keyDialog(target, addresses);
		if (!chosen) return;
		target = chosen.recipient;
		keyReference = chosen.url;
		keyData = chosen.data;
		fingerprint = chosen.fingerprint;
	}
	let useManualFallback = false;
	try {
		const original = selection ? await selectedBody() : await body();
		if (!original.trim()) throw new Error(selection ? 'Select text in the iCloud Mail draft first.' : 'Write a message before encrypting.');
		if (original.includes(PGP_START)) throw new Error('This draft is already encrypted. Review it, then use Send.');
		if (sign && original.includes(PGP_SIGNED)) throw new Error('This draft is already signed. Use Encrypt to protect the existing signature.');
		const signer = sign ? await signingKey(scope) : null;
		if (signer && !signer.sender && !manual) await send({ type: 'lookupCandidate', email: target });
		const request: Extract<Request, { type: 'encrypt' }> = {
			type: 'encrypt', text: original, recipients: [target],
			...(keyReference ? { keyReference } : {}),
			...(keyData ? { keyData } : {}),
			...(fingerprint ? { recipientKeyOverrides: { [target]: { fingerprint } } } : {}),
			...(signer ? { sign: true, sender: signer.sender, signingFallback: !signer.sender, identity: signer.identity } : {}),
		};
		const apply = async (encryptedText: string, chosenIdentity: string): Promise<void> => {
			if (!button.isConnected || composer(button) !== scope) throw new Error('The draft changed during encryption. Try again.');
			if (signer) {
				const currentSender = composeSender(scope, scope.ownerDocument);
				if (signer.sender && currentSender !== signer.sender) throw new Error('The From address changed while signing. Try again.');
				if (!signer.sender && currentSender && !signer.keyring.identities.some((key) => key.fingerprint === chosenIdentity && key.emails.includes(currentSender))) {
					throw new Error(`The From address ${currentSender} does not match the signing key.`);
				}
			}
			if (recipients(scope).join(',') !== addresses.join(',')) throw new Error('Recipients changed. Review the draft and try again.');
			if (selection) await writeSelection(encryptedText, original);
			else {
				await writeBody(encryptedText, original);
				encryptedScopes.add(scope);
			}
			scan();
			if (sendAfter) await nativeSend(button, true);
		};
		const prompt = async (): Promise<void> => {
			const id = crypto.randomUUID();
			pendingSignedEncryptions.set(id, { request, apply, expiresAt: Date.now() + 5 * 60 * 1000 });
			await openSigningPrompt(id, signer!.identity, signer!.sender, 'encrypt-sign');
		};
		if (signer && !signer.sender) await prompt();
		else {
			try { await apply(await send<string>(request), signer?.identity || ''); }
			catch (error) {
				if (!signer || (error as Error & { code?: string }).code !== 'PASSPHRASE_REQUIRED') throw error;
				await prompt();
			}
		}
	} catch (error) {
		const message = errorMessage(error);
		if (!manual && /no matching key for|no usable public key/i.test(message)) {
			useManualFallback = true;
		} else await dialog('Encryption failed', message, [{ label: 'OK', value: 'ok', primary: true }]);
	}
	if (useManualFallback) await encryptDraftAttempt(button, sendAfter, true, selection, sign);
}

async function nativeSend(button: HTMLElement, encrypted = false): Promise<void> {
	const expectedRecipients = recipients(composer(button)).join(',');
	if (encrypted && !(await body()).includes(PGP_START)) throw new Error('The draft is not encrypted. Review it before sending.');
	await new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
	let current: HTMLElement | null = null;
	for (let attempt = 0; attempt < 40; attempt++) {
		current = sendButton();
		if (current?.isConnected && current.getAttribute('aria-disabled') !== 'true' && !current.hasAttribute('disabled')) break;
		await new Promise((resolve) => setTimeout(resolve, 50));
	}
	if (!current?.isConnected || current.getAttribute('aria-disabled') === 'true' || current.hasAttribute('disabled')) {
		throw new Error('iCloud Mail is still updating the draft. Review it, then use Send.');
	}
	if (recipients(composer(current)).join(',') !== expectedRecipients) throw new Error('Recipients changed. Review the draft before sending.');
	current.click();
}

async function primaryAction(button: HTMLElement): Promise<void> {
	if (busy) return;
	const scope = composer(button);
	const text = await body();
	if (text.includes(PGP_START)) { encryptedScopes.add(scope); scan(); await nativeSend(button, true); return; }
	encryptedScopes.delete(scope);
	scan();
	if (showOnlyForOnion) await encryptDraft(button, true);
	else await warnPlainSend(button);
}

async function warnPlainSend(button: HTMLElement): Promise<void> {
	const text = await body();
	if (text.includes(PGP_START)) { encryptedScopes.add(composer(button)); scan(); await nativeSend(button, true); return; }
	const answer = await dialog('Onion Email recipient', 'Unencrypted mail to @onion.email will be declined. Encrypt the draft before sending?', [
		{ label: 'Cancel', value: 'cancel' }, { label: 'Send anyway', value: 'send' }, { label: 'Encrypt', value: 'encrypt', primary: true },
	]);
	if (answer === 'send') await nativeSend(button);
	if (answer === 'encrypt') await encryptDraft(button);
}

async function keyDialog(primary: string, all: string[]): Promise<{ recipient: string; url: string; data: string; fingerprint: string } | null> {
	const keys = await send<RecipientKey[]>({ type: 'localPublicKeys' }).catch(() => []);
	return new Promise((resolve) => {
		const host = document.createElement('div');
		host.style.cssText = 'position:fixed;inset:0;z-index:2147483647';
		const root = host.attachShadow({ mode: 'closed' });
		const backdrop = document.createElement('div');
		backdrop.style.cssText = 'position:absolute;inset:0;background:#0009;display:grid;place-items:center';
		const panel = document.createElement('form');
		panel.style.cssText = 'box-sizing:border-box;width:min(480px,calc(100vw - 32px));padding:22px;border-radius:14px;background:#28272b;color:#f8f6f7;box-shadow:0 12px 40px #0009;font:14px/1.45 system-ui';
		const title = document.createElement('strong');
		title.textContent = 'Encrypt with a key';
		title.style.cssText = 'display:block;font-size:19px;margin-bottom:15px';
		const makeLabel = (label: string, field: HTMLElement) => {
			const wrap = document.createElement('label');
			wrap.textContent = label;
			wrap.style.cssText = 'display:block;margin:11px 0;font-weight:600';
			field.style.cssText = 'box-sizing:border-box;display:block;width:100%;margin-top:5px;padding:9px;border:1px solid #777;border-radius:7px;background:#39383d;color:white;font:14px system-ui';
			wrap.append(field);
			return wrap;
		};
		const recipient = document.createElement('select');
		for (const email of all) recipient.add(new Option(email, email, false, email === primary));
		const local = document.createElement('select');
		local.add(new Option('Find key automatically', ''));
		for (const key of keys.sort((a, b) => Number(b.emails.includes(primary)) - Number(a.emails.includes(primary)))) {
			local.add(new Option(`${key.emails[0] || key.fingerprint} · ${key.fingerprint.slice(-16)}`, key.fingerprint));
		}
		const url = document.createElement('input');
		url.type = 'text';
		url.placeholder = 'https://example.com/pgp.asc or example.com';
		const file = document.createElement('input');
		file.type = 'file';
		file.accept = '.asc,.pgp,.gpg,.txt';
		const actions = document.createElement('div');
		actions.style.cssText = 'display:flex;justify-content:flex-end;gap:8px;margin-top:18px';
		const cancel = document.createElement('button');
		cancel.type = 'button'; cancel.textContent = 'Cancel';
		const apply = document.createElement('button');
		apply.type = 'submit'; apply.textContent = 'Encrypt';
		for (const item of [cancel, apply]) item.style.cssText = `border:0;border-radius:8px;padding:9px 14px;background:${item === apply ? '#e42a30' : '#444'};color:white;cursor:pointer;font:600 13px system-ui`;
		cancel.addEventListener('click', () => { host.remove(); resolve(null); });
		panel.addEventListener('submit', (event) => {
			event.preventDefault();
			void (async () => {
				try {
					const selected = file.files?.[0];
					if (selected && selected.size > 512 * 1024) throw new Error('Public key file exceeds 512 KB.');
					let data = '';
					if (selected) {
						const bytes = new Uint8Array(await selected.arrayBuffer());
						let binary = '';
						for (let offset = 0; offset < bytes.length; offset += 16384) binary += String.fromCharCode(...bytes.subarray(offset, offset + 16384));
						data = btoa(binary);
					}
					const address = url.value.trim();
					if (address && /^(?:[a-z][a-z\d+.-]*:)?\/\//i.test(address) && !/^https:\/\//i.test(address)) throw new Error('Use an HTTPS public key URL or website.');
					if ([Boolean(address), Boolean(data), Boolean(local.value)].filter(Boolean).length > 1) throw new Error('Choose one public key source.');
					host.remove();
					resolve({ recipient: recipient.value, url: address, data, fingerprint: local.value });
				} catch (error) { void dialog('Key unavailable', errorMessage(error), [{ label: 'OK', value: 'ok', primary: true }]); }
			})();
		});
		actions.append(cancel, apply);
		panel.append(title, makeLabel('Encrypt for', recipient), makeLabel('Local public key', local), makeLabel('Public key URL', url), makeLabel('Or public key file', file), actions);
		backdrop.append(panel); root.append(backdrop); document.body.append(host);
	});
}

function scan(): void {
	for (const [source, control] of controls) {
		if (source.isConnected) continue;
		if (activeMenu?.anchor === control.dropdown) activeMenu.dismiss();
		control.dropdown.remove();
		control.overlay.remove();
		control.arrow?.remove();
		control.lock.remove();
		controls.delete(source);
	}
	const button = sendButton();
	if (!button) return;
	const scope = composer(button);
	const hasOnion = splitRecipients(recipients(scope)).onion.length > 0;
	const mode = showOnlyForOnion ? hasOnion : true;
	const primary = showOnlyForOnion && hasOnion && !encryptedScopes.has(scope);
	let control = controls.get(button);
	if (!control && mode) {
		const dropdown = document.createElement('button');
		const overlay = document.createElement('button');
		const lock = document.createElement('span');
		lock.setAttribute('data-onion-icloud-lock', '');
		lock.setAttribute('aria-hidden', 'true');
		const lockRoot = lock.attachShadow({ mode: 'open' });
		lockRoot.append(svgIcon(lockIcon));
		lock.style.cssText = 'position:absolute;z-index:2;right:7px;top:0;bottom:0;width:16px;display:none;place-items:center;pointer-events:none';
		lockRoot.querySelector('svg')?.setAttribute('style', 'display:block;width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:2');
		overlay.type = 'button';
		overlay.setAttribute('data-onion-icloud-primary', '');
		overlay.style.cssText = 'position:fixed;z-index:2147483645;padding:0;border:0;background:transparent;cursor:pointer';
		overlay.addEventListener('click', (event) => {
			event.preventDefault();
			event.stopPropagation();
			void primaryAction(button).catch((error) => dialog('iCloud Mail action failed', errorMessage(error), [{ label: 'OK', value: 'ok', primary: true }]));
		});
		dropdown.type = 'button';
		dropdown.setAttribute('aria-label', 'Onion Email send options');
		dropdown.setAttribute('aria-expanded', 'false');
		dropdown.append(svgIcon(chevronIcon));
		dropdown.style.cssText = 'display:inline-grid;place-items:center;box-sizing:border-box;flex:0 0 30px;margin-left:5px;width:30px;min-width:30px;height:30px;padding:0;border:0;border-radius:50%;background:#2c2c31;color:#0099ff;cursor:pointer';
		dropdown.querySelector('svg')?.setAttribute('style', 'width:15px;height:15px;stroke:currentColor;transition:transform 150ms ease');
		const originalLabel = button.getAttribute('aria-label') || 'Send Message';
		const glyph = button.querySelector<HTMLElement>('[data-testid="symbols-glyph"]');
		const nativePath = glyph?.querySelector('path');
		const arrowData = nativePath?.getAttribute('d')?.split(/(?=M)/)[1];
		const arrow = arrowData && glyph ? glyph.cloneNode(true) as HTMLElement : null;
		if (arrow) {
			arrow.removeAttribute('data-testid');
			arrow.querySelector('path')?.setAttribute('d', arrowData!);
			if (arrow.querySelector('path')) arrow.querySelector<SVGPathElement>('path')!.style.fill = backgroundBehind(button);
			arrow.style.cssText = 'position:absolute;z-index:1;left:0;top:-3px;width:36px;height:36px;display:none;pointer-events:none';
		}
		const darkColor = backgroundBehind(button);
		lock.style.color = darkColor;
		const originalStyle = {
			width: button.style.width,
			minWidth: button.style.minWidth,
			height: button.style.height,
			minHeight: button.style.minHeight,
			backgroundColor: button.style.backgroundColor,
			borderRadius: button.style.borderRadius,
			glyphOpacity: glyph?.style.opacity || '',
		};
		button.setAttribute('data-onion-icloud-send', '');
		if (arrow) button.append(arrow);
		button.append(lock);
		button.after(dropdown);
		document.body.append(overlay);
		dropdown.addEventListener('click', (event) => { event.stopPropagation(); openMenu(button, dropdown); });
		control = { dropdown, overlay, arrow, lock, glyph, originalLabel, originalStyle };
		controls.set(button, control);
	}
	if (!control) return;
	if (!mode) {
		if (activeMenu?.anchor === control.dropdown) activeMenu.dismiss();
		control.dropdown.remove(); control.overlay.remove(); control.arrow?.remove(); control.lock.remove();
		button.setAttribute('aria-label', control.originalLabel);
		button.style.width = control.originalStyle.width;
		button.style.minWidth = control.originalStyle.minWidth;
		button.style.height = control.originalStyle.height;
		button.style.minHeight = control.originalStyle.minHeight;
		button.style.backgroundColor = control.originalStyle.backgroundColor;
		button.style.borderRadius = control.originalStyle.borderRadius;
		if (control.glyph) control.glyph.style.opacity = control.originalStyle.glyphOpacity;
		controls.delete(button);
		return;
	}
	if (button.getAttribute('aria-label') !== control.originalLabel) button.setAttribute('aria-label', control.originalLabel);
	const showIcons = Boolean(control.arrow) && (primary || encryptedScopes.has(scope));
	button.style.width = showIcons ? '56px' : control.originalStyle.width;
	button.style.minWidth = showIcons ? '56px' : control.originalStyle.minWidth;
	button.style.height = showIcons ? '30px' : control.originalStyle.height;
	button.style.minHeight = showIcons ? '30px' : control.originalStyle.minHeight;
	button.style.backgroundColor = showIcons && control.glyph?.querySelector('path')
		? getComputedStyle(control.glyph.querySelector('path')!).fill : control.originalStyle.backgroundColor;
	button.style.borderRadius = showIcons ? '999px' : control.originalStyle.borderRadius;
	if (control.glyph) control.glyph.style.opacity = showIcons ? '0' : control.originalStyle.glyphOpacity;
	if (control.arrow) control.arrow.style.display = showIcons ? 'block' : 'none';
	control.lock.style.display = showIcons ? 'grid' : 'none';
	const rect = button.getBoundingClientRect();
	const intercept = hasOnion && rect.width > 0 && rect.height > 0 && button.getAttribute('aria-disabled') !== 'true' && !button.hasAttribute('disabled');
	control.overlay.hidden = !intercept;
	if (intercept) {
		control.overlay.setAttribute('aria-label', primary ? 'Encrypt and Send' : 'Send');
		control.overlay.style.left = `${rect.left}px`;
		control.overlay.style.top = `${rect.top}px`;
		control.overlay.style.width = `${rect.width}px`;
		control.overlay.style.height = `${rect.height}px`;
	}
}

function openMenu(button: HTMLElement, anchor: HTMLElement): void {
	if (!(anchor instanceof HTMLButtonElement)) return;
	if (activeMenu?.anchor === anchor) { activeMenu.dismiss(); return; }
	activeMenu?.dismiss();
	const host = document.createElement('div');
	host.setAttribute('data-onion-icloud-menu', '');
	const rect = anchor.getBoundingClientRect();
	host.style.cssText = `position:fixed;z-index:2147483646;right:${Math.max(8, innerWidth - rect.right)}px;bottom:${Math.max(8, innerHeight - rect.top + 6)}px`;
	const root = host.attachShadow({ mode: 'closed' });
	const menu = document.createElement('div');
	menu.style.cssText = 'min-width:190px;padding:5px;background:#303035;border:1px solid #555;border-radius:9px;box-shadow:0 10px 24px #0007;font:14px system-ui';
	const close = (event: MouseEvent) => { if (!host.contains(event.target as Node) && !anchor.contains(event.target as Node)) dismiss(); };
	const dismiss = () => {
		host.remove();
		anchor.setAttribute('aria-expanded', 'false');
		if (anchor.querySelector('svg')) anchor.querySelector('svg')!.style.transform = '';
		document.removeEventListener('click', close, true);
		if (activeMenu?.host === host) activeMenu = null;
	};
	activeMenu = { anchor, host, dismiss };
	anchor.setAttribute('aria-expanded', 'true');
	if (anchor.querySelector('svg')) anchor.querySelector('svg')!.style.transform = 'rotate(180deg)';
	const run = (action: () => Promise<void>) => { void action().catch((error) => dialog('iCloud Mail action failed', errorMessage(error), [{ label: 'OK', value: 'ok', primary: true }])); };
	const add = (label: string, icon: string, action: () => void) => {
		const item = document.createElement('button');
		item.type = 'button';
		const title = document.createElement('span');
		title.textContent = label;
		item.append(svgIcon(icon), title);
		item.style.cssText = 'display:flex;align-items:center;gap:10px;width:100%;padding:9px 11px;text-align:left;border:0;border-radius:5px;background:transparent;color:#fff;cursor:pointer;font:14px system-ui';
		item.querySelector('svg')?.setAttribute('style', 'width:16px;height:16px;stroke:currentColor;flex:none');
		item.addEventListener('click', () => { dismiss(); action(); });
		menu.append(item);
	};
	const primary = showOnlyForOnion && splitRecipients(recipients(composer(button))).onion.length > 0 && !encryptedScopes.has(composer(button));
	if (primary) {
		add('Send', sendIcon, () => run(() => warnPlainSend(button)));
	}
	if (!primary && !encryptedScopes.has(composer(button))) add('Encrypt & Send', sendIcon, () => run(() => encryptDraft(button, true)));
	add('Encrypt', lockIcon, () => run(() => encryptDraft(button)));
	add('Encrypt with…', folderKeyIcon, () => run(() => encryptDraft(button, false, true)));
	add('Sign message', mailBadgeIcon, () => run(() => signDraft(button)));
	add('Sign & Encrypt', fileLockIcon, () => run(() => encryptDraft(button, false, false, false, true)));
	root.append(menu); document.body.append(host);
	document.addEventListener('click', close, true);
}

export default defineContentScript({
	matches: ['https://icloud.com/applications/mail2/*', 'https://www.icloud.com/applications/mail2/*'],
	allFrames: true,
	runAt: 'document_idle',
	main() {
		void send<Pick<Preferences, 'showEncryptOnlyForOnion'>>({ type: 'contentPreferences' })
			.then((options) => { showOnlyForOnion = options.showEncryptOnlyForOnion; scan(); })
			.catch(() => scan());
		browser.storage.onChanged.addListener((changes, area) => {
			if (area !== 'local' || !changes.preferences?.newValue) return;
			showOnlyForOnion = (changes.preferences.newValue as Preferences).showEncryptOnlyForOnion !== false;
			scan();
		});
		new MutationObserver(() => scan()).observe(document.documentElement, { childList: true, subtree: true, characterData: true });
		window.addEventListener('resize', scan);
		document.addEventListener('scroll', scan, true);
		document.addEventListener('keydown', (event) => {
			const path = event.composedPath();
			const recipientInput = path.find((node): node is HTMLInputElement | HTMLTextAreaElement =>
				node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement);
			const addressField = path.some((node) => node instanceof HTMLElement && node.matches('ui-autocomplete-token-field.address-autocomplete'));
			if (event.key === 'Enter' && recipientInput && addressField &&
				/^[A-Z0-9._%+-]+@onion\.email$/i.test(recipientInput.value.trim())) {
				event.preventDefault(); event.stopImmediatePropagation();
				recipientInput.blur();
				return;
			}
			if (event.key !== 'Enter' && event.key !== ' ') return;
			const button = sendButton();
			if (!button || event.target !== button || !splitRecipients(recipients(composer(button))).onion.length) return;
			event.preventDefault(); event.stopImmediatePropagation();
			void primaryAction(button).catch((error) => dialog('iCloud Mail action failed', errorMessage(error), [{ label: 'OK', value: 'ok', primary: true }]));
		}, true);
		browser.runtime.onMessage.addListener(async (message: { type?: string; action?: string; sign?: boolean; id?: string; identity?: string; signed?: string; encrypted?: string }) => {
			if (message.type === 'getSigningText') {
				const pending = message.id ? pendingSignatures.get(message.id) : undefined;
				if (!pending || pending.expiresAt < Date.now()) throw new Error('Signing request expired. Try again.');
				return pending.text;
			}
			if (message.type === 'signedPageMessage') {
				const pending = message.id ? pendingSignatures.get(message.id) : undefined;
				if (!pending || pending.expiresAt < Date.now() || typeof message.signed !== 'string' || typeof message.identity !== 'string') {
					throw new Error('Signing request expired. Try again.');
				}
				await pending.apply(message.signed, message.identity);
				pendingSignatures.delete(message.id!);
				return true;
			}
			if (message.type === 'getSigningEncryptRequest') {
				const pending = message.id ? pendingSignedEncryptions.get(message.id) : undefined;
				if (!pending || pending.expiresAt < Date.now()) throw new Error('Signing request expired. Try again.');
				return pending.request;
			}
			if (message.type === 'signedEncryptedPageMessage') {
				const pending = message.id ? pendingSignedEncryptions.get(message.id) : undefined;
				if (!pending || pending.expiresAt < Date.now() || typeof message.encrypted !== 'string' ||
					!message.encrypted.startsWith(PGP_START) || typeof message.identity !== 'string') {
					throw new Error('Signing request expired. Try again.');
				}
				await pending.apply(message.encrypted, message.identity);
				pendingSignedEncryptions.delete(message.id!);
				return true;
			}
			if (message.type === 'pageContext') {
				const button = sendButton();
				const addresses = button ? recipients(composer(button)) : [];
				let text = '';
				let selection = '';
				try { if (button) text = await body(); } catch { /* No draft is open. */ }
				try { if (button) selection = await selectedBody(); } catch { /* No selection is available. */ }
				return { recipients: addresses, body: text, selection, keyReference: '', sendMenuAvailable: Boolean(button) } satisfies PageContext;
			}
			if (message.type !== 'pageAction') return;
			if (message.action === 'encrypt') {
				const button = sendButton();
				if (!button) throw new Error('Open an iCloud Mail draft first.');
				await encryptDraft(button, false, false, false, message.sign === true);
				return true;
			}
			if (message.action === 'encrypt-selection') {
				const button = sendButton();
				if (!button) throw new Error('Open an iCloud Mail draft first.');
				await encryptDraft(button, false, false, true, message.sign === true);
				return true;
			}
			return undefined;
		});
	},
});
