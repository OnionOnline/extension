import { browser } from 'wxt/browser';
import { send } from '../lib/client';
import { mailtoComposeLink, providerComposeLink } from '../lib/compose-link';
import { composeActionMode, isFreshdeskUrl, isMailProviderUrl, isRoundcubePage, isSendDropdownMenu, isSendLabel } from '../lib/mail-providers';
import { composeSender, fallbackSigningIdentity, identityForSender, signingIdentityForSender } from '../lib/sender-identity';
import { splitRecipients } from '../lib/recipient-policy';
import { recipientAccessNote, recipientTargets } from '../lib/recipient-targets';
import { publicKeyLabel } from '../lib/public-key-label';
import { svgIcon } from '../lib/svg-icon';
import { createSyntheticSendMenu, type SendMenuAction } from '../lib/synthetic-send-menu';
import keyIcon from '../public/lucide/key-round.svg?raw';
import lockIcon from '../public/lucide/lock-keyhole.svg?raw';
import sendIcon from '../public/lucide/send-horizontal.svg?raw';
import folderKeyIcon from '../public/lucide/folder-key.svg?raw';
import fileLockIcon from '../public/lucide/file-lock.svg?raw';
import mailBadgeIcon from '../public/lucide/mail-badge.svg?raw';
import pasteIcon from '../public/lucide/clipboard-paste.svg?raw';
import chevronIcon from '../public/lucide/chevron-down.svg?raw';
import eyeIcon from '../public/lucide/eye.svg?raw';
import eyeOffIcon from '../public/lucide/eye-off.svg?raw';
import xIcon from '../public/lucide/x.svg?raw';
import onionMark from '../public/onion-mark.svg?raw';
import type { Identity, KeyDiscoveryContext, KeyReferenceValidation, KeySource, Keyring, PageContext, Preferences, RecipientKeyOverride, Request } from '../lib/types';

const PGP_START = '-----BEGIN PGP MESSAGE-----';
const PGP_END = '-----END PGP MESSAGE-----';
const PGP_SIGNED = '-----BEGIN PGP SIGNED MESSAGE-----';
const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const EDITABLE = 'textarea, [contenteditable="true"], [contenteditable=""]';
const BODY = '[g_editable="true"], [contenteditable="true"], [contenteditable=""], textarea';
const VK_RECIPIENT_CHIP = '[data-type="to"][tabindex="-1"], [data-type="cc"][tabindex="-1"], [data-type="bcc"][tabindex="-1"]';
const ZOHO_RECIPIENT_CHIP = '[role="listbox"][aria-multiselectable="true"] [role="option"][aria-label]';
const TUTA_RECIPIENT_CHIP = 'button.text-bubble[data-testid^="btn:"]';
const TUTA_PGP_NOTICE = 'This message will be sent end-to-end encrypted.';
let autoDecrypt = true;
let autoDecryptView = '';
let autoDecryptAttempted = false;
let attachPublicKey = false;
let showEncryptOnlyForOnion = true;
let keyDetectionOrder: KeySource[] = ['local', 'key-parameter', 'attachment', 'key-servers', 'message-body'];
let preferencesLoaded = false;
const decryptActions: Array<{ text: string; source: HTMLElement; host: HTMLElement; run: () => Promise<void> }> = [];
let lastPgpHost: HTMLElement | null = null;
const pendingDecryptions = new Map<string, (plaintext: string) => void>();
const pendingSignatures = new Map<string, { text: string; apply: (signed: string, identity: string) => void; expiresAt: number }>();
type EncryptRequest = Extract<Request, { type: 'encrypt' }>;
const pendingSignedEncryptions = new Map<string, { request: EncryptRequest; apply: (encrypted: string, identity: string) => Promise<void>; expiresAt: number }>();
type ComposeControl = { restore: () => void; refresh: () => void; dropdown: HTMLElement; synthetic: boolean };
const composeButtonControls = new WeakMap<HTMLElement, ComposeControl>();
const composeKeyClaims = new WeakMap<HTMLElement, string>();
const syntheticSendMenus = new Map<HTMLElement, () => void>();
let activeNativeMenu: { button: HTMLElement; dropdown: HTMLElement; scope: HTMLElement; openedAt: number } | null = null;
let lastNativeMenu: HTMLElement | null = null;
let lastNativeMenuMode: 'primary' | 'menu' | 'sign' | null = null;
let lastNativeMenuPosition: { element: HTMLElement; translate: string } | null = null;
const nativeSendClicks = new WeakSet<HTMLElement>();
const observedNativeSendItems = new WeakSet<HTMLElement>();
const encryptingSends = new WeakSet<HTMLElement>();
const submittingSends = new WeakSet<HTMLElement>();
const observedProtonEditors = new WeakSet<HTMLElement>();
const observedProtonMessages = new WeakSet<Document>();
const observedProtonFrames = new WeakSet<HTMLIFrameElement>();
const observedZohoEditors = new WeakSet<HTMLElement>();
const observedTutaMessages = new WeakSet<ShadowRoot>();
const tutaNativeNotices = new WeakMap<HTMLElement, string>();
let protonScanTimer: number | undefined;
let zohoScanTimer: number | undefined;
let tutaScanTimer: number | undefined;

function clearNativeMenu(): void {
	if (!lastNativeMenu) return;
	if (lastNativeMenuPosition) {
		lastNativeMenuPosition.element.style.translate = lastNativeMenuPosition.translate;
		lastNativeMenuPosition = null;
	}
	lastNativeMenu.style.translate = '';
	lastNativeMenu.querySelectorAll('[data-onion-menu-item]').forEach((item) => item.remove());
	lastNativeMenu = null;
	lastNativeMenuMode = null;
}

function syncNativeMenu(button: HTMLElement, mode: 'primary' | 'menu' | 'none'): void {
	if (activeNativeMenu?.button !== button || !lastNativeMenu) return;
	const effectiveMode = mode === 'none' ? 'sign' : mode === 'primary' && !button.dataset.onionPrimarySend ? 'menu' : mode;
	if (effectiveMode === lastNativeMenuMode) return;
	const visible = lastNativeMenu.getClientRects().length > 0;
	clearNativeMenu();
	if (!visible) { activeNativeMenu = null; return; }
	activeNativeMenu.openedAt = Date.now();
	scanNativeMenus();
}

function fieldValue(element: HTMLElement): string {
	if (element instanceof HTMLTextAreaElement || element instanceof HTMLInputElement) return element.value;
	return element.innerText ?? element.textContent ?? '';
}

function vkChipAddress(element: HTMLElement): string {
	if (!isVkMail() || !element.matches(VK_RECIPIENT_CHIP)) return '';
	const tooltip = element.querySelector<HTMLElement>('[data-test-id^="tooltip-operand-"]');
	return tooltip?.getAttribute('data-test-id')?.slice('tooltip-operand-'.length) || '';
}

function pageSelection(): Selection | null {
	const active = document.activeElement;
	if (active instanceof HTMLIFrameElement) {
		try {
			const selected = active.contentWindow?.getSelection();
			if (selected && !selected.isCollapsed) return selected;
		}
		catch { /* The focused frame may be cross-origin. */ }
	}
	const selected = window.getSelection();
	if (selected && !selected.isCollapsed) return selected;
	for (const content of receivedDocuments()) {
		if (content === document) continue;
		try {
			const framed = content.defaultView?.getSelection();
			if (framed && !framed.isCollapsed) return framed;
		} catch { /* The selection may no longer be readable. */ }
	}
	return selected;
}

async function openPassphrasePrompt(text: string, apply: (plaintext: string) => void): Promise<void> {
	const id = crypto.randomUUID();
	pendingDecryptions.set(id, apply);
	try { await send({ type: 'openViewer', id, text }); }
	catch (error) { pendingDecryptions.delete(id); throw error; }
	setTimeout(() => pendingDecryptions.delete(id), 5 * 60 * 1000);
}

function setField(element: HTMLElement, value: string, marker = PGP_START): void {
	element.focus();
	if (element instanceof HTMLTextAreaElement || element instanceof HTMLInputElement) {
		const prototype = element instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
		Object.getOwnPropertyDescriptor(prototype, 'value')?.set?.call(element, value);
		element.dispatchEvent(new Event('input', { bubbles: true }));
		element.dispatchEvent(new Event('change', { bubbles: true }));
	} else {
		const selection = element.ownerDocument.defaultView?.getSelection();
		const range = element.ownerDocument.createRange();
		range.selectNodeContents(element);
		selection?.removeAllRanges();
		selection?.addRange(range);
		let inserted = false;
		try { inserted = element.ownerDocument.execCommand('insertText', false, value); }
		catch { /* Some framed editors reject execCommand. */ }
		if (!inserted) {
			element.textContent = value;
			element.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: value }));
		}
	}
	if (!fieldValue(element).includes(marker)) throw new Error('The webmail editor did not accept the new message text. Copy it from the extension toolkit instead.');
}

function isProtonMail(): boolean {
	return location.hostname === 'mail.proton.me' || location.hostname === 'mail.protonmail.com';
}

function isOutlookMail(): boolean {
	return ['outlook.live.com', 'outlook.office.com', 'outlook.office365.com', 'outlook.cloud.microsoft'].includes(location.hostname);
}

function isFastmail(): boolean {
	return location.hostname === 'app.fastmail.com';
}

function isRoundcube(): boolean {
	return isRoundcubePage(document);
}

function isFreshdesk(): boolean {
	return isFreshdeskUrl(new URL(location.href));
}

function isSupportedMailPage(): boolean {
	return isMailProviderUrl(new URL(location.href)) || isRoundcube();
}

function isYahooMail(): boolean {
	return location.hostname === 'mail.yahoo.com';
}

function isAolMail(): boolean {
	return location.hostname === 'mail.aol.com';
}

function isVkMail(): boolean {
	return location.hostname === 'vk.mail.ru';
}

function isZohoMail(): boolean {
	return location.hostname === 'mail.zoho.com' || location.hostname === 'mail.zoho.eu';
}

function isTutaMail(): boolean {
	return location.hostname === 'app.tuta.com';
}

function isYandexMail(): boolean {
	return location.hostname === 'mail.yandex.com' || location.hostname === 'mail.yandex.ru';
}

function isICloudMail(): boolean {
	return location.hostname === 'www.icloud.com' || location.hostname === 'icloud.com';
}

async function signingSender(scope: HTMLElement): Promise<string> {
	const detected = composeSender(scope);
	if (detected) return detected;
	if (isVkMail()) {
		const toggle = [...scope.querySelectorAll<HTMLElement>('button')]
			.find((button) => /^(?:from|от)$/i.test(button.textContent?.trim() || ''));
		if (!toggle) return '';
		toggle.click();
		await new Promise((resolve) => window.setTimeout(resolve, 0));
		return composeSender(scope);
	}
	if (!['mail.yandex.com', 'mail.yandex.ru'].includes(location.hostname)) return '';
	const toggle = [...scope.querySelectorAll<HTMLElement>('button, [role="button"]')]
		.find((button) => !button.textContent?.includes('@') && /from/i.test(button.textContent || '') && /c[cс]/i.test(button.textContent || ''));
	if (!toggle) return '';
	toggle.click();
	await new Promise((resolve) => window.setTimeout(resolve, 0));
	return composeSender(scope);
}

function receivedDocuments(): Document[] {
	const documents = [document];
	if (!isProtonMail() && !isRoundcube()) return documents;
	for (const frame of document.querySelectorAll<HTMLIFrameElement>('iframe')) {
		if (!frame.getClientRects().length || frame.closest('[data-testid^="composer-"]') || (isRoundcube() && frame.id !== 'messagecontframe')) continue;
		if (!observedProtonFrames.has(frame)) {
			observedProtonFrames.add(frame);
			frame.addEventListener('load', () => scanPgp());
		}
		try {
			const content = frame.contentDocument;
			if (!content?.body || content.querySelector('#rooster-editor[contenteditable]')) continue;
			documents.push(content);
			if (!observedProtonMessages.has(content)) {
				observedProtonMessages.add(content);
				new MutationObserver(() => scanPgp()).observe(content.body, { childList: true, characterData: true, subtree: true });
			}
		} catch { /* Inaccessible frames cannot be scanned. */ }
	}
	return documents;
}

function pgpRoots(): Array<Document | ShadowRoot> {
	const roots: Array<Document | ShadowRoot> = receivedDocuments();
	if (!isTutaMail()) return roots;
	for (const host of document.querySelectorAll<HTMLElement>('.mail-body')) {
		const root = host.shadowRoot;
		if (!root || !host.getClientRects().length) continue;
		if (!observedTutaMessages.has(root)) {
			observedTutaMessages.add(root);
			new MutationObserver(() => {
				clearTimeout(tutaScanTimer);
				tutaScanTimer = window.setTimeout(scanPgp, 150);
			}).observe(root, { childList: true, characterData: true, subtree: true });
		}
		roots.push(root);
	}
	return roots;
}

function protonEditor(scope: HTMLElement): HTMLElement | null {
	if (!isProtonMail()) return null;
	for (const frame of scope.querySelectorAll<HTMLIFrameElement>('iframe')) {
		if (!frame.getClientRects().length) continue;
		try {
			const editor = frame.contentDocument?.querySelector<HTMLElement>('#rooster-editor[contenteditable="true"]');
			if (editor) {
				if (!observedProtonEditors.has(editor)) {
					observedProtonEditors.add(editor);
					const refresh = () => {
						clearTimeout(protonScanTimer);
						protonScanTimer = window.setTimeout(scanComposeButtons, 120);
					};
					editor.addEventListener('input', refresh);
					new MutationObserver(refresh).observe(editor, { childList: true, characterData: true, subtree: true });
				}
				return editor;
			}
		} catch { /* Other frames are not readable. */ }
	}
	return null;
}

function zohoEditor(scope: HTMLElement): HTMLElement | null {
	if (!isZohoMail()) return null;
	for (const frame of scope.querySelectorAll<HTMLIFrameElement>('iframe.ze_area')) {
		if (!frame.getClientRects().length) continue;
		try {
			const editor = frame.contentDocument?.querySelector<HTMLElement>('body.ze_body[contenteditable="true"]');
			if (!editor) continue;
			if (!observedZohoEditors.has(editor)) {
				observedZohoEditors.add(editor);
				const refresh = () => {
					clearTimeout(zohoScanTimer);
					zohoScanTimer = window.setTimeout(scanComposeButtons, 120);
				};
				editor.addEventListener('input', refresh);
				new MutationObserver(refresh).observe(editor, { childList: true, characterData: true, subtree: true });
			}
			return editor;
		} catch { /* The editor frame may be inaccessible. */ }
	}
	return null;
}

function composerScope(element: Element): HTMLElement {
	if (isProtonMail()) {
		const proton = element.closest<HTMLElement>('[data-testid^="composer-"]');
		if (proton && bodyField(proton)) return proton;
	}
	const dialog = element.closest<HTMLElement>('[role="dialog"]');
	if (dialog && bodyField(dialog)) return dialog;
	const sendControl = isSendButton(element);
	let node: HTMLElement | null = element instanceof HTMLElement ? element : element.parentElement;
	let candidate: HTMLElement | null = null;
	let withRecipients: HTMLElement | null = null;
	let composeContainer: HTMLElement | null = null;
	while (node && node !== document.body) {
		if (bodyField(node)) {
			candidate ||= node;
			const recipients = recipientEmails(node).length > 0;
			if (isFreshdesk() && sendControl) {
				const toPicker = node.querySelector('[aria-label="To combo box"], [placeholder="To combo box"]');
				if (recipients || toPicker) return node;
			}
			// Gmail inline Reply and Forward place the recipient chips above the
			// smallest ancestor containing the editor and Send button.
			if (sendControl && !isYahooMail() && !isFreshdesk() && (location.hostname !== 'mail.google.com' || recipients)) return node;
			if (recipients) withRecipients ||= node;
			if (node.matches('[role="dialog"], form, [data-testid*="compose"], [class*="compose" i], [data-compose-id]')) {
				composeContainer ||= node;
				if (recipients) return node;
			}
		}
		node = node.parentElement;
	}
	return (isYahooMail() ? withRecipients || composeContainer : composeContainer || withRecipients)
		|| candidate || (element instanceof HTMLElement ? element.parentElement || document.body : document.body);
}

function isComposeSendLabel(label: string): boolean {
	return isSendLabel(label) || (isFreshdesk() && label.trim() === 'Forward');
}

function bodyField(scope: HTMLElement): HTMLElement | null {
	if (isRoundcube()) {
		const frame = scope.querySelector<HTMLIFrameElement>('iframe#composebody_ifr');
		try {
			const editor = frame?.contentDocument?.body;
			if (frame?.getClientRects().length && editor?.isContentEditable) return editor;
		} catch { /* A custom editor may use an inaccessible frame. */ }
	}
	const proton = protonEditor(scope);
	if (proton) return proton;
	const zoho = zohoEditor(scope);
	if (zoho) return zoho;
	if (isVkMail()) {
		const editor = scope.querySelector<HTMLElement>('.cke_editable[contenteditable="true"]');
		if (editor?.getClientRects().length) return editor;
	}
	const fields = [...scope.querySelectorAll<HTMLElement>(BODY)].filter((field) => {
		const label = `${field.getAttribute('aria-label') || ''} ${field.getAttribute('name') || ''} ${field.getAttribute('data-testid') || ''}`;
		return field.getClientRects().length > 0 && !/recipient|subject|search|^to$|^cc$|^bcc$/i.test(label)
			&& !field.closest('[aria-label*="recipient" i], [data-onion-control]');
	});
	return fields.find((field) => field.matches('[g_editable="true"], [aria-label*="message body" i]'))
		|| fields.filter((field) => field.isContentEditable).at(-1)
		|| fields.filter((field) => field instanceof HTMLTextAreaElement).at(-1) || null;
}

function recipientEmails(scope: HTMLElement): string[] {
	const values: string[] = [];
	const selectors = [
		'input[type="email"]', 'input[name="to"]', 'input[name="cc"]', 'input[name="bcc"]',
		'[email]', '[data-email]', '[data-hovercard-id]', '[data-testid*="recipient"]',
		'[aria-label*="recipient" i]', '[aria-label^="To:" i]', '[aria-label^="Cc:" i]',
		'[role="listbox"] [title]', '.vR', '.yP',
	];
	if (isProtonMail()) selectors.push('.composer-addresses-fakefield-inner[title]', '[data-testid="composer-addresses-item-label"]');
	if (isOutlookMail()) selectors.push('[class*="validPill-"]');
	if (isYahooMail()) selectors.push('[data-test-id="pill-container"]', '[data-test-id="collapsed-recipient-container"] [title]');
	if (isAolMail()) selectors.push('[data-recipient-chip]');
	if (isVkMail()) selectors.push(VK_RECIPIENT_CHIP);
	if (isZohoMail()) selectors.push(ZOHO_RECIPIENT_CHIP);
	if (isTutaMail()) selectors.push(TUTA_RECIPIENT_CHIP);
	if (isRoundcube()) selectors.push('textarea[data-recipient-input]', 'ul.recipient-input li.recipient');
	if (isFreshdesk()) selectors.push('[aria-label="To combo box"]', '[aria-label="Cc combo box"]', '[aria-label="Bcc combo box"]', '[placeholder="To combo box"]', '[placeholder="Cc combo box"]', '[placeholder="Bcc combo box"]');
	for (const node of scope.querySelectorAll<HTMLElement>(selectors.join(','))) {
		if (!node.getClientRects().length) continue;
		if (node.closest('[name="from"], [aria-label^="From:" i], [aria-label^="From " i], [data-testid*="from-address" i]')) continue;
		values.push(node.getAttribute('email') || '', node.getAttribute('data-email') || '',
			node.getAttribute('data-hovercard-id') || '', node.getAttribute('title') || '',
			node.getAttribute('aria-label') || '', vkChipAddress(node), fieldValue(node));
	}
	if (isFreshdesk()) {
		const heading = scope.textContent?.slice(0, 1500) || '';
		for (const match of heading.matchAll(/\b(?:To|Cc|Bcc)\s*:\s*([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})/gi)) values.push(match[1]!);
		const labels = scope.ownerDocument.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
		let node: Node | null;
		while ((node = labels.nextNode())) {
			if (!/^(?:To|Cc|Bcc)\s*:?$/i.test(node.textContent?.trim() || '')) continue;
			let parent = node.parentElement;
			for (let depth = 0; parent && parent !== scope && depth < 3; depth++, parent = parent.parentElement) {
				if (parent.closest('[contenteditable], [data-onion-control]')) break;
				if (parent.textContent && parent.textContent.length < 500 && parent.textContent.match(EMAIL)) {
					values.push(parent.textContent);
					break;
				}
			}
		}
	}
	return [...new Set(values.flatMap((value) => value.match(EMAIL) || []).map((value) => value.toLowerCase()))];
}

function yandexInlineReplyFullComposer(scope: HTMLElement): HTMLElement | null {
	if (!isYandexMail()) return null;
	const inline = scope.closest<HTMLElement>('.qa-QuickReply') || scope.querySelector<HTMLElement>('.qa-QuickReply');
	if (!inline) return null;
	// The quick reply does not expose its To address; the sender may differ
	// from Reply-To. Open the full form before any send decision.
	return inline.querySelector<HTMLElement>('.qa-QuickReply-FullComposeButton');
}

async function removeRecipients(scope: HTMLElement, addresses: string[]): Promise<void> {
	const before = recipientEmails(scope);
	const remove = new Set(addresses.map((email) => email.toLowerCase()));
	const keptRecipients = before.filter((email) => !remove.has(email));
	if (!keptRecipients.length) throw new Error('Removing recipients would leave this draft without an address.');
	if (isYahooMail()) {
		const collapsed = scope.querySelector<HTMLElement>('[data-test-id="collapsed-recipient-container"]');
		if (collapsed?.getClientRects().length) {
			collapsed.click();
			await new Promise((resolve) => setTimeout(resolve, 80));
		}
	}
	for (const node of scope.querySelectorAll<HTMLElement>(`input[name="to"], input[name="cc"], input[name="bcc"], input[type="email"], [email], [data-email], .vR, [data-testid*="recipient"], [data-testid="composer-addresses-item-label"], [class*="validPill-"], [data-test-id="pill-container"], [data-recipient-chip], ${VK_RECIPIENT_CHIP}, ${ZOHO_RECIPIENT_CHIP}, ${TUTA_RECIPIENT_CHIP}`)) {
		const value = node instanceof HTMLInputElement ? node.value : '';
		const address = [value, node.getAttribute('email'), node.getAttribute('data-email'), node.getAttribute('title'), node.getAttribute('aria-label'), vkChipAddress(node), node.matches(`.vR,[data-testid="composer-addresses-item-label"],[class*="validPill-"],[data-test-id="pill-container"],[data-recipient-chip],${VK_RECIPIENT_CHIP},${ZOHO_RECIPIENT_CHIP},${TUTA_RECIPIENT_CHIP}`) ? node.textContent : '']
			.filter(Boolean).flatMap((item) => item!.match(EMAIL) || []).map((item) => item.toLowerCase());
		if (!address.some((email) => remove.has(email))) continue;
		if (node instanceof HTMLInputElement) {
			const kept = (value.match(EMAIL) || []).filter((email) => !remove.has(email.toLowerCase()));
			Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(node, kept.join(', '));
			node.dispatchEvent(new Event('input', { bubbles: true }));
			node.dispatchEvent(new Event('change', { bubbles: true }));
			continue;
		}
		if (isTutaMail() && node.matches(TUTA_RECIPIENT_CHIP)) {
			node.click();
			await new Promise((resolve) => setTimeout(resolve, 0));
			const removeButton = [...document.querySelectorAll<HTMLButtonElement>('button')]
				.find((button) => button.getClientRects().length > 0 && button.textContent?.trim() === 'Remove');
			if (!removeButton) throw new Error('Could not remove a Tuta recipient. Review the composer before sending.');
			removeButton.click();
			continue;
		}
		const chip = node.closest<HTMLElement>(`.vR,[data-testid="composer-addresses-item"],[class*="validPill-"],[data-test-id="pill-container"],[data-recipient-chip],${VK_RECIPIENT_CHIP},${ZOHO_RECIPIENT_CHIP}`) || node;
		if (!chip.isConnected) continue;
		const removeButton = (isAolMail() && chip.matches('[data-recipient-chip]')) || (isVkMail() && chip.matches(VK_RECIPIENT_CHIP))
			? chip.querySelector<HTMLElement>('button')
			: chip.querySelector<HTMLElement>('.vM, .composer-addresses-item-remove, #removeButton, .msi-close, [aria-label*="remove" i], [aria-label^="Clear contact" i], [title*="remove" i], [data-testid*="remove" i], button[aria-label*="delete" i]');
		if (removeButton) removeButton.click();
	}
	await new Promise((resolve) => setTimeout(resolve, 250));
	const after = recipientEmails(scope);
	if (after.some((email) => remove.has(email)) || keptRecipients.some((email) => !after.includes(email))) {
		throw new Error('Could not safely remove the unsupported recipients. Review the composer before sending.');
	}
}

async function removeOnionRecipients(scope: HTMLElement): Promise<void> {
	return removeRecipients(scope, splitRecipients(recipientEmails(scope)).onion);
}

function showDialog(title: string, message: string, actions: { label: string; primary?: boolean; disabled?: boolean; run: () => void }[]): void {
	const host = document.createElement('div');
	host.style.cssText = 'position:fixed;inset:0;z-index:2147483647';
	const root = host.attachShadow({ mode: 'closed' });
	const backdrop = document.createElement('div');
	backdrop.style.cssText = 'position:fixed;inset:0;background:#0009;display:grid;place-items:center;font:14px system-ui,sans-serif';
	const card = document.createElement('section');
	card.setAttribute('role', 'alertdialog');
	card.setAttribute('aria-label', title);
	card.style.cssText = 'background:white;color:#1d1d1d;max-width:420px;padding:24px;border-radius:12px;box-shadow:0 12px 36px #0005';
	const heading = document.createElement('h2');
	heading.textContent = title;
	heading.style.margin = '0 0 12px';
	const text = document.createElement('p');
	text.textContent = message;
	text.style.overflowWrap = 'anywhere';
	const row = document.createElement('div');
	row.style.cssText = 'display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap';
	for (const action of actions) {
		const button = document.createElement('button');
		button.textContent = action.label;
		button.style.cssText = `padding:8px 14px;border-radius:7px;cursor:pointer;border:1px solid #b8b8b8;background:${action.primary ? '#e52d2f' : 'white'};color:${action.primary ? 'white' : '#222'}`;
		button.disabled = action.disabled === true;
		if (button.disabled) button.style.cssText += ';opacity:.45;cursor:not-allowed';
		button.addEventListener('click', () => { host.remove(); action.run(); });
		row.append(button);
	}
	card.append(heading, text, row);
	backdrop.append(card);
	root.append(backdrop);
	document.documentElement.append(host);
	(row.querySelector('button') as HTMLButtonElement | null)?.focus();
}

function composeKeyReference(): string | undefined {
	const key = new URL(location.href).searchParams.get('key')?.trim() || '';
	return /^https:\/\//i.test(key) ? key : undefined;
}

async function discoveryContext(scope: HTMLElement): Promise<KeyDiscoveryContext> {
	const result: KeyDiscoveryContext = {};
	if (keyDetectionOrder.includes('key-parameter')) result.keyReference = composeKeyReference();
	if (keyDetectionOrder.includes('message-body')) {
		const body = bodyField(scope);
		const links = [...document.querySelectorAll<HTMLAnchorElement>('a[href]')]
			.filter((link) => link.getClientRects().length > 0)
			.map((link) => link.href);
		const text = `${body ? fieldValue(body) : ''}\n${document.body.innerText.slice(0, 2 * 1024 * 1024)}`;
		const urls = [...links, ...(text.match(/https:\/\/[^\s<>"']+/gi) ?? [])];
		result.bodyKeyUrls = [...new Set(urls.map((value) => value.replace(/[.,;)]$/, '')).filter((value) =>
			/^https:\/\//i.test(value) && /(?:pgp|gpg|key|\.asc(?:$|[?#]))/i.test(value)))].slice(0, 8);
	}
	if (keyDetectionOrder.includes('attachment')) {
		const data: string[] = [];
		const links = [...document.querySelectorAll<HTMLElement>('a[href], [download_url], [data-download-url]')].filter((link) =>
			link.getClientRects().length > 0 && /(?:\.asc|\.pgp|\.gpg|public.?key|pgp.?key)/i.test(
				`${link.getAttribute('download') || ''} ${link.parentElement?.textContent || ''} ${link.getAttribute('aria-label') || ''} ${link.getAttribute('href') || ''} ${link.getAttribute('download_url') || ''} ${link.getAttribute('data-download-url') || ''}`));
		for (const link of links.slice(0, 8)) {
			try {
				const raw = link.getAttribute('href') || link.getAttribute('download_url') || link.getAttribute('data-download-url') || '';
				const nested = raw.search(/https:\/\/|blob:/i);
				const url = new URL(nested > 0 ? raw.slice(nested) : raw, location.href);
				if (url.origin !== location.origin && url.protocol !== 'blob:') continue;
				const controller = new AbortController();
				const timeout = setTimeout(() => controller.abort(), 4000);
				let response: Response;
				try { response = await fetch(url, { credentials: 'include', signal: controller.signal }); }
				finally { clearTimeout(timeout); }
				if (!response.ok || Number(response.headers.get('content-length')) > 512 * 1024 || !response.body) continue;
				const reader = response.body.getReader();
				const chunks: Uint8Array[] = [];
				let size = 0;
				for (;;) {
					const { done, value } = await reader.read();
					if (done) break;
					size += value.length;
					if (size > 512 * 1024) { await reader.cancel(); break; }
					chunks.push(value);
				}
				if (size > 512 * 1024) continue;
				const bytes = new Uint8Array(size);
				let position = 0;
				for (const chunk of chunks) { bytes.set(chunk, position); position += chunk.length; }
				let binary = '';
				for (let offset = 0; offset < bytes.length; offset += 8192) binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
				data.push(btoa(binary));
			} catch { /* Unavailable attachments do not block other sources. */ }
		}
		result.attachmentKeys = data;
	}
	return result;
}

async function fileData(file: File): Promise<string> {
	if (file.size > 512 * 1024) throw new Error('Public key file exceeds 512 KB.');
	const bytes = new Uint8Array(await file.arrayBuffer());
	let binary = '';
	for (let offset = 0; offset < bytes.length; offset += 8192) binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
	return btoa(binary);
}

async function attachKey(scope: HTMLElement, identity: string): Promise<string> {
	const armor = await send<string>({ type: 'exportPublic', identity });
	const input = [...scope.querySelectorAll<HTMLInputElement>('input[type="file"]')].find((item) => !item.disabled);
	if (!input) throw new Error('This composer has no accessible attachment input. Attach your public key manually.');
	const transfer = new DataTransfer();
	for (const file of Array.from(input.files || [])) transfer.items.add(file);
	transfer.items.add(new File([armor], 'onion-email-public-key.asc', { type: 'application/pgp-keys' }));
	input.files = transfer.files;
	input.dispatchEvent(new Event('change', { bubbles: true }));
	return 'Public key added to the draft attachments. Verify it before sending.';
}

async function encryptComposer(scope: HTMLElement, selected?: { identity?: string; keyReference?: string; keyData?: string; recipientKeyOverrides?: Record<string, RecipientKeyOverride>; discovery?: KeyDiscoveryContext; recipients?: string[]; range?: Range; inputSelection?: { start: number; end: number }; sign?: boolean }): Promise<boolean> {
	const field = bodyField(scope);
	if (!field) throw new Error('Could not find the message body. Use the extension menu instead.');
	const originalBody = fieldValue(field);
	const text = selected?.range?.toString() || (field instanceof HTMLTextAreaElement && selected?.inputSelection
		? field.value.slice(selected.inputSelection.start, selected.inputSelection.end) : originalBody);
	if (text.includes(PGP_START)) throw new Error('This message is already encrypted.');
	if (selected?.sign && text.includes(PGP_SIGNED)) throw new Error('This message is already signed. Use Encrypt to protect the existing signature.');
	const recipients = selected?.recipients || recipientEmails(scope);
	if (!recipients.length) throw new Error('Enter a recipient address in the encryption dialog.');
	const sender = selected?.sign ? await signingSender(scope) : '';
	const [signingKeys, signingPreferences] = selected?.sign ? await Promise.all([
		send<Pick<Keyring, 'identities' | 'defaultFingerprint'>>({ type: 'contentKeyring' }),
		send<Pick<Preferences, 'defaultIdentity'>>({ type: 'contentPreferences' }),
	]) : [null, null];
	const identity = selected?.sign && signingKeys && signingPreferences
		? sender
			? signingIdentityForSender(signingKeys.identities, sender, signingPreferences.defaultIdentity)
			: fallbackSigningIdentity(signingKeys.identities, signingPreferences.defaultIdentity, signingKeys.defaultFingerprint)
		: selected?.identity;
	if (selected?.sign && !identity) throw new Error(sender
		? `No local signing key matches the From address ${sender}. Enable the application holding its private key in Settings.`
		: 'No local private signing key is available. Enable a local application and choose a signing key in Settings.');
	const request: EncryptRequest = {
		type: 'encrypt', text, recipients, identity,
		keyReference: selected?.keyReference, keyData: selected?.keyData,
		recipientKeyOverrides: selected?.recipientKeyOverrides, discovery: selected?.discovery,
		...(selected?.sign ? { sign: true, sender, signingFallback: !sender } : {}),
	};
	const applyEncrypted = async (encrypted: string, usedIdentity = identity): Promise<boolean> => {
		if (!field.isConnected || fieldValue(field) !== originalBody) throw new Error('The draft changed during encryption. Try again.');
		if (selected?.sign) {
			const currentSender = composeSender(scope);
			if (sender && currentSender !== sender) throw new Error('The From address changed while signing. Try again.');
			if (!sender && currentSender && !signingKeys?.identities.some((key) => key.fingerprint === usedIdentity && key.emails.includes(currentSender))) {
				throw new Error(`The From address ${currentSender} became available and does not match the chosen signing key.`);
			}
		}
		if (selected?.range && !field.contains(selected.range.commonAncestorContainer)) throw new Error('The selected draft text changed. Try again.');
		if (field instanceof HTMLTextAreaElement && selected?.inputSelection) {
			field.setRangeText(encrypted, selected.inputSelection.start, selected.inputSelection.end, 'select');
			field.dispatchEvent(new Event('input', { bubbles: true }));
		} else if (selected?.range) {
			selected.range.deleteContents();
			selected.range.insertNode(document.createTextNode(encrypted));
			field.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: encrypted }));
		} else setField(field, encrypted);
		let attachmentReady = true;
		if (attachPublicKey) {
			try { await attachKey(scope, usedIdentity || ''); }
			catch (error) {
				attachmentReady = false;
				showDialog('Could not attach public key', error instanceof Error ? error.message : String(error), [
					{ label: 'OK', primary: true, run: () => field.focus() },
				]);
			}
		}
		if (isSupportedMailPage()) {
			scanComposeButtons();
			if (isProtonMail()) window.setTimeout(scanComposeButtons, 250);
		}
		return attachmentReady;
	};
	const openSigningPrompt = async (): Promise<boolean> => {
		const id = crypto.randomUUID();
		pendingSignedEncryptions.set(id, { request, apply: async (encrypted, chosenIdentity) => { await applyEncrypted(encrypted, chosenIdentity); }, expiresAt: Date.now() + 5 * 60 * 1000 });
		try { await send({ type: 'openSigner', id, identity: identity!, sender, fallback: !sender, mode: 'encrypt-sign' }); }
		catch (failure) { pendingSignedEncryptions.delete(id); throw failure; }
		setTimeout(() => pendingSignedEncryptions.delete(id), 5 * 60 * 1000);
		return false;
	};
	if (selected?.sign && !sender) return openSigningPrompt();
	try { return await applyEncrypted(await send<string>(request)); }
	catch (error) {
		if (!selected?.sign || (error as Error & { code?: string }).code !== 'PASSPHRASE_REQUIRED') throw error;
		return openSigningPrompt();
	}
}

function isEncryptedDraft(scope: HTMLElement): boolean {
	const field = bodyField(scope);
	if (!field) return false;
	const text = fieldValue(field).trim();
	return text.startsWith(PGP_START) && text.endsWith(PGP_END);
}

function syncTutaEncryptionNotice(scope: HTMLElement): void {
	if (!isTutaMail()) return;
	const notice = scope.querySelector<HTMLElement>('[data-testid="tf:subject_label"] > small.noselect');
	if (!notice) return;
	const current = notice.textContent?.trim() || '';
	if (current && current !== TUTA_PGP_NOTICE) tutaNativeNotices.set(notice, current);
	const primary = composeActionMode(showEncryptOnlyForOnion, splitRecipients(recipientEmails(scope)).onion.length) === 'primary';
	const next = isEncryptedDraft(scope) || primary ? TUTA_PGP_NOTICE : tutaNativeNotices.get(notice) || current;
	if (current !== next) notice.textContent = next;
}

function sameRecipients(expected: string[], actual: string[]): boolean {
	return expected.length === actual.length && expected.every((email) => actual.includes(email));
}

async function sendPreparedDraft(scope: HTMLElement, sendButton: HTMLElement, recipients: string[]): Promise<void> {
	await new Promise((resolve) => setTimeout(resolve, 150));
	if (!sendButton.isConnected) throw new Error('The Send button changed. Review the encrypted draft and send it manually.');
	if (isFreshdesk() && !recipientEmails(scope).length) {
		const collapsed = [...scope.querySelectorAll<HTMLButtonElement>('button')]
			.find((button) => button.getClientRects().length > 0 && button.textContent?.trim() === String(recipients.length));
		collapsed?.click();
		if (collapsed) await new Promise((resolve) => setTimeout(resolve, 0));
	}
	if (!sameRecipients(recipients, recipientEmails(scope))) {
		throw new Error('Recipients changed during encryption. Review the encrypted draft and send it manually.');
	}
	nativeSendClicks.add(sendButton);
	try { sendButton.click(); }
	finally { nativeSendClicks.delete(sendButton); }
}

function currentComposer(): HTMLElement | null {
	const active = document.activeElement;
	if (isZohoMail()) {
		const frames = [...document.querySelectorAll<HTMLIFrameElement>('iframe.ze_area')]
			.filter((frame) => frame.getClientRects().length > 0 && zohoEditor(frame.parentElement || document.body));
		if (frames.length) return composerScope(frames.at(-1)!);
	}
	if (isProtonMail()) {
		if (active instanceof HTMLElement && active.closest('[data-testid^="composer-"]')) {
			const scope = composerScope(active);
			if (bodyField(scope)) return scope;
		}
		const composers = [...document.querySelectorAll<HTMLElement>('[data-testid^="composer-"]')]
			.filter((item) => item.getClientRects().length > 0 && bodyField(item));
		if (composers.length) return composers.at(-1)!;
	}
	if (active instanceof HTMLElement && active.matches(EDITABLE) && bodyField(composerScope(active))) return composerScope(active);
	const fields = [...document.querySelectorAll<HTMLElement>(BODY)];
	const field = fields.filter((item) => item.getClientRects().length > 0).at(-1);
	return field ? composerScope(field) : null;
}

function isSendButton(element: Element): boolean {
	const button = element.closest('button, [role="button"], input[type="submit"]') as HTMLElement | null;
	if (!button) return false;
	if (isFreshdesk() && /send and set as/i.test(`${button.textContent || ''} ${button.getAttribute('aria-label') || ''}`)) return false;
	if (button.dataset.onionPrimarySend) return true;
	if (isFreshdesk() && button.textContent?.trim() === 'Forward') {
		let parent = button.parentElement;
		for (let depth = 0; parent && parent !== document.body && depth < 6; depth++, parent = parent.parentElement) {
			const editor = parent.querySelector<HTMLElement>('[contenteditable="true"], [contenteditable=""]');
			if (parent.querySelector('[aria-label="To combo box"], [placeholder="To combo box"]') && editor
				&& button.getBoundingClientRect().top >= editor.getBoundingClientRect().bottom - 20) return true;
		}
		return false;
	}
	return [button.getAttribute('aria-label'), button.getAttribute('title'),
		button.getAttribute('value'), button.textContent].some((label) => label && isSendLabel(label));
}

function sendInsertAnchor(button: HTMLElement): HTMLElement {
	const group = button.parentElement;
	if (group && group !== document.body && group.children.length <= 2 &&
		group.getBoundingClientRect().width <= 250 && group.getBoundingClientRect().height <= 60) {
		const other = [...group.children].find((child) => child !== button) as HTMLElement | undefined;
		const label = other ? `${other.getAttribute('aria-label') || ''} ${other.getAttribute('title') || ''} ${other.getAttribute('data-tooltip') || ''}` : '';
		if (!other || (/send.*(?:option|schedule|later)|(?:option|schedule).*send/i.test(label) && other.getBoundingClientRect().width <= 64)) return group;
	}
	let sibling = button.nextElementSibling as HTMLElement | null;
	while (sibling && (!sibling.getClientRects().length || sibling.hasAttribute('data-onion-control'))) sibling = sibling.nextElementSibling as HTMLElement | null;
	if (!sibling) return button;
	const label = `${sibling.getAttribute('aria-label') || ''} ${sibling.getAttribute('title') || ''} ${sibling.getAttribute('data-tooltip') || ''} ${sibling.getAttribute('data-testid') || ''}`;
	const compactControl = sibling.matches('button, [role="button"], [aria-haspopup]')
		|| Boolean(sibling.querySelector('button, [role="button"], [aria-haspopup]'));
	const adjacentDropdown = compactControl && sibling.getBoundingClientRect().width <= 64
		&& sibling.getBoundingClientRect().height <= 48 && (button.parentElement?.children.length || 0) <= 4
		&& (sibling.matches('[aria-haspopup]') || Boolean(sibling.querySelector('[aria-haspopup]')) || /^[⌄⌃▾▿▼∨]$/.test((sibling.textContent || '').trim()));
	return /send.*(?:option|schedule|later)|(?:option|schedule).*send/i.test(label) || adjacentDropdown ? sibling : button;
}

function sendDropdown(button: HTMLElement): HTMLElement | null {
	if (isYandexMail() || isFastmail()) return null;
	if (isFreshdesk()) {
		const dropdown = button.parentElement?.querySelector<HTMLElement>('button[aria-label="Send and set as"]');
		if (dropdown) return dropdown;
	}
	if (isYahooMail() && button.matches('[data-test-id="compose-send-button"]')) {
		return button.parentElement?.parentElement?.querySelector<HTMLElement>('[data-test-id="scheduled-send-menu-button"]') || null;
	}
	if (isProtonMail()) {
		const group = button.closest<HTMLElement>('[data-testid="composer:send-actions"]');
		const dropdown = group?.querySelector<HTMLElement>('[data-testid="composer:scheduled-send:open-dropdown"]');
		if (dropdown) return dropdown;
	}
	const anchor = sendInsertAnchor(button);
	return anchor !== button
		? (anchor.contains(button)
			? [...anchor.querySelectorAll<HTMLElement>('button, [role="button"], [aria-haspopup]')].find((item) => item !== button && !button.contains(item)) || null
			: anchor.matches('button, [role="button"], [aria-haspopup]') ? anchor : anchor.querySelector<HTMLElement>('button, [role="button"], [aria-haspopup]'))
		: null;
}

async function openEncryptDialog(scope: HTMLElement, withKey = false, range?: Range, inputSelection?: { start: number; end: number }, sendButton?: HTMLElement, missingKeys: string[] = [], selectedTarget = 'primary', sign = false): Promise<void> {
	const host = document.createElement('div');
	host.style.cssText = 'position:fixed;inset:0;z-index:2147483647';
	const root = host.attachShadow({ mode: 'closed' });
	const backdrop = document.createElement('div');
	backdrop.style.cssText = 'position:fixed;inset:0;background:#0009;display:grid;place-items:center;font:14px system-ui';
	const card = document.createElement('form');
	card.style.cssText = 'background:#fff;color:#222;width:min(440px,calc(100vw - 32px));padding:22px;border-radius:12px;box-shadow:0 12px 36px #0005';
	const title = document.createElement('h2');
	title.textContent = sign ? withKey ? 'Sign & Encrypt with a key' : 'Sign & Encrypt draft' : withKey ? 'Encrypt with a key' : sendButton ? 'Encrypt & Send' : 'Encrypt draft';
	title.style.margin = '0 0 12px';
	const recipients = document.createElement('input');
	recipients.value = recipientEmails(scope).join(', ');
	recipients.placeholder = 'recipient@example.com';
	const target = document.createElement('select');
	const accessNote = document.createElement('p');
	accessNote.style.cssText = 'font-size:12px;color:#8a272b;line-height:1.4;margin:0 0 10px;overflow-wrap:anywhere';
	const updateTargets = () => {
		const emails = [...new Set((recipients.value.match(EMAIL) || []).map((item) => item.toLowerCase()))];
		const previous = target.value || selectedTarget;
		target.replaceChildren();
		const primary = document.createElement('option');
		primary.value = 'primary';
		primary.textContent = emails[0] ? `Primary — ${emails[0]}` : 'Primary recipient';
		target.append(primary);
		if (emails.length > 1) {
			const others = document.createElement('optgroup');
			others.label = 'Other recipients';
			for (const email of emails.slice(1)) {
				const option = document.createElement('option');
				option.value = `email:${email}`;
				option.textContent = email;
				others.append(option);
			}
			target.append(others);
		}
		target.value = [...target.options].some((option) => option.value === previous) ? previous : 'primary';
		accessNote.textContent = recipientAccessNote(emails, target.value);
		target.hidden = emails.length < 2;
		accessNote.hidden = emails.length < 2;
		targetLabel.style.display = emails.length < 2 ? 'none' : 'block';
	};
	const targetLabel = label('Encrypt for');
	updateTargets();
	target.addEventListener('change', () => { accessNote.textContent = recipientAccessNote((recipients.value.match(EMAIL) || []).map((item) => item.toLowerCase()), target.value); });
	const keyRows = document.createElement('div');
	let localKeys: Identity[] = [];
	let localKeysLoaded = false;
	const controls = new Map<string, { picker: HTMLSelectElement; search: HTMLInputElement; reference: HTMLInputElement; file: HTMLInputElement }>();
	const renderKeyRows = () => {
		if (!withKey) return;
		const previous = new Map(controls);
		keyRows.replaceChildren();
		controls.clear();
		const emails = [...new Set((recipients.value.match(EMAIL) || []).map((item) => item.toLowerCase()))];
		const targets = emails.length ? recipientTargets(emails, target.value) : [];
		for (const email of targets) {
			const row = document.createElement('div');
			row.style.cssText = 'padding:5px 0 10px;border-top:1px solid #e6e6e8';
			const picker = document.createElement('select');
			picker.hidden = true;
			const placeholder = document.createElement('option');
			placeholder.value = '';
			placeholder.textContent = 'Choose a local public key';
			picker.append(placeholder);
			const matching = localKeys.filter((item) => item.emails.includes(email));
			for (const key of [...matching, ...localKeys.filter((item) => !item.emails.includes(email))]) {
				const option = document.createElement('option');
				option.value = key.fingerprint;
				option.textContent = publicKeyLabel(key, localKeys, email);
				picker.append(option);
			}
			const pickerBox = document.createElement('div');
			pickerBox.style.cssText = 'position:relative;margin:4px 0 11px';
			const search = document.createElement('input');
			search.type = 'search';
			search.placeholder = localKeysLoaded ? 'Search local public keys' : 'Loading local public keys…';
			search.setAttribute('role', 'combobox');
			search.setAttribute('aria-label', `Search public keys for ${email}`);
			search.setAttribute('aria-autocomplete', 'list');
			search.setAttribute('aria-expanded', 'false');
			search.style.cssText = 'box-sizing:border-box;width:100%;min-height:36px;padding:7px 32px 7px 9px;border:1px solid #c8c8cd;border-radius:6px;background:#fff;color:#222;font:inherit';
			const chevron = document.createElement('span');
			chevron.append(svgIcon(chevronIcon));
			chevron.style.cssText = 'position:absolute;right:10px;top:50%;width:16px;height:16px;transform:translateY(-50%);pointer-events:none;opacity:.7';
			chevron.querySelector('svg')!.setAttribute('style', 'width:16px;height:16px');
			const menu = document.createElement('div');
			menu.setAttribute('role', 'listbox');
			menu.hidden = true;
			menu.style.cssText = 'position:absolute;z-index:2;top:100%;left:0;right:0;max-height:210px;overflow:auto;background:#fff;border:1px solid #c8c8cd;border-radius:6px;box-shadow:0 8px 20px #0002';
			const keyLabel = (key: Identity) => publicKeyLabel(key, localKeys, email);
			const closeMenu = () => { menu.hidden = true; search.setAttribute('aria-expanded', 'false'); };
			const renderMenu = () => {
				menu.replaceChildren();
				const query = picker.value ? '' : search.value.trim().toLowerCase();
				let count = 0;
				for (const [heading, keys] of [
					['Matching local keys', matching],
					['Other local keys', localKeys.filter((item) => !item.emails.includes(email))],
				] as const) {
					const found = keys.filter((key) => `${key.label} ${key.emails.join(' ')} ${key.fingerprint}`.toLowerCase().includes(query));
					if (!found.length) continue;
					const caption = document.createElement('div');
					caption.textContent = heading;
					caption.style.cssText = 'padding:7px 9px 3px;color:#666;font-size:11px;font-weight:700';
					menu.append(caption);
					for (const key of found) {
						const option = document.createElement('button');
						option.type = 'button';
						option.setAttribute('role', 'option');
						option.setAttribute('aria-selected', String(picker.value === key.fingerprint));
						option.textContent = keyLabel(key);
						option.style.cssText = 'display:block;width:100%;padding:8px 9px;text-align:left;border:0;background:#fff;color:#222;font:inherit;cursor:pointer;overflow-wrap:anywhere';
						option.disabled = !key.emails.length;
						if (option.disabled) option.style.opacity = '.5';
						option.addEventListener('click', () => { picker.value = key.fingerprint; search.value = keyLabel(key); picker.dispatchEvent(new Event('change')); closeMenu(); });
						menu.append(option);
						count++;
					}
				}
				if (!count) {
					const empty = document.createElement('div');
					empty.textContent = localKeysLoaded ? 'No matching local keys' : 'Loading local public keys…';
					empty.style.cssText = 'padding:10px;color:#666';
					menu.append(empty);
				}
			};
			const openMenu = () => { renderMenu(); menu.hidden = false; search.setAttribute('aria-expanded', 'true'); };
			search.addEventListener('focus', openMenu);
			search.addEventListener('click', openMenu);
			search.addEventListener('input', () => { picker.value = ''; openMenu(); picker.dispatchEvent(new Event('change')); });
			search.addEventListener('keydown', (event) => {
				if (event.key === 'Escape') { event.preventDefault(); closeMenu(); search.blur(); }
				if (event.key === 'Enter' && !menu.hidden) {
					event.preventDefault();
					const first = menu.querySelector<HTMLButtonElement>('button');
					if (first && !first.disabled) first.click();
				}
			});
			pickerBox.addEventListener('focusout', (event) => { if (!pickerBox.contains(event.relatedTarget as Node | null)) closeMenu(); });
			pickerBox.append(picker, search, chevron, menu);
			const warning = document.createElement('p');
			warning.style.cssText = 'font-size:12px;color:#8a272b;margin:0 0 8px';
			picker.addEventListener('change', () => {
				const key = localKeys.find((item) => item.fingerprint === picker.value);
				warning.textContent = key && !key.emails.includes(email) ? `This key is not labelled for ${email}. Only its private-key holder can decrypt the message.` : '';
			});
			const reference = document.createElement('input');
			reference.placeholder = 'https://example.com/pgp.asc or example.com';
			if (targets.length === 1) reference.value = composeKeyReference() || '';
			const referenceBox = document.createElement('div');
			referenceBox.style.cssText = 'position:relative;margin:4px 0 0';
			const paste = document.createElement('button');
			paste.type = 'button';
			paste.append(svgIcon(pasteIcon));
			paste.querySelector('svg')!.setAttribute('style', 'width:16px;height:16px');
			paste.setAttribute('aria-label', 'Paste public key URL or website');
			paste.title = 'Paste public key URL or website';
			paste.style.cssText = 'position:absolute;right:4px;top:50%;display:flex;align-items:center;justify-content:center;width:28px;height:28px;min-height:28px;margin:0;padding:5px;transform:translateY(-50%);border:1px solid #c8c8cd;border-radius:5px;background:#f7f7f8;color:#222;cursor:pointer';
			const referenceStatus = document.createElement('p');
			referenceStatus.setAttribute('role', 'status');
			referenceStatus.hidden = true;
			referenceStatus.style.cssText = 'font-size:12px;line-height:1.4;margin:4px 0 11px;overflow-wrap:anywhere';
			const file = document.createElement('input');
			file.type = 'file';
			file.accept = '.asc,.pgp,.gpg,.txt,application/pgp-keys';
			for (const input of [reference, file]) input.style.cssText = 'box-sizing:border-box;width:100%;min-height:36px;padding:7px;margin:4px 0 11px;border:1px solid #c8c8cd;border-radius:6px;background:#fff;color:#222;font:inherit';
			reference.style.cssText = 'box-sizing:border-box;width:100%;min-height:36px;padding:7px 43px 7px 9px;border:1px solid #c8c8cd;border-radius:6px;background:#fff;color:#222;font:inherit';
			referenceBox.append(reference, paste);
			const prior = previous.get(email);
			if (prior && [...picker.options].some((item) => item.value === prior.picker.value)) picker.value = prior.picker.value;
			if (prior) reference.value = prior.reference.value;
			if (prior?.file.files?.[0]) {
				const transfer = new DataTransfer();
				transfer.items.add(prior.file.files[0]);
				file.files = transfer.files;
			}
			if (!picker.value && !reference.value && !file.files?.length && matching.length) picker.value = matching[0]!.fingerprint;
			const currentKey = localKeys.find((item) => item.fingerprint === picker.value);
			search.value = currentKey ? keyLabel(currentKey) : prior?.search.value || '';
			if (currentKey && !currentKey.emails.includes(email)) warning.textContent = `This key is not labelled for ${email}. Only its private-key holder can decrypt the message.`;
			let validationVersion = 0;
			let validationTimer = 0;
			const validateReference = () => {
				const value = reference.value.trim();
				const version = ++validationVersion;
				clearTimeout(validationTimer);
				if (!value) { referenceStatus.textContent = ''; referenceStatus.hidden = true; return; }
				referenceStatus.hidden = false;
				referenceStatus.style.color = '#666';
				referenceStatus.textContent = 'Checking for a matching public key…';
				validationTimer = window.setTimeout(async () => {
					try {
						const result = await send<KeyReferenceValidation>({ type: 'validateKeyReference', email, reference: value });
						if (version !== validationVersion || !row.isConnected) return;
						referenceStatus.style.color = result.matched ? '#17663e' : '#b91d24';
						referenceStatus.textContent = result.matched
							? `Public key found for ${email}${result.fingerprint ? ` · ${result.fingerprint.slice(-16)}` : ''}.`
							: `A public key was found, but it does not contain ${email}.`;
					} catch (error) {
						if (version !== validationVersion || !row.isConnected) return;
						referenceStatus.style.color = '#b91d24';
						referenceStatus.textContent = error instanceof Error ? error.message : String(error);
					}
				}, 500);
			};
			reference.addEventListener('input', () => {
				if (reference.value.trim()) { picker.value = ''; search.value = ''; picker.dispatchEvent(new Event('change')); }
				validateReference();
			});
			paste.addEventListener('click', async () => {
				try {
					const value = (await navigator.clipboard.readText()).trim();
					if (!value) throw new Error('The clipboard is empty.');
					reference.value = value;
					reference.dispatchEvent(new Event('input', { bubbles: true }));
				} catch (error) {
					referenceStatus.hidden = false;
					referenceStatus.style.color = '#b91d24';
					referenceStatus.textContent = error instanceof Error ? error.message : 'Could not read the clipboard. Paste with Ctrl/Cmd+V.';
				}
			});
			file.addEventListener('change', () => { if (file.files?.length) { picker.value = ''; search.value = ''; picker.dispatchEvent(new Event('change')); } });
			row.append(label(`Public key for ${email}`), pickerBox, warning);
			row.append(label('Public key URL or website'), referenceBox, referenceStatus, label('Or a public key file'), file);
			keyRows.append(row);
			controls.set(email, { picker, search, reference, file });
			if (reference.value.trim()) validateReference();
		}
	};
	renderKeyRows();
	const status = document.createElement('p');
	status.setAttribute('role', 'status');
	status.style.cssText = 'font-size:12px;color:#b91d24;overflow-wrap:anywhere';
	if (missingKeys.length) status.textContent = `Automatic lookup did not find a key for ${missingKeys.join(', ')}. Choose a local key, URL, website, or file.`;
	const actions = document.createElement('div');
	actions.style.cssText = 'display:flex;justify-content:flex-end;gap:8px';
	const cancel = document.createElement('button');
	cancel.type = 'button'; cancel.textContent = 'Cancel';
	const submit = document.createElement('button');
	submit.type = 'submit'; submit.textContent = sign ? 'Sign & Encrypt' : sendButton ? 'Encrypt & Send' : 'Encrypt';
	submit.style.cssText = 'background:#e52d2f;color:#fff;border-color:#e52d2f';
	for (const input of [recipients, target]) input.style.cssText = 'box-sizing:border-box;width:100%;min-height:36px;padding:7px;margin:4px 0 11px;border:1px solid #c8c8cd;border-radius:6px;background:#fff;color:#222;font:inherit';
	for (const button of [cancel, submit]) button.style.cssText += ';padding:8px 14px;border:1px solid #bbb;border-radius:6px;cursor:pointer;font:600 13px system-ui';
	function label(value: string): HTMLElement { const element = document.createElement('label'); element.textContent = value; element.style.cssText = 'display:block;font-weight:600'; return element; }
	card.append(title, label('Recipients'), recipients);
	card.append(targetLabel, target, accessNote);
	card.append(keyRows);
	actions.append(cancel, submit);
	card.append(status, actions);
	backdrop.append(card);
	root.append(backdrop);
	document.documentElement.append(host);
	cancel.addEventListener('click', () => host.remove());
	backdrop.addEventListener('click', (event) => { if (event.target === backdrop) host.remove(); });
	recipients.addEventListener('input', updateTargets);
	recipients.addEventListener('change', renderKeyRows);
	target.addEventListener('change', renderKeyRows);
	card.addEventListener('submit', async (event) => {
		event.preventDefault();
		submit.disabled = true; status.textContent = sign ? 'Signing and encrypting…' : 'Encrypting…';
		try {
			const emails = [...new Set((recipients.value.match(EMAIL) || []).map((item) => item.toLowerCase()))];
			const actualRecipients = recipientEmails(scope);
			if ((sendButton || actualRecipients.length) && !sameRecipients(emails, actualRecipients)) {
				throw new Error('The encryption recipients must match the addresses in this draft. Update the composer first.');
			}
			const targets = recipientTargets(emails, target.value);
			const recipientKeyOverrides: Record<string, RecipientKeyOverride> = {};
			for (const email of withKey ? targets : []) {
				const control = controls.get(email);
				if (!control) throw new Error(`Choose a key source for ${email}.`);
				const fingerprint = control.picker.value;
				const keyReference = control.reference.value.trim();
				const keyFile = control.file.files?.[0];
				if (fingerprint && (keyReference || keyFile)) throw new Error(`Choose either a local key, URL, or file for ${email}.`);
				if (fingerprint) {
					const key = localKeys.find((item) => item.fingerprint === fingerprint);
					if (sendButton && key && !key.emails.includes(email)) {
						throw new Error(`The selected key is not labelled for ${email}. Choose a matching key before sending.`);
					}
					recipientKeyOverrides[email] = { fingerprint };
				}
				else if (keyReference && keyFile) throw new Error(`Choose a key URL or file for ${email}.`);
				else if (keyReference) recipientKeyOverrides[email] = { keyReference };
				else if (keyFile) recipientKeyOverrides[email] = { keyData: await fileData(keyFile) };
				else throw new Error(`Choose a local public key, URL, or file for ${email}.`);
			}
			const [keyring, preferences] = await Promise.all([
				send<Pick<Keyring, 'identities' | 'defaultFingerprint'>>({ type: 'contentKeyring' }),
				send<Pick<Preferences, 'defaultIdentity'>>({ type: 'contentPreferences' }),
			]);
			const identity = sign ? undefined : identityForSender(keyring.identities, composeSender(scope), preferences.defaultIdentity, keyring.defaultFingerprint);
			const ready = await encryptComposer(scope, { recipients: targets, identity, recipientKeyOverrides, discovery: await discoveryContext(scope), range, inputSelection, sign });
			if (sendButton && ready) {
				await sendPreparedDraft(scope, sendButton, emails);
				host.remove();
			} else host.remove();
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			if (!withKey && /no matching key for|no usable public key/i.test(message)) {
				host.remove();
				void openEncryptDialog(scope, true, range, inputSelection, sendButton, [recipientTargets((recipients.value.match(EMAIL) || []).map((item) => item.toLowerCase()), target.value)[0]!], target.value, sign);
				return;
			}
			status.textContent = message;
			submit.disabled = false;
		}
	});
	if (withKey) {
		void send<Identity[]>({ type: 'localPublicKeys' }).then((keys) => {
			if (!host.isConnected) return;
			localKeys = keys;
			localKeysLoaded = true;
			renderKeyRows();
		}).catch((error) => { if (host.isConnected) { localKeysLoaded = true; renderKeyRows(); status.textContent = error instanceof Error ? error.message : String(error); } });
	}
	recipients.focus();
}

async function encryptDraft(scope: HTMLElement, range?: Range, inputSelection?: { start: number; end: number }, sign = false): Promise<void> {
	const recipients = recipientEmails(scope);
	if (recipients.length !== 1) { await openEncryptDialog(scope, false, range, inputSelection, undefined, [], 'primary', sign); return; }
	const email = recipients[0]!;
	try {
		const [keyring, preferences] = await Promise.all([
			send<Pick<Keyring, 'identities' | 'defaultFingerprint'>>({ type: 'contentKeyring' }),
			send<Pick<Preferences, 'defaultIdentity'>>({ type: 'contentPreferences' }),
		]);
		const identity = sign ? undefined : identityForSender(keyring.identities, composeSender(scope), preferences.defaultIdentity, keyring.defaultFingerprint);
		await encryptComposer(scope, { recipients: [email], identity, discovery: await discoveryContext(scope), range, inputSelection, sign });
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		if (/no matching key for|no usable public key/i.test(message)) {
			await openEncryptDialog(scope, true, range, inputSelection, undefined, [email], 'primary', sign);
			return;
		}
		showDialog(sign ? 'Sign & Encrypt failed' : 'Encryption failed', message, [{ label: 'OK', primary: true, run: () => {} }]);
	}
}

async function signDraft(scope: HTMLElement): Promise<void> {
	const field = bodyField(scope);
	if (!field) throw new Error('Could not find the message body.');
	const text = fieldValue(field);
	if (!text.trim()) throw new Error('Write a message before signing it.');
	if (text.includes(PGP_START) || text.includes(PGP_SIGNED)) throw new Error('This draft is already encrypted or signed.');
	const sender = await signingSender(scope);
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
	const apply = (signed: string, chosenIdentity: string) => {
		if (!field.isConnected || fieldValue(field) !== text) throw new Error('The draft changed while signing. Try again.');
		const currentSender = composeSender(scope);
		if (sender && currentSender !== sender) throw new Error('The From address changed while signing. Try again.');
		if (!sender && currentSender && !keyring.identities.some((key) => key.fingerprint === chosenIdentity && key.emails.includes(currentSender))) {
			throw new Error(`The From address ${currentSender} became available and does not match the chosen signing key.`);
		}
		setField(field, signed, PGP_SIGNED);
	};
	const openSigningPrompt = async (): Promise<void> => {
		const id = crypto.randomUUID();
		pendingSignatures.set(id, { text, apply, expiresAt: Date.now() + 5 * 60 * 1000 });
		try { await send({ type: 'openSigner', id, identity, sender, fallback: !sender }); }
		catch (failure) { pendingSignatures.delete(id); throw failure; }
		setTimeout(() => pendingSignatures.delete(id), 5 * 60 * 1000);
	};
	if (!sender) return openSigningPrompt();
	try {
		apply(await send<string>({ type: 'sign', text, identity, sender }), identity);
	} catch (error) {
		if ((error as Error & { code?: string }).code !== 'PASSPHRASE_REQUIRED') throw error;
		await openSigningPrompt();
	}
}

function startSigning(scope: HTMLElement): void {
	void signDraft(scope).catch((error) => showDialog('Signing failed', error instanceof Error ? error.message : String(error), [
		{ label: 'OK', primary: true, run: () => {} },
	]));
}

async function encryptAndSendNow(scope: HTMLElement, sendButton: HTMLElement, recipients: string[], discovery?: KeyDiscoveryContext): Promise<void> {
	if (submittingSends.has(sendButton)) return;
	submittingSends.add(sendButton);
	try {
		if (!sameRecipients(recipients, recipientEmails(scope))) throw new Error('Recipients changed. Review the draft and try again.');
		const [keyring, preferences] = await Promise.all([
			send<Pick<Keyring, 'identities' | 'defaultFingerprint'>>({ type: 'contentKeyring' }),
			send<Pick<Preferences, 'defaultIdentity'>>({ type: 'contentPreferences' }),
		]);
		const primary = recipientTargets(recipients, 'primary')[0]!;
		const identity = identityForSender(keyring.identities, composeSender(scope), preferences.defaultIdentity, keyring.defaultFingerprint);
		const ready = await encryptComposer(scope, { recipients: [primary], identity, discovery: discovery || await discoveryContext(scope) });
		if (ready) await sendPreparedDraft(scope, sendButton, recipients);
	} finally { submittingSends.delete(sendButton); }
}

function showEncryptSendFailure(scope: HTMLElement, sendButton: HTMLElement, recipients: string[], error: unknown): void {
	const message = error instanceof Error ? error.message : String(error);
	if ((error as { code?: string } | null)?.code === 'EXTENSION_CONTEXT_INVALIDATED') {
		showDialog('Reload this mail tab', message, [{ label: 'OK', primary: true, run: () => {} }]);
		return;
	}
	if (/no matching key for|no usable public key|supplied key does not contain any recipient address/i.test(message)) {
		const missing = message.match(/No matching key for (.+?)\. /i)?.[1];
		void openEncryptDialog(scope, true, undefined, undefined, sendButton, missing ? [missing] : recipients);
		return;
	}
	showDialog('Encryption failed', message, [{ label: 'OK', primary: true, run: () => {} }]);
}

async function encryptAndSend(scope: HTMLElement, sendButton: HTMLElement): Promise<void> {
	if (encryptingSends.has(sendButton) || submittingSends.has(sendButton)) return;
	const recipients = recipientEmails(scope);
	if (!recipients.length) { await openEncryptDialog(scope, false, undefined, undefined, sendButton); return; }
	const field = bodyField(scope);
	if (!field || !fieldValue(field).trim()) {
		showDialog('Nothing to encrypt', 'Write a message before using Encrypt & Send.', [{ label: 'OK', primary: true, run: () => {} }]);
		return;
	}
	if (fieldValue(field).includes(PGP_START)) {
		showDialog('Already encrypted', 'This draft already contains an encrypted message. Review it, then use Send.', [{ label: 'OK', primary: true, run: () => {} }]);
		return;
	}
	encryptingSends.add(sendButton);
	const originalBusy = sendButton.getAttribute('aria-busy');
	sendButton.setAttribute('aria-busy', 'true');
	try {
		if (recipients.length > 1) {
			const primary = recipients[0]!;
			const others = recipients.slice(1);
			const message = `This message will use the public key for ${primary} and be sent to all ${recipients.length} recipients. ${others.join(', ')} may not be able to read it unless they share that private key. Choose whether to send it encrypted to all or remove the other recipients.`;
			showDialog('Encrypt multiple recipients', message, [
				{ label: 'Send encrypted to all', primary: true, run: () => {
					if (!sameRecipients(recipients, recipientEmails(scope))) {
						showDialog('Recipients changed', 'Review the draft and try Encrypt & Send again.', [{ label: 'OK', primary: true, run: () => {} }]);
						return;
					}
					void encryptAndSendNow(scope, sendButton, recipients).catch((error) => showEncryptSendFailure(scope, sendButton, recipients, error));
				} },
				{ label: 'Remove other recipients', run: () => {
					void (async () => {
						try {
							if (!sameRecipients(recipients, recipientEmails(scope))) throw new Error('Recipients changed. Review the draft and try again.');
							await removeRecipients(scope, others);
							await encryptAndSendNow(scope, sendButton, recipientEmails(scope));
						} catch (error) { showEncryptSendFailure(scope, sendButton, recipientEmails(scope), error); }
					})();
				} },
				{ label: 'Cancel', run: () => {} },
			]);
			return;
		}
		await encryptAndSendNow(scope, sendButton, recipients);
	} catch (error) { showEncryptSendFailure(scope, sendButton, recipients, error); }
	finally {
		if (originalBusy === null) sendButton.removeAttribute('aria-busy');
		else sendButton.setAttribute('aria-busy', originalBusy);
		encryptingSends.delete(sendButton);
	}
}

function syntheticSendActions(button: HTMLElement, scope: HTMLElement, openNativeSchedule?: () => void, nativeActionLabel = 'Schedule send'): SendMenuAction[] {
	const recipientMode = composeActionMode(showEncryptOnlyForOnion, splitRecipients(recipientEmails(scope)).onion.length);
	const mode = isEncryptedDraft(scope) && recipientMode === 'primary' ? 'menu' : recipientMode;
	const actions: SendMenuAction[] = [];
	if (button.dataset.onionPrimarySend) actions.push({ label: 'Send', icon: sendIcon, run: () => { nativeSendClicks.add(button); button.click(); } });
	if (mode !== 'none') {
		if (!button.dataset.onionPrimarySend) actions.push({ label: 'Encrypt & Send', icon: sendIcon, run: () => { void encryptAndSend(scope, button); } });
		actions.push(
			{ label: 'Encrypt', icon: lockIcon, run: () => { void encryptDraft(scope); } },
			{ label: 'Encrypt with…', icon: folderKeyIcon, run: () => { void openEncryptDialog(scope, true); } },
		);
	}
	actions.push(
		{ label: 'Sign message', icon: mailBadgeIcon, dividerBefore: actions.length > 0, run: () => startSigning(scope) },
		{ label: 'Sign & Encrypt', icon: fileLockIcon, run: () => { void encryptDraft(scope, undefined, undefined, true); } },
	);
	if (openNativeSchedule) actions.push({ label: nativeActionLabel, icon: sendIcon, dividerBefore: true, run: openNativeSchedule });
	return actions;
}

function linkedKeyNotice(message: string, error = false): void {
	const host = document.createElement('div');
	host.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:2147483647';
	const root = host.attachShadow({ mode: 'closed' });
	const box = document.createElement('div');
	box.textContent = message;
	box.style.cssText = `max-width:360px;padding:11px 14px;border-radius:8px;background:${error ? '#8d1c23' : '#24242b'};color:white;box-shadow:0 6px 20px #0004;font:600 13px/1.4 system-ui`;
	root.append(box);
	document.body.append(host);
	window.setTimeout(() => host.remove(), 10000);
}

function claimProviderComposeKey(scope: HTMLElement): void {
	const recipients = recipientEmails(scope);
	if (!recipients.length) return;
	const href = location.href;
	const signature = `${href}\n${recipients.join(',')}`;
	if (composeKeyClaims.get(scope) === signature) return;
	composeKeyClaims.set(scope, signature);
	const compose = providerComposeLink(location.href);
	void send<{ email: string; fingerprint: string; source: string }[] | null>({ type: 'claimProviderComposeKey', recipients })
		.then((keys) => {
			if (!keys?.length) return;
			linkedKeyNotice(`Onion Email loaded linked key for ${keys.map((key) => key.email).join(', ')} · ${keys[0]!.fingerprint.slice(-16)}`);
		})
		.catch((error) => linkedKeyNotice(`Onion Email could not load linked key: ${error instanceof Error ? error.message : String(error)}`, true))
		.finally(() => {
			if (compose && compose.recipients.some((email) => recipients.includes(email)) && location.href === href) {
				history.replaceState(history.state, '', compose.cleanUrl);
				composeKeyClaims.set(scope, `${location.href}\n${recipients.join(',')}`);
			}
		});
}

function scanComposeButtons(): void {
	if (!preferencesLoaded) return;
	for (const [button, dispose] of syntheticSendMenus) {
		if (button.isConnected) continue;
		dispose();
		syntheticSendMenus.delete(button);
	}
	for (const button of document.querySelectorAll<HTMLElement>('button, [role="button"], input[type="submit"]')) {
		if (!isSendButton(button) || !button.getClientRects().length || button.closest('[data-onion-control], [data-onion-menu-item], [data-test-id="scheduled-send-menu-navigable-list"], [role="menu"], [role="menuitem"]')) continue;
		const scope = composerScope(button);
		const recipientMode = composeActionMode(showEncryptOnlyForOnion, splitRecipients(recipientEmails(scope)).onion.length);
		const mode = isEncryptedDraft(scope) && recipientMode === 'primary' ? 'menu' : recipientMode;
		const existing = composeButtonControls.get(button);
		if (!bodyField(scope)) {
			if (existing) { existing.restore(); composeButtonControls.delete(button); syncNativeMenu(button, 'none'); }
			continue;
		}
		claimProviderComposeKey(scope);
		syncTutaEncryptionNotice(scope);
		const nativeDropdown = isFreshdesk() ? null : sendDropdown(button);
		const reusedDropdown = isFreshdesk() ? sendDropdown(button) : isFastmail() && button.matches('button.s-send')
			? button.parentElement?.querySelector<HTMLElement>('button.v-MenuButton.v-Button--mergeLeft')
			: null;
		if (!nativeDropdown && mode === 'none') {
			if (existing) { existing.restore(); composeButtonControls.delete(button); }
			continue;
		}
		if (existing) {
			const sameReusedDropdown = !isFastmail() && !isFreshdesk() || (reusedDropdown
				? existing.dropdown === reusedDropdown
				: existing.dropdown.getAttribute('aria-label') === 'Onion Email send options');
			if (existing.synthetic ? !nativeDropdown && existing.dropdown.isConnected && sameReusedDropdown : existing.dropdown === nativeDropdown) { existing.refresh(); syncNativeMenu(button, mode); continue; }
			existing.restore();
			composeButtonControls.delete(button);
			if (activeNativeMenu?.button === button) { clearNativeMenu(); activeNativeMenu = null; }
		}
		let synthetic: ReturnType<typeof createSyntheticSendMenu> | null = null;
		if (!nativeDropdown) {
			synthetic = createSyntheticSendMenu(button, chevronIcon, () => syntheticSendActions(button, scope, reusedDropdown ? () => synthetic?.openNative() : undefined, isFreshdesk() ? 'Freshdesk send options' : 'Schedule send'), reusedDropdown);
		}
		const dropdown = nativeDropdown || synthetic!.dropdown;
		if (synthetic) syntheticSendMenus.set(button, synthetic.dispose);
		const originalAria = button.getAttribute('aria-label');
		const originalTitle = button.getAttribute('title');
		const originalMinWidth = button.style.minWidth;
		const originalWidth = button.style.width;
		const originalValue = button instanceof HTMLInputElement ? button.value : null;
		const useSendLock = !isICloudMail();
		let labelNode: Text | null = null;
		let originalLabel = '';
		let labelStyle: { element: HTMLElement; cssText: string } | null = null;
		let labelContainerStyle: { element: HTMLElement; cssText: string } | null = null;
		let labelWrapperStyle: { element: HTMLElement; cssText: string } | null = null;
		let inputLockStyle: { element: HTMLElement; cssText: string } | null = null;
		let primaryLock: HTMLElement | null = null;
		if (!(button instanceof HTMLInputElement)) {
			const walker = document.createTreeWalker(button, NodeFilter.SHOW_TEXT);
			let node: Node | null;
			while ((node = walker.nextNode())) {
				if (isComposeSendLabel(node.textContent || '')) { labelNode = node as Text; originalLabel = node.textContent || ''; break; }
			}
		}
		const currentLabel = (): Text | null => {
			if (labelNode?.isConnected) return labelNode;
			const walker = document.createTreeWalker(button, NodeFilter.SHOW_TEXT);
			let node: Node | null;
			while ((node = walker.nextNode())) {
				if (isComposeSendLabel(node.textContent || '') || node.textContent?.replace(/\s+/g, ' ').trim() === 'Encrypt & Send') {
					labelNode = node as Text;
					return labelNode;
				}
			}
			return null;
		};
		const restoreLabel = () => {
			delete button.dataset.onionPrimarySend;
			primaryLock?.remove();
			primaryLock = null;
			const label = currentLabel();
			if (label && label.textContent !== originalLabel) label.textContent = originalLabel;
			else if (button instanceof HTMLInputElement && originalValue !== null && button.value !== originalValue) button.value = originalValue;
			if (originalAria === null) button.removeAttribute('aria-label');
			else if (button.getAttribute('aria-label') !== originalAria) button.setAttribute('aria-label', originalAria);
			if (originalTitle === null) button.removeAttribute('title');
			else if (button.getAttribute('title') !== originalTitle) button.setAttribute('title', originalTitle);
			if (button.style.minWidth !== originalMinWidth) button.style.minWidth = originalMinWidth;
			if (button.style.width !== originalWidth) button.style.width = originalWidth;
			if (labelStyle) { labelStyle.element.style.cssText = labelStyle.cssText; labelStyle = null; }
			if (labelContainerStyle) { labelContainerStyle.element.style.cssText = labelContainerStyle.cssText; labelContainerStyle = null; }
			if (labelWrapperStyle) { labelWrapperStyle.element.style.cssText = labelWrapperStyle.cssText; labelWrapperStyle = null; }
			if (inputLockStyle) { inputLockStyle.element.style.cssText = inputLockStyle.cssText; inputLockStyle = null; }
		};
		const refresh = () => {
			const label = currentLabel();
			const primary = !isEncryptedDraft(scope) && composeActionMode(showEncryptOnlyForOnion, splitRecipients(recipientEmails(scope)).onion.length) === 'primary'
				&& Boolean(label || button instanceof HTMLInputElement);
			if (!primary) {
				if (button.dataset.onionPrimarySend || label?.textContent?.replace(/\s+/g, ' ').trim() === 'Encrypt & Send') restoreLabel();
				synthetic?.align();
				return;
			}
			if (!button.dataset.onionPrimarySend) button.dataset.onionPrimarySend = 'true';
			if (!useSendLock && synthetic && label?.parentElement && !labelStyle) {
				labelStyle = { element: label.parentElement, cssText: label.parentElement.style.cssText };
				label.parentElement.style.cssText += isRoundcube()
					? ';display:inline-flex;align-items:center;justify-content:center;white-space:nowrap;font-size:13px'
					: isFastmail()
					? ';display:flex;align-items:center;justify-content:center;white-space:nowrap;font-size:13px'
					: isTutaMail()
					? ';display:flex;align-items:center;justify-content:center;white-space:nowrap;font-size:14px'
					: ';display:inline-block;white-space:pre-line;line-height:1.1;text-align:center;font-size:12px';
				const container = label.parentElement.closest<HTMLElement>('.ComposeSendButton-Text');
				if (container) {
					labelContainerStyle = { element: container, cssText: container.style.cssText };
					container.style.cssText += ';display:flex;align-items:center;justify-content:center';
				}
			}
			if (useSendLock && label) {
				const lockHost = label.parentElement?.closest<HTMLElement>('.ComposeSendButton-Text') || label.parentElement;
				if (lockHost && !primaryLock?.isConnected) {
					labelContainerStyle = { element: lockHost, cssText: lockHost.style.cssText };
					lockHost.style.cssText += ';display:inline-flex;align-items:center;justify-content:center;gap:4px;white-space:nowrap';
					const labelWrapper = isYandexMail() ? lockHost.closest<HTMLElement>('.Button2-Text') : null;
					if (labelWrapper) {
						labelWrapperStyle = { element: labelWrapper, cssText: labelWrapper.style.cssText };
						labelWrapper.style.marginLeft = '11px';
						labelWrapper.style.marginRight = '11px';
					}
					primaryLock = document.createElement('span');
					primaryLock.style.cssText = 'display:inline-flex;align-items:center;flex:none;pointer-events:none';
					primaryLock.append(svgIcon(lockIcon));
					primaryLock.querySelector('svg')?.setAttribute('style', 'display:block;width:13px;height:13px;stroke:currentColor');
					lockHost.append(primaryLock);
				}
			}
			if (useSendLock && button instanceof HTMLInputElement && !primaryLock?.isConnected && button.parentElement) {
				const parent = button.parentElement;
				inputLockStyle = { element: parent, cssText: parent.style.cssText };
				parent.style.position = 'relative';
				const buttonRect = button.getBoundingClientRect();
				const parentRect = parent.getBoundingClientRect();
				primaryLock = document.createElement('span');
				primaryLock.style.cssText = `position:absolute;left:${buttonRect.right - parentRect.left - 19}px;top:${buttonRect.top - parentRect.top + buttonRect.height / 2}px;transform:translateY(-50%);display:inline-flex;align-items:center;pointer-events:none;color:${getComputedStyle(button).color}`;
				primaryLock.append(svgIcon(lockIcon));
				primaryLock.querySelector('svg')?.setAttribute('style', 'display:block;width:13px;height:13px;stroke:currentColor');
				parent.append(primaryLock);
			}
			const primaryLabel = useSendLock ? originalLabel || originalValue || 'Send' : synthetic && !isTutaMail() && !isFastmail() && !isRoundcube() ? 'Encrypt\n& Send' : 'Encrypt & Send';
			if (label && label.textContent !== primaryLabel) label.textContent = primaryLabel;
			else if (button instanceof HTMLInputElement && button.value !== primaryLabel) button.value = primaryLabel;
			if (button.getAttribute('aria-label') !== 'Encrypt & Send') button.setAttribute('aria-label', 'Encrypt & Send');
			if (originalTitle !== null && button.getAttribute('title') !== 'Encrypt & Send') button.setAttribute('title', 'Encrypt & Send');
			if (!useSendLock) {
				const primaryWidth = synthetic ? isTutaMail() ? '136px' : isFastmail() ? '168px' : isRoundcube() ? '156px' : isVkMail() ? '116px' : '80px' : '136px';
				if (button.style.minWidth !== primaryWidth) button.style.minWidth = primaryWidth;
				if (synthetic && button.style.width !== primaryWidth) button.style.width = primaryWidth;
			}
			synthetic?.align();
		};
		const onDropdownClick = (event: MouseEvent) => {
			if (!event.isTrusted) { activeNativeMenu = null; return; }
			clearNativeMenu();
			activeNativeMenu = { button, dropdown, scope, openedAt: Date.now() };
			setTimeout(scanNativeMenus, 0);
		};
		if (!synthetic) dropdown.addEventListener('click', onDropdownClick, true);
		composeButtonControls.set(button, {
			dropdown,
			synthetic: Boolean(synthetic),
			refresh,
			restore: () => {
				restoreLabel();
				if (synthetic) { synthetic.dispose(); syntheticSendMenus.delete(button); }
				else dropdown.removeEventListener('click', onDropdownClick, true);
			},
		});
		refresh();
	}
}

function scanNativeMenus(): void {
	const active = activeNativeMenu;
	if (!active || !active.dropdown.isConnected || Date.now() - active.openedAt > 5000) return;
	const encryptMode = composeActionMode(showEncryptOnlyForOnion, splitRecipients(recipientEmails(active.scope)).onion.length);
	if (encryptMode === 'none') { clearNativeMenu(); return; }
	const trigger = active.dropdown.getBoundingClientRect();
	if (isYahooMail() && active.dropdown.matches('[data-test-id="scheduled-send-menu-button"]')) {
		const menu = [...document.querySelectorAll<HTMLElement>('[data-test-id="scheduled-send-menu-navigable-list"]')]
			.find((item) => item.getClientRects().length > 0 && isSendDropdownMenu(trigger, item.getBoundingClientRect()));
		if (!menu || menu.querySelector('[data-onion-menu-item]')) return;
		const firstNativeItem = menu.firstElementChild;
		if (!firstNativeItem) return;
		const addAction = (label: string, icon: string, action: () => void) => {
			const item = document.createElement('li');
			item.setAttribute('data-onion-menu-item', label);
			const control = document.createElement('button');
			control.type = 'button';
			control.setAttribute('aria-label', label);
			control.style.cssText = 'display:flex;align-items:center;gap:12px;width:100%;min-height:40px;padding:8px 16px;border:0;background:transparent;color:inherit;text-align:left;font:14px system-ui;cursor:pointer';
			const svg = svgIcon(icon);
			svg.style.cssText = 'display:block;width:18px;height:18px;color:#5f3e9b';
			const title = document.createElement('span');
			title.textContent = label;
			control.append(svg, title);
			control.addEventListener('pointerenter', () => { control.style.background = '#f2edf9'; });
			control.addEventListener('pointerleave', () => { control.style.background = 'transparent'; });
			control.addEventListener('pointerdown', (event) => event.stopPropagation(), true);
			control.addEventListener('click', (event) => {
				event.preventDefault();
				event.stopImmediatePropagation();
				activeNativeMenu = null;
				active.dropdown.click();
				action();
			}, true);
			item.append(control);
			firstNativeItem.before(item);
		};
		if (active.button.dataset.onionPrimarySend) addAction('Send', sendIcon, () => { nativeSendClicks.add(active.button); active.button.click(); });
		else addAction('Encrypt & Send', sendIcon, () => { void encryptAndSend(active.scope, active.button); });
		addAction('Encrypt', lockIcon, () => { void encryptDraft(active.scope); });
		addAction('Encrypt with…', folderKeyIcon, () => { void openEncryptDialog(active.scope, true); });
		addAction('Sign message', mailBadgeIcon, () => startSigning(active.scope));
		addAction('Sign & Encrypt', fileLockIcon, () => { void encryptDraft(active.scope, undefined, undefined, true); });
		const popover = menu.closest<HTMLElement>('[data-test-id="popover-content"]');
		if (popover) {
			const bounds = popover.getBoundingClientRect();
			const horizontal = Math.round(Math.max(8, trigger.right - bounds.width) - bounds.left);
			const overlap = Math.max(0, bounds.bottom - trigger.top + 4);
			if (horizontal || overlap) {
				lastNativeMenuPosition = { element: popover, translate: popover.style.translate };
				popover.style.translate = `${horizontal}px -${Math.ceil(overlap)}px`;
			}
		}
		lastNativeMenu = menu;
		lastNativeMenuMode = active.button.dataset.onionPrimarySend ? 'primary' : 'menu';
		return;
	}
	if (isProtonMail() && active.dropdown.matches('[data-testid="composer:scheduled-send:open-dropdown"]')) {
		const menu = [...document.querySelectorAll<HTMLElement>('[role="dialog"][data-testid="dropdown-button"]')]
			.find((item) => item.getClientRects().length > 0 && isSendDropdownMenu(trigger, item.getBoundingClientRect()));
		const content = menu?.querySelector<HTMLElement>('.dropdown-content');
		if (!menu || !content || menu.querySelector('[data-onion-menu-item]')) return;
		const group = document.createElement('div');
		group.setAttribute('data-onion-menu-item', 'actions');
		group.style.cssText = 'padding:4px 0 8px;border-bottom:1px solid #dedde5;margin-bottom:4px';
		const addAction = (label: string, icon: string, action: () => void) => {
			const item = document.createElement('button');
			item.type = 'button';
			item.style.cssText = 'display:flex;align-items:center;gap:12px;width:100%;min-height:38px;padding:8px 16px;border:0;background:transparent;color:#292733;text-align:left;font:14px system-ui;cursor:pointer';
			const svg = svgIcon(icon);
			svg.style.cssText = 'display:block;width:17px;height:17px;color:#6d4aff';
			const title = document.createElement('span');
			title.textContent = label;
			item.append(svg, title);
			item.addEventListener('pointerenter', () => { item.style.background = '#f3f0ff'; });
			item.addEventListener('pointerleave', () => { item.style.background = 'transparent'; });
			item.addEventListener('click', (event) => {
				event.preventDefault();
				event.stopImmediatePropagation();
				activeNativeMenu = null;
				active.dropdown.click();
				action();
			}, true);
			group.append(item);
		};
		if (active.button.dataset.onionPrimarySend) addAction('Send', sendIcon, () => { nativeSendClicks.add(active.button); active.button.click(); });
		else addAction('Encrypt & Send', sendIcon, () => { void encryptAndSend(active.scope, active.button); });
		addAction('Encrypt', lockIcon, () => { void encryptDraft(active.scope); });
		addAction('Encrypt with…', folderKeyIcon, () => { void openEncryptDialog(active.scope, true); });
		addAction('Sign message', mailBadgeIcon, () => startSigning(active.scope));
		addAction('Sign & Encrypt', fileLockIcon, () => { void encryptDraft(active.scope, undefined, undefined, true); });
		content.prepend(group);
		lastNativeMenu = menu;
		lastNativeMenuMode = active.button.dataset.onionPrimarySend ? 'primary' : 'menu';
		return;
	}
	const candidates = [...document.querySelectorAll<HTMLElement>('[role="menu"], .J-M')].filter((menu) => {
		if (menu.querySelector('[data-onion-menu-item]') || !menu.getClientRects().length || menu.closest('[data-onion-control]')) return false;
		return isSendDropdownMenu(trigger, menu.getBoundingClientRect());
	});
	const menu = candidates.at(-1);
	const template = menu?.querySelector<HTMLElement>('[role="menuitem"], .J-N');
	if (!menu || !template || !template.parentElement) return;
	const addItem = (label: string, icon: string, action: () => void, first = false) => {
		const item = template.cloneNode(true) as HTMLElement;
		for (const element of [item, ...item.querySelectorAll<HTMLElement>('*')]) {
			for (const attribute of [...element.attributes]) {
				if (attribute.name === 'id' || attribute.name === 'title' || attribute.name === 'jsaction' ||
					attribute.name.startsWith('data-') || attribute.name.startsWith('on')) element.removeAttribute(attribute.name);
			}
			if (element !== item) element.removeAttribute('aria-label');
		}
		item.setAttribute('role', 'menuitem');
		item.setAttribute('aria-label', label);
		item.setAttribute('data-onion-menu-item', label);
		const svg = svgIcon(icon);
		svg.style.cssText = 'width:18px;height:18px;color:#1a73e8';
		const text = document.createElement('span');
		text.textContent = label;
		item.replaceChildren(svg, text);
		item.style.cssText = 'display:grid;grid-template-columns:18px 1fr;align-items:center;column-gap:14px;padding:0 16px;min-height:32px;box-sizing:border-box';
		item.addEventListener('pointerdown', (event) => event.stopPropagation(), true);
		item.addEventListener('click', (event) => {
			event.preventDefault(); event.stopImmediatePropagation();
			activeNativeMenu = null;
			active.dropdown.click();
			action();
		}, true);
		if (first) template.before(item);
		else template.parentElement!.append(item);
	};
	const nativeSend = [...menu.querySelectorAll<HTMLElement>('[role="menuitem"], .J-N')]
		.find((item) => isSendLabel(item.getAttribute('aria-label') || item.textContent || ''));
	if (nativeSend && !observedNativeSendItems.has(nativeSend)) {
		observedNativeSendItems.add(nativeSend);
		nativeSend.addEventListener('click', (event) => {
			const open = activeNativeMenu;
			if (!open || !nativeSend.closest('[role="menu"], .J-M')) return;
			event.preventDefault();
			event.stopImmediatePropagation();
			activeNativeMenu = null;
			open.dropdown.click();
			nativeSendClicks.add(open.button);
			open.button.click();
		}, true);
	}
	if (active.button.dataset.onionPrimarySend) {
		if (!nativeSend) addItem('Send', sendIcon, () => { nativeSendClicks.add(active.button); active.button.click(); }, true);
	} else addItem('Encrypt & Send', sendIcon, () => { void encryptAndSend(active.scope, active.button); });
	addItem('Encrypt', lockIcon, () => { void encryptDraft(active.scope); });
	addItem('Encrypt with…', folderKeyIcon, () => { void openEncryptDialog(active.scope, true); });
	addItem('Sign message', mailBadgeIcon, () => startSigning(active.scope));
	addItem('Sign & Encrypt', fileLockIcon, () => { void encryptDraft(active.scope, undefined, undefined, true); });
	const expanded = menu.getBoundingClientRect();
	const anchor = active.dropdown.getBoundingClientRect();
	const overflow = expanded.top < anchor.top
		? Math.max(0, expanded.bottom - anchor.top + 4)
		: Math.max(0, expanded.bottom - window.innerHeight + 8);
	if (overflow) menu.style.translate = `0 -${Math.ceil(overflow)}px`;
	lastNativeMenu = menu;
	lastNativeMenuMode = active.button.dataset.onionPrimarySend ? 'primary' : 'menu';
}

function scanPgp(): number {
	if (!preferencesLoaded) return 0;
	if (autoDecryptView !== location.href) {
		autoDecryptView = location.href;
		autoDecryptAttempted = false;
	}
	for (const root of pgpRoots()) for (const node of root.querySelectorAll<HTMLElement>('p, div, pre, blockquote, td, span, code')) {
		if (node.dataset.onionPgp || node.isContentEditable || node.closest('[contenteditable], script, style, [data-onion-pgp]')) continue;
		if (isProtonMail() && node.closest('[data-testid^="composer-"]')) continue;
		const rawText = node.textContent || '';
		if (rawText.length > 200000 || !rawText.includes(PGP_START) || !rawText.includes(PGP_END)) continue;
		if ([...node.children].some((child) => child.textContent?.includes(PGP_START) && child.textContent?.includes(PGP_END))) continue;
		const text = /-----BEGIN PGP MESSAGE-----[ \t]*\r?\n/.test(rawText) ? rawText : node.innerText || rawText;
		const match = text.match(/-----BEGIN PGP MESSAGE-----[\s\S]*?-----END PGP MESSAGE-----/);
		if (!match) continue;
		node.dataset.onionPgp = 'true';
		const content = node.ownerDocument;
		const host = content.createElement('span');
		host.setAttribute('data-onion-control', '');
		const root = host.attachShadow({ mode: 'closed' });
		const button = content.createElement('button');
		const dismissButton = content.createElement('button');
		const controls = content.createElement('span');
		const [red = 0, green = 0, blue = 0] = (getComputedStyle(node).color.match(/\d+/g) || []).slice(0, 3).map(Number);
		const darkSurface = red + green + blue > 450;
		const fill = darkSurface ? 'rgba(229,45,47,.14)' : 'rgba(229,45,47,.08)';
		const foreground = darkSurface ? '#ff9398' : '#b91d24';
		const outline = darkSurface ? 'rgba(255,147,152,.65)' : 'rgba(185,29,36,.65)';
		controls.style.cssText = `display:inline-flex;align-items:center;min-height:35px;margin:8px 0;background:${fill};color:${foreground};border:1px solid ${outline};border-radius:999px;font:600 13px/18px system-ui`;
		button.type = 'button';
		button.style.cssText = `display:inline-flex;align-items:center;justify-content:center;gap:7px;min-height:33px;padding:7px 10px 7px 12px;background:none;color:inherit;border:0;border-radius:999px 0 0 999px;cursor:pointer;font:inherit`;
		dismissButton.type = 'button';
		dismissButton.style.cssText = `display:inline-flex;align-items:center;justify-content:center;min-width:31px;min-height:33px;padding:7px 8px;background:none;color:inherit;border:0;border-left:1px solid ${outline};border-radius:0 999px 999px 0;cursor:pointer;font:inherit`;
		dismissButton.setAttribute('aria-label', 'Dismiss decryption control and show original text');
		dismissButton.setAttribute('title', 'Show original text');
		const dismissIcon = svgIcon(xIcon);
		dismissIcon.setAttribute('style', 'display:block;width:15px;height:15px;flex:none');
		dismissButton.append(dismissIcon);
		const setButton = (label: 'Show' | 'Hide', icon: string) => {
			const title = content.createElement('span');
			title.textContent = label;
			button.replaceChildren(svgIcon(onionMark), title, svgIcon(icon));
			button.setAttribute('aria-label', label === 'Show' ? 'Show decrypted text' : 'Hide decrypted text');
			button.querySelectorAll('svg').forEach((svg) => svg.setAttribute('style', 'display:block;width:16px;height:16px;flex:none'));
		};
		setButton('Show', eyeIcon);
		const warning = content.createElement('small');
		warning.textContent = 'Decrypted locally. Verify the sender separately. Older mail may use different protection.';
		warning.style.cssText = 'font:12px/1.5 system-ui;color:inherit;opacity:0.85';
		warning.hidden = true;
		const plaintext = content.createElement('div');
		plaintext.style.cssText = 'white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;color:inherit';
		plaintext.hidden = true;
		let decrypted = false;
		let dismissed = false;
		const originalDisplay = node.style.display;
		const showPlaintext = () => {
			if (dismissed || !host.isConnected) return;
			node.style.display = 'none';
			plaintext.hidden = false;
			warning.hidden = false;
			setButton('Hide', eyeOffIcon);
		};
		const decrypt = async (interactive = false) => {
			if (dismissed) return;
			if (decrypted) { showPlaintext(); return; }
			button.disabled = true;
			try {
				const result = await send<string>({ type: 'decrypt', text: match[0] });
				if (dismissed) return;
				plaintext.textContent = result;
				decrypted = true;
				showPlaintext();
			} catch (error) {
				if (interactive && !dismissed) {
					const failure = error as Error & { code?: string };
					if (failure.code === 'PASSPHRASE_REQUIRED') {
						await openPassphrasePrompt(match[0], (result) => {
							if (dismissed) return;
							plaintext.textContent = result;
							decrypted = true;
							showPlaintext();
						});
					} else showDialog('Decryption failed', failure.message, [{ label: 'OK', run: () => {} }]);
				}
			} finally { button.disabled = false; }
		};
		button.addEventListener('click', async () => {
			lastPgpHost = host;
			if (!decrypted) { await decrypt(true); return; }
			if (plaintext.hidden) {
				showPlaintext();
			} else {
				node.style.display = originalDisplay;
				plaintext.hidden = true;
				warning.hidden = true;
				setButton('Show', eyeIcon);
			}
		});
		dismissButton.addEventListener('click', (event) => {
			event.preventDefault();
			event.stopPropagation();
			dismissed = true;
			node.style.display = originalDisplay;
			plaintext.hidden = true;
			if (lastPgpHost === host) lastPgpHost = null;
			host.remove();
		});
		controls.append(button, dismissButton);
		root.append(plaintext, warning, controls);
		node.after(host);
		node.addEventListener('pointerenter', () => { lastPgpHost = host; });
		node.addEventListener('focusin', () => { lastPgpHost = host; });
		host.addEventListener('pointerenter', () => { lastPgpHost = host; });
		decryptActions.push({ text: match[0], source: node, host, run: () => decrypt(true) });
		if (autoDecrypt && !autoDecryptAttempted && node.getClientRects().length) {
			autoDecryptAttempted = true;
			void decrypt();
		}
	}
	return decryptActions.filter((action) => action.host.isConnected && action.source.isConnected).length;
}

function activeDecryptAction(armor?: string): (typeof decryptActions)[number] | undefined {
	const normalized = armor?.replace(/\s+/g, '');
	const available = decryptActions.filter((action) => action.host.isConnected && action.source.isConnected &&
		(!normalized || action.text.replace(/\s+/g, '') === normalized));
	const selection = pageSelection();
	const selectedNode = selection?.isCollapsed ? null : selection?.anchorNode;
	if (selectedNode) {
		const selected = available.find((action) => action.source.contains(selectedNode));
		if (selected) return selected;
	}
	if (lastPgpHost?.isConnected) {
		const recent = available.find((action) => action.host === lastPgpHost);
		if (recent) return recent;
	}
	return available.length === 1 ? available[0] : undefined;
}

function scanSiteKeys(): void {
	const links = document.querySelectorAll<HTMLLinkElement | HTMLAnchorElement>('link[rel~="pgpkey"][href], a[rel~="pgpkey"][href], a[type="application/pgp-keys"][href]');
	for (const link of [...links].slice(0, 20)) {
		if (link.dataset.onionKey) continue;
		link.dataset.onionKey = 'true';
		let url: URL;
		try { url = new URL(link.href, location.href); }
		catch { continue; }
		if (url.protocol !== 'https:' || url.origin !== location.origin) continue;
		const host = document.createElement('span');
		host.setAttribute('data-onion-control', '');
		const root = host.attachShadow({ mode: 'closed' });
		const button = document.createElement('button');
		const title = document.createElement('span');
		title.textContent = 'Inspect OpenPGP key';
		button.append(title, svgIcon(keyIcon));
		button.style.cssText = 'display:inline-flex;align-items:center;gap:7px;margin:6px;padding:8px 12px;background:#fff;color:#b91d24;border:1px solid #b91d24;border-radius:6px;cursor:pointer;font:600 13px system-ui;box-shadow:0 2px 8px #0002';
		button.querySelector('svg')?.setAttribute('style', 'width:15px;height:15px');
		button.addEventListener('click', async () => {
			button.disabled = true;
			try { await send({ type: 'openSiteKey', url: url.href }); button.textContent = 'Opened key review'; }
			catch (error) { button.textContent = error instanceof Error ? error.message : String(error); button.disabled = false; }
		});
		root.append(button);
		if (link instanceof HTMLLinkElement) {
			host.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:2147483646';
			document.body.append(host);
		} else link.after(host);
	}
}

export function startContent(): void {
		if (document.documentElement.hasAttribute('data-onion-manual-recovery')) {
			autoDecryptView = location.href;
			autoDecryptAttempted = true;
			document.documentElement.removeAttribute('data-onion-manual-recovery');
		}
		const preferencesReady = send<Pick<Preferences, 'autoDecrypt' | 'attachPublicKey' | 'showEncryptOnlyForOnion' | 'keyDetectionOrder'>>({ type: 'contentPreferences' }).then((options) => {
			autoDecrypt = options.autoDecrypt;
			attachPublicKey = options.attachPublicKey;
			showEncryptOnlyForOnion = options.showEncryptOnlyForOnion;
			keyDetectionOrder = options.keyDetectionOrder;
			preferencesLoaded = true;
			scanPgp();
			if (isSupportedMailPage()) scanComposeButtons();
		}).catch(() => { preferencesLoaded = true; scanPgp(); if (isSupportedMailPage()) scanComposeButtons(); });
		browser.storage.onChanged.addListener((changes, area) => {
			if (area !== 'local' || !changes.preferences?.newValue) return;
			const options = changes.preferences.newValue as Partial<Preferences>;
			autoDecrypt = options.autoDecrypt !== false;
			attachPublicKey = options.attachPublicKey === true;
			showEncryptOnlyForOnion = options.showEncryptOnlyForOnion !== false;
			if (options.keyDetectionOrder) keyDetectionOrder = options.keyDetectionOrder;
			if (isSupportedMailPage()) scanComposeButtons();
		});
		document.addEventListener('click', (event) => {
			if (!event.isTrusted || !(event.target instanceof Element)) return;
			const anchor = event.target.closest<HTMLAnchorElement>('a[href^="mailto:" i]');
			if (!anchor) return;
			let compose;
			try { compose = mailtoComposeLink(anchor.href, location.href); }
			catch { return; }
			if (!compose) return;
			event.preventDefault();
			event.stopImmediatePropagation();
			const openMail = () => { window.location.assign(compose.cleanUrl); };
			void send({ type: 'registerComposeKey', url: compose.keyUrl, recipients: compose.recipients })
				.then(openMail)
				.catch((error) => showDialog('Linked PGP key unavailable', `${error instanceof Error ? error.message : String(error)} You can still open the email composer and use another key.`, [
					{ label: 'Continue to email', primary: true, run: openMail },
					{ label: 'Cancel', run: () => {} },
				]));
		}, true);
		let scanTimer: number | undefined;
		const dismissNativeMenuOnOutside = (event: Event) => {
			if (!activeNativeMenu || !(event.target instanceof Node)) return;
			if (activeNativeMenu.dropdown.contains(event.target) || lastNativeMenu?.contains(event.target)) return;
			clearNativeMenu();
			activeNativeMenu = null;
		};
		for (const type of ['pointerdown', 'click']) document.addEventListener(type, dismissNativeMenuOnOutside, true);
		if (isYahooMail()) document.addEventListener('click', (event) => {
			if (!event.isTrusted || !(event.target instanceof Element)) return;
			const dropdown = event.target.closest<HTMLElement>('[data-test-id="scheduled-send-menu-button"]');
			if (!dropdown) return;
			const button = dropdown.parentElement?.parentElement?.querySelector<HTMLElement>('[data-test-id="compose-send-button"]');
			if (!button || !bodyField(composerScope(button))) return;
			clearNativeMenu();
			activeNativeMenu = { button, dropdown, scope: composerScope(button), openedAt: Date.now() };
			setTimeout(scanNativeMenus, 0);
		}, true);
		const observer = new MutationObserver(() => {
			if (activeNativeMenu) scanNativeMenus();
			clearTimeout(scanTimer);
			scanTimer = window.setTimeout(() => { scanPgp(); scanSiteKeys(); if (isSupportedMailPage()) { scanComposeButtons(); scanNativeMenus(); } }, 350);
		});
		const onComposeEdit = (event: Event) => {
			if (!isSupportedMailPage() || !(event.target instanceof HTMLElement)) return;
			const field = event.target.closest('input, textarea, [contenteditable]');
			if (!field) return;
			const label = `${field.getAttribute('aria-label') || ''} ${field.getAttribute('name') || ''} ${field.getAttribute('data-testid') || ''}`;
			const recipient = /\b(to|cc|bcc|recipient)s?\b/i.test(label) || (field instanceof HTMLInputElement && field.type === 'email');
			const body = field instanceof HTMLTextAreaElement || (field instanceof HTMLElement && field.isContentEditable) || field.hasAttribute('g_editable');
			if (!recipient && !body) return;
			clearTimeout(scanTimer);
			scanTimer = window.setTimeout(scanComposeButtons, 150);
		};
		for (const type of ['input', 'change', 'focusout']) document.addEventListener(type, onComposeEdit, true);
		observer.observe(document.documentElement, { childList: true, subtree: true });
		scanPgp();
		scanSiteKeys();
		if (isSupportedMailPage()) scanComposeButtons();

		const bypass = new WeakSet<Element>();
		if (isSupportedMailPage()) {
			function warnIfPlain(scope: HTMLElement, sendButton: HTMLElement, replay: () => void): boolean {
				const recipients = recipientEmails(scope);
				const field = bodyField(scope);
				const { onion, others } = splitRecipients(recipients);
				if (!field || !onion.length || fieldValue(field).includes(PGP_START)) return false;
				if (others.length) {
					showDialog('Encrypt or send without encryption?', `This draft has ${onion.length} @onion.email recipient${onion.length === 1 ? '' : 's'} and ${others.length} other recipient${others.length === 1 ? '' : 's'}. Encrypt the draft before sending, or remove the @onion.email recipients and send the original text only to the others.`, [
						{ label: 'Cancel', run: () => {} },
						{ label: 'Send unencrypted to others', run: () => { void removeOnionRecipients(scope).then(replay).catch((error) => showDialog('Could not send', error instanceof Error ? error.message : String(error), [{ label: 'OK', primary: true, run: () => {} }])); } },
						{ label: 'Encrypt & Send', primary: true, run: () => { void encryptAndSend(scope, sendButton); } },
					]);
				} else {
					showDialog('Onion Email recipient', 'Unencrypted mail to @onion.email will be declined. Encrypt the draft before sending?', [
						{ label: 'Cancel', run: () => {} },
						{ label: 'Send anyway', run: replay },
						{ label: 'Encrypt & Send', primary: true, run: () => { void encryptAndSend(scope, sendButton); } },
					]);
				}
				return true;
			}
			document.addEventListener('click', (event) => {
				if (!(event.target instanceof Element) || event.target.closest('[role="menu"], .J-M') || !isSendButton(event.target)) return;
				const button = event.target.closest<HTMLElement>('button, [role="button"], input[type="submit"]')!;
				if (bypass.delete(button)) return;
				const scope = composerScope(button);
				const fullYandexReply = yandexInlineReplyFullComposer(scope);
				if (fullYandexReply) {
					event.preventDefault();
					event.stopImmediatePropagation();
					fullYandexReply.click();
					return;
				}
				if (button.dataset.onionPrimarySend && isEncryptedDraft(scope)) scanComposeButtons();
				if (!nativeSendClicks.delete(button) && button.dataset.onionPrimarySend && composeActionMode(showEncryptOnlyForOnion, splitRecipients(recipientEmails(scope)).onion.length) === 'primary') {
					event.preventDefault();
					event.stopImmediatePropagation();
					void encryptAndSend(scope, button);
					return;
				}
				if (!warnIfPlain(scope, button as HTMLElement, () => { bypass.add(button); (button as HTMLElement).click(); })) return;
				event.preventDefault();
				event.stopImmediatePropagation();
			}, true);
			document.addEventListener('keydown', (event) => {
				if (event.key !== 'Enter' || !(event.ctrlKey || event.metaKey)) return;
				if (!(event.target instanceof Element) || !event.target.closest(EDITABLE)) return;
				const scope = currentComposer();
				if (!scope) return;
				const sendButton = [...scope.querySelectorAll<HTMLElement>('button, [role="button"], input[type="submit"]')].find(isSendButton);
				const fullYandexReply = yandexInlineReplyFullComposer(scope);
				if (sendButton && fullYandexReply) {
					event.preventDefault();
					event.stopImmediatePropagation();
					fullYandexReply.click();
					return;
				}
				if (!sendButton || !warnIfPlain(scope, sendButton, () => { bypass.add(sendButton); sendButton.click(); })) return;
				event.preventDefault();
				event.stopImmediatePropagation();
			}, true);
		}
		browser.runtime.onMessage.addListener(async (message: { type?: string; action?: string; sign?: boolean; id?: string; identity?: string; plaintext?: string; signed?: string; encrypted?: string }) => {
			if (message.type === 'getSigningText') {
				const pending = message.id ? pendingSignatures.get(message.id) : undefined;
				if (!pending || pending.expiresAt < Date.now()) throw new Error('Signing request expired. Try again.');
				return pending.text;
			}
			if (message.type === 'signedPageMessage') {
				const pending = message.id ? pendingSignatures.get(message.id) : undefined;
				if (!pending || pending.expiresAt < Date.now() || typeof message.signed !== 'string' || typeof message.identity !== 'string') throw new Error('Signing request expired. Try again.');
				pending.apply(message.signed, message.identity);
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
				if (!pending || pending.expiresAt < Date.now() || typeof message.encrypted !== 'string' || !message.encrypted.startsWith(PGP_START) || typeof message.identity !== 'string') {
					throw new Error('Signing request expired. Try again.');
				}
				await pending.apply(message.encrypted, message.identity);
				pendingSignedEncryptions.delete(message.id!);
				return true;
			}
			if (message.type === 'decryptedPageMessage') {
				const apply = message.id ? pendingDecryptions.get(message.id) : undefined;
				if (!apply || typeof message.plaintext !== 'string') throw new Error('The decryption request expired. Try again.');
				pendingDecryptions.delete(message.id!);
				apply(message.plaintext);
				return true;
			}
			if (message.type === 'pageContext') {
				const active = document.activeElement;
				const editable = active instanceof HTMLElement && active.matches(EDITABLE) ? active : null;
				const scope = editable ? composerScope(editable) : currentComposer();
				const field = editable || (scope ? bodyField(scope) : null);
				const selection = editable instanceof HTMLTextAreaElement && editable.selectionEnd > editable.selectionStart
					? editable.value.slice(editable.selectionStart, editable.selectionEnd) : pageSelection()?.toString() || '';
				const key = new URL(location.href).searchParams.get('key')?.trim() || '';
				const sendButton = scope ? [...scope.querySelectorAll<HTMLElement>('button, [role="button"], input[type="submit"]')].find(isSendButton) : null;
				const armored = !field ? document.body.innerText.slice(0, 2 * 1024 * 1024)
					.match(/-----BEGIN PGP MESSAGE-----[\s\S]*?-----END PGP MESSAGE-----/)?.[0] || '' : '';
				return {
					recipients: scope ? recipientEmails(scope) : [],
					body: (field ? fieldValue(field) : armored).slice(0, 512 * 1024 + 1),
					selection: selection.slice(0, 512 * 1024 + 1),
					keyReference: /^https:\/\//i.test(key) ? key : '',
					sendMenuAvailable: Boolean(sendButton && (sendDropdown(sendButton) || composeButtonControls.get(sendButton)?.synthetic)),
				} satisfies PageContext;
			}
			if (message.type === 'pageDiscoveryContext') {
				const scope = currentComposer();
				return scope ? discoveryContext(scope) : {};
			}
			if (message.type === 'activeSender') {
				const scope = currentComposer();
				return scope ? composeSender(scope) : '';
			}
			if (message.type !== 'pageAction') return;
			await preferencesReady;
			if (message.action === 'encrypt') {
				const scope = currentComposer();
				if (!scope) throw new Error('Could not find a compose field. Use the popup text box instead.');
				await encryptDraft(scope, undefined, undefined, message.sign === true);
				return true;
			}
			if (message.action === 'encrypt-selection') {
				const active = document.activeElement;
				if (active instanceof HTMLTextAreaElement && active.selectionEnd > active.selectionStart) {
					const scope = currentComposer() || composerScope(active);
					if (bodyField(scope) !== active) throw new Error('Select text in the draft body.');
					await encryptDraft(scope, undefined, { start: active.selectionStart, end: active.selectionEnd }, message.sign === true);
					return true;
				}
				const selection = pageSelection();
				if (!selection?.toString().trim() || !selection.rangeCount) throw new Error('Select text in a draft first.');
				const range = selection.getRangeAt(0).cloneRange();
				const anchor = range.commonAncestorContainer instanceof Element ? range.commonAncestorContainer : range.commonAncestorContainer.parentElement;
				if (!anchor) throw new Error('Select text in a draft to encrypt it.');
				const current = currentComposer();
				const scope = current && bodyField(current)?.contains(range.commonAncestorContainer)
					? current : active instanceof HTMLIFrameElement && isProtonMail() ? composerScope(active) : composerScope(anchor);
				if (!bodyField(scope)?.contains(range.commonAncestorContainer)) throw new Error('Select text in the draft body.');
				await encryptDraft(scope, range, undefined, message.sign === true);
				return true;
			}
			if (message.action === 'decrypt-selection') {
				const active = document.activeElement;
				if (active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement) {
					throw new Error('Select PGP text in a received message, outside the composer.');
				}
				const selection = pageSelection();
				const selectedRange = selection?.rangeCount ? selection.getRangeAt(0).cloneRange() : null;
				const anchor = selectedRange?.commonAncestorContainer instanceof Element
					? selectedRange.commonAncestorContainer : selectedRange?.commonAncestorContainer.parentElement;
				if (anchor?.closest('input, textarea, [contenteditable], [g_editable="true"], [data-testid^="composer-"]') ||
					selectedRange?.startContainer.ownerDocument !== document &&
					active instanceof HTMLIFrameElement && active.closest('[data-testid^="composer-"]')) {
					throw new Error('Select PGP text in a received message, outside the composer.');
				}
				const selected = selectedRange?.toString() || '';
				const armor = selected.match(/-----BEGIN PGP MESSAGE-----[\s\S]*?-----END PGP MESSAGE-----/)?.[0];
				if (!armor) throw new Error('Select an armored PGP message in a received message first.');
				const inline = activeDecryptAction(armor);
				if (inline) { await inline.run(); return true; }
				const applyPlaintext = (result: string) => {
					const replacement = selected.replace(armor, result);
					if (!selectedRange || selectedRange.toString() !== selected) throw new Error('The selected message changed. Select it again.');
					selectedRange.deleteContents();
					selectedRange.insertNode(selectedRange.startContainer.ownerDocument!.createTextNode(replacement));
				};
				let plain: string;
				try { plain = await send<string>({ type: 'decrypt', text: armor }); }
				catch (error) {
					if ((error as Error & { code?: string }).code === 'PASSPHRASE_REQUIRED') {
						await openPassphrasePrompt(armor, applyPlaintext);
						return true;
					}
					throw error;
				}
				applyPlaintext(plain);
				return true;
			}
			if (message.action === 'decrypt') {
				if (!scanPgp()) throw new Error('No armored PGP message found on this page. Paste it into the popup instead.');
				const action = activeDecryptAction();
				if (!action) throw new Error('Several encrypted messages are visible. Select or point to the message you want to show, then try again.');
				lastPgpHost = action.host;
				await action.run();
				return true;
			}
		});
	}

export default defineContentScript({
	matches: ['https://*/*'],
	runAt: 'document_idle',
	main: startContent,
});
