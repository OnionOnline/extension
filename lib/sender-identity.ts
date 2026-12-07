import type { Identity } from './types';
import { isFreshdeskUrl } from './mail-providers.ts';

const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i;

function address(value: string | null | undefined): string {
	return value?.match(EMAIL)?.[0].toLowerCase() || '';
}

function yandexSender(scope: HTMLElement): string {
	const labels = scope.ownerDocument.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
	let node: Node | null;
	while ((node = labels.nextNode())) {
		if (node.textContent?.trim().toLowerCase() !== 'from') continue;
		let parent = node.parentElement;
		for (let depth = 0; parent && parent !== scope && depth < 4; depth++, parent = parent.parentElement) {
			for (const button of parent.querySelectorAll<HTMLElement>('button, [role="button"]')) {
				for (const value of [button.getAttribute('aria-label'), button.getAttribute('data-email')]) {
					const sender = address(value);
					if (sender) return sender;
				}
				const text = scope.ownerDocument.createTreeWalker(button, NodeFilter.SHOW_TEXT);
				let part: Node | null;
				while ((part = text.nextNode())) {
					const sender = address(part.textContent);
					if (sender) return sender;
				}
			}
		}
	}
	return '';
}

function vkSender(scope: HTMLElement): string {
	const labels = scope.ownerDocument.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
	let node: Node | null;
	while ((node = labels.nextNode())) {
		if (!/^(?:from|от)$/i.test(node.textContent?.trim() || '')) continue;
		const row = node.parentElement?.parentElement;
		if (!row) continue;
		const sender = address(row.textContent);
		if (sender) return sender;
	}
	return '';
}

export function composeSender(scope: HTMLElement, page: Document = document): string {
	const fromSelectors = [
		'input[name="from"]', 'select[name="from"]', '[data-testid*="from-address" i]',
		'[data-testid*="from-email" i]', '[aria-label^="From:" i]', '[aria-label^="From " i]',
		'[aria-label="From" i]', '[title^="From:" i]', '[name="from"]',
		'[data-testid="tf:sender_label"]',
	];
	for (const element of scope.querySelectorAll<HTMLElement>(fromSelectors.join(','))) {
		const value = element instanceof HTMLInputElement || element instanceof HTMLSelectElement ? element.value : '';
		const found = address(value || element.getAttribute('email') || element.getAttribute('data-email') ||
			element.getAttribute('aria-label') || element.getAttribute('title') || element.textContent);
		if (found) return found;
	}
	if (page.location?.href && isFreshdeskUrl(new URL(page.location.href))) {
		for (const button of scope.querySelectorAll<HTMLButtonElement>('button')) {
			if (button.matches('[aria-label*="combo box" i]')) continue;
			const found = address(button.textContent);
			if (found) return found;
		}
	}
	if (['mail.yandex.com', 'mail.yandex.ru'].includes(page.location?.hostname || '')) {
		const sender = yandexSender(scope);
		if (sender) return sender;
	}
	if (page.location?.hostname === 'vk.mail.ru') {
		const sender = vkSender(scope);
		if (sender) return sender;
	}
	const primaryMailbox = page.querySelector<HTMLElement>('[id^="primaryMailboxRoot_"][data-folder-name]');
	const mailboxAddress = address(primaryMailbox?.getAttribute('data-folder-name'));
	if (mailboxAddress) return mailboxAddress;
	const accountSelectors = '[aria-label*="Google Account" i], [aria-label*="Account:" i], [data-account-email], [data-user-email]';
	for (const element of page.querySelectorAll<HTMLElement>(accountSelectors)) {
		const found = address(element.getAttribute('data-account-email') || element.getAttribute('data-user-email') ||
			element.getAttribute('aria-label'));
		if (found) return found;
	}
	if (page.location?.hostname === 'mail.yahoo.com') return address(page.title);
	return '';
}

export function identityForSender(keys: Identity[], sender: string, preferred: string, fallback: string): string {
	const matching = keys.find((key) => key.emails.some((email) => email.toLowerCase() === sender.toLowerCase()));
	if (matching) return matching.fingerprint;
	if (keys.some((key) => key.fingerprint === preferred)) return preferred;
	return keys.some((key) => key.fingerprint === fallback) ? fallback : keys[0]?.fingerprint || '';
}

export function signingIdentityForSender(keys: Identity[], sender: string, preferred = ''): string {
	if (!sender) return '';
	const matching = keys.filter((key) => key.emails.some((email) => email.toLowerCase() === sender.toLowerCase()));
	return matching.find((key) => key.fingerprint === preferred)?.fingerprint || matching[0]?.fingerprint || '';
}

export function fallbackSigningIdentity(keys: Identity[], preferred: string, nativeDefault: string): string {
	return keys.find((key) => key.fingerprint === preferred)?.fingerprint
		|| keys.find((key) => key.fingerprint === nativeDefault)?.fingerprint
		|| keys[0]?.fingerprint || '';
}
