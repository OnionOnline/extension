import type { Identity } from './types';

function baseLabel(key: Identity, recipient: string): string {
	const email = key.emails.includes(recipient.toLowerCase()) ? recipient.toLowerCase() : key.emails[0];
	if (!email) return 'Key without an email address';
	const uid = key.label.match(/\(([^()]*)\)\s*<([^<>]+)>/);
	const note = uid?.[2]?.toLowerCase() === email ? uid[1]?.trim() : '';
	return note ? `${email} (${note})` : email;
}

export function publicKeyLabel(key: Identity, keys: Identity[], recipient: string): string {
	const label = baseLabel(key, recipient);
	const repeated = keys.filter((item) => baseLabel(item, recipient) === label).length > 1;
	return repeated || !key.emails.length ? `${label} · ${key.fingerprint.slice(-16)}` : label;
}
