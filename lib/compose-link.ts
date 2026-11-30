export interface ComposeLink {
	keyUrl: string;
	recipients: string[];
	cleanUrl: string;
}

function addresses(values: string[]): string[] {
	return [...new Set(values.flatMap((value) => value.split(/[,;]/)).map((value) => value.trim().toLowerCase()).filter(Boolean))];
}

function withoutKey(url: URL): string {
	const href = url.href;
	const queryStart = href.indexOf('?');
	if (queryStart < 0) return href;
	const fragmentStart = href.indexOf('#', queryStart);
	const queryEnd = fragmentStart < 0 ? href.length : fragmentStart;
	const query = href.slice(queryStart + 1, queryEnd).split('&').filter((part) => {
		try { return decodeURIComponent(part.split('=', 1)[0]!).toLowerCase() !== 'key'; }
		catch { return true; }
	});
	return href.slice(0, queryStart) + (query.length ? `?${query.join('&')}` : '') + href.slice(queryEnd);
}

export function mailtoComposeLink(href: string, pageUrl: string): ComposeLink | null {
	const url = new URL(href, pageUrl);
	if (url.protocol !== 'mailto:') return null;
	const key = url.searchParams.get('key');
	if (!key) return null;
	const recipients = addresses([
		decodeURIComponent(url.pathname),
		...url.searchParams.getAll('to'),
		...url.searchParams.getAll('cc'),
		...url.searchParams.getAll('bcc'),
	]);
	return { keyUrl: new URL(key, pageUrl).href, recipients, cleanUrl: withoutKey(url) };
}

export function gmailComposeLink(href: string): ComposeLink | null {
	const url = new URL(href);
	if (url.hostname !== 'mail.google.com' || url.searchParams.get('view') !== 'cm') return null;
	const key = url.searchParams.get('key');
	if (!key) return null;
	const recipients = addresses([
		...url.searchParams.getAll('to'),
		...url.searchParams.getAll('cc'),
		...url.searchParams.getAll('bcc'),
	]);
	return { keyUrl: key, recipients, cleanUrl: withoutKey(url) };
}

export function roundcubeComposeLink(href: string): ComposeLink | null {
	const url = new URL(href);
	if (url.protocol !== 'https:' || url.searchParams.get('_task') !== 'mail' || url.searchParams.get('_action') !== 'compose') return null;
	const key = url.searchParams.get('key');
	if (!key) return null;
	const recipients = addresses([
		...url.searchParams.getAll('_to'),
		...url.searchParams.getAll('_cc'),
		...url.searchParams.getAll('_bcc'),
	]);
	if (!recipients.length) return null;
	let keyUrl: string;
	try { keyUrl = new URL(key, url).href; }
	catch { return null; }
	return { keyUrl, recipients, cleanUrl: withoutKey(url) };
}

export function providerComposeLink(href: string): ComposeLink | null {
	const url = new URL(href);
	// Microsoft documents this Outlook on the web compose endpoint for mailto
	// protocol handlers. Other provider URL formats have not been verified.
	if (url.protocol !== 'https:' || url.hostname !== 'outlook.office.com' ||
		!/^\/mail\/(?:0\/)?deeplink\/compose\/?$/.test(url.pathname)) return null;
	const key = url.searchParams.get('key');
	if (!key) return null;
	const recipients = addresses([
		...url.searchParams.getAll('to').map((value) => value.match(/^mailto:([^?]+)/i)?.[1] ?? value),
		...url.searchParams.getAll('cc'),
		...url.searchParams.getAll('bcc'),
	]);
	if (!recipients.length) return null;
	let keyUrl: string;
	try { keyUrl = new URL(key, url).href; }
	catch { return null; }
	return { keyUrl, recipients, cleanUrl: withoutKey(url) };
}
