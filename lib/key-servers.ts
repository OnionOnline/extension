import catalog from './key-servers.json' with { type: 'json' };

// Labels reflect the deployed server's OpenPGP certificate support, not a guarantee
// that a particular key is published or that the user's local engine can read it.
const byHost = new Map(catalog.map(entry => [new URL(entry.url).hostname, entry]));
export const DEFAULT_SERVERS = catalog.map(entry => entry.url);
export const SERVER_LIST_VERSION = 2;
const previousDefaults = DEFAULT_SERVERS.slice(3);
const retired = 'hkps://keys.mailvelope.com';

export function keyServerPreferences(saved?: string[], version?: number) {
	if (!saved?.length) return { servers: [...DEFAULT_SERVERS], migrated: false };
	const servers = saved.filter(server => server !== retired);
	const migrated = !version || version < SERVER_LIST_VERSION || servers.length !== saved.length;
	// Never silently expand a customized list of third parties receiving email lookups.
	const original = servers.length === previousDefaults.length && previousDefaults.every((url, i) => servers[i] === url);
	if (!servers.length || (migrated && original)) return { servers: [...DEFAULT_SERVERS], migrated };
	return { servers, migrated };
}

export function defaultsFirst(servers: string[]): string[] {
	return [...DEFAULT_SERVERS, ...servers.filter(server => !byHost.has(new URL(server).hostname))];
}

export function serverLabel(server: string): string {
	try {
		return byHost.get(new URL(serverUrl(server)).hostname)?.v6 ? server + ' (v6)' : server;
	} catch {
		// Local keys, attachments and WKD links also appear in source descriptions.
		return server;
	}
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
	const known = byHost.get(new URL(origin).hostname);
	if (known?.protocol === 'hkp') return [hkp];
	if (known?.protocol === 'vks') return [vks, hkp];
	return normalized.startsWith('hkps://') ? [hkp, vks] : [vks, hkp];
}
