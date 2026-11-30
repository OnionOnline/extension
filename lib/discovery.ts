const Z_BASE_32 = 'ybndrfg8ejkmcpqxot1uwisza345h769';

export function zBase32(bytes: Uint8Array): string {
	let bits = 0;
	let buffer = 0;
	let result = '';
	for (const byte of bytes) {
		buffer = (buffer << 8) | byte;
		bits += 8;
		while (bits >= 5) {
			bits -= 5;
			result += Z_BASE_32[(buffer >>> bits) & 31];
		}
		buffer &= (1 << bits) - 1;
	}
	if (bits) result += Z_BASE_32[(buffer << (5 - bits)) & 31];
	return result;
}

export async function wkdLocations(email: string): Promise<{ advancedPolicy: string; advancedKey: string; directPolicy: string; directKey: string }> {
	const at = email.lastIndexOf('@');
	if (at < 1) throw new Error('Invalid email address.');
	const local = email.slice(0, at);
	const domain = email.slice(at + 1).toLowerCase();
	if (!/^[a-z0-9.-]+$/.test(domain) || !domain.includes('.')) throw new Error('Invalid email domain.');
	const digest = new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(local.replace(/[A-Z]/g, (value) => value.toLowerCase()))));
	const hash = zBase32(digest);
	const advanced = `https://openpgpkey.${domain}/.well-known/openpgpkey/${domain}`;
	const direct = `https://${domain}/.well-known/openpgpkey`;
	return {
		advancedPolicy: `${advanced}/policy`,
		advancedKey: `${advanced}/hu/${hash}?l=${encodeURIComponent(local)}`,
		directPolicy: `${direct}/policy`,
		directKey: `${direct}/hu/${hash}?l=${encodeURIComponent(local)}`,
	};
}

export function domainKeyUrls(email: string): string[] {
	const domain = email.slice(email.lastIndexOf('@') + 1).toLowerCase();
	if (!/^[a-z0-9.-]+$/.test(domain) || !domain.includes('.')) throw new Error('Invalid email domain.');
	return ['/pgp.asc', '/key.txt', '/.well-known/pgp-key.asc'].map((path) => `https://${domain}${path}`);
}

