import { readFileSync } from 'node:fs';

const archive = process.argv[2];
if (!archive) throw new Error('Usage: node scripts/submit-chrome.mjs <extension.zip>');

const required = [
	'CHROME_PUBLISHER_ID',
	'CHROME_EXTENSION_ID',
	'CHROME_CLIENT_ID',
	'CHROME_CLIENT_SECRET',
	'CHROME_REFRESH_TOKEN',
];
for (const name of required) {
	if (!process.env[name]) throw new Error(`Missing ${name}`);
}

const tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
	method: 'POST',
	headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
	body: new URLSearchParams({
		client_id: process.env.CHROME_CLIENT_ID,
		client_secret: process.env.CHROME_CLIENT_SECRET,
		refresh_token: process.env.CHROME_REFRESH_TOKEN,
		grant_type: 'refresh_token',
	}),
});
if (!tokenResponse.ok) throw new Error(`Chrome OAuth token request failed: HTTP ${tokenResponse.status}`);
const { access_token: accessToken } = await tokenResponse.json();
if (!accessToken) throw new Error('Chrome OAuth token response did not contain an access token');

const item = `publishers/${encodeURIComponent(process.env.CHROME_PUBLISHER_ID)}/items/${encodeURIComponent(process.env.CHROME_EXTENSION_ID)}`;
const base = `https://chromewebstore.googleapis.com/v2/${item}`;
const request = async (url, method, body) => {
	const response = await fetch(url, {
		method,
		headers: {
			Authorization: `Bearer ${accessToken}`,
			...(body ? { 'Content-Type': 'application/zip' } : {}),
		},
		body,
	});
	const result = await response.json().catch(() => ({}));
	if (!response.ok) {
		throw new Error(`Chrome Web Store ${method} failed: HTTP ${response.status} ${JSON.stringify(result)}`);
	}
	return result;
};

const uploaded = await request(
	`https://chromewebstore.googleapis.com/upload/v2/${item}:upload`,
	'POST',
	readFileSync(archive),
);
let state = uploaded.uploadState;
for (let attempt = 0; state === 'IN_PROGRESS' && attempt < 30; attempt += 1) {
	await new Promise((resolve) => setTimeout(resolve, 10_000));
	const status = await request(`${base}:fetchStatus`, 'GET');
	state = status.lastAsyncUploadState;
}
if (state !== 'SUCCEEDED') throw new Error(`Chrome upload did not succeed: ${state ?? 'unknown'}`);

const published = await request(`${base}:publish`, 'POST');
console.log(`Chrome Web Store submission accepted: ${published.state ?? 'status unavailable'}`);
