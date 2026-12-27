import test from 'node:test';
import assert from 'node:assert/strict';
import {
	DEFAULT_SERVERS, SERVER_LIST_VERSION, defaultsFirst, keyServerPreferences, lookupUrls, serverLabel, serverUrl,
} from '../lib/key-servers.ts';

const additions = ['https://pgpkeys.eu', 'https://pgp.asia', 'https://pgp.id'];
const previous = ['https://keys.openpgp.org', 'hkps://keyserver.ubuntu.com', 'hkps://pgp.surfnet.nl', 'hkps://pgp.mailbox.org'];

test('new profiles and unchanged previous defaults get the new order', () => {
	assert.deepEqual(DEFAULT_SERVERS, [...additions, ...previous]);
	assert.deepEqual(keyServerPreferences().servers, DEFAULT_SERVERS);
	assert.deepEqual(keyServerPreferences(previous), { servers: DEFAULT_SERVERS, migrated: true });
	assert.deepEqual(keyServerPreferences([...previous, 'hkps://keys.mailvelope.com']).servers, DEFAULT_SERVERS);
});

test('migration respects customized servers and saved removals', () => {
	const saved = ['hkps://example.org', ...previous];
	assert.deepEqual(keyServerPreferences(saved).servers, saved);
	assert.deepEqual(keyServerPreferences(previous, SERVER_LIST_VERSION), { servers: previous, migrated: false });
	assert.deepEqual(defaultsFirst(['hkps://pgp.id', ...saved]), [...DEFAULT_SERVERS, 'hkps://example.org']);
	assert.deepEqual(defaultsFirst(DEFAULT_SERVERS), DEFAULT_SERVERS);
});

test('v6 labels are display-only and limited to known server origins', () => {
	for (const url of [...additions, 'hkps://pgp.surfnet.nl', 'https://pgp.surfnet.nl/']) {
		assert.equal(serverLabel(url), url + ' (v6)');
	}
	for (const url of ['https://pgp.id.invalid', 'http://pgpkeys.eu', 'https://pgp.asia/key.asc', 'Local rPGP', previous[0], previous[1], previous[3]]) {
		assert.equal(serverLabel(url), url);
	}
	for (const url of DEFAULT_SERVERS) assert.equal(serverUrl(url), url);
});

test('Hockeypuck uses HKP over HTTPS, VKS and custom server fallbacks still work', () => {
	const address = 'name+test@example.org';
	for (const url of [...additions, 'hkps://pgp.surfnet.nl']) {
		assert.deepEqual(lookupUrls(url, address), [url.replace('hkps:', 'https:') + '/pks/lookup?op=get&options=mr&search=name%2Btest%40example.org']);
	}
	assert.match(lookupUrls(previous[0], address)[0], /vks\/v1\/by-email/);
	assert.equal(lookupUrls('https://custom.example', address).length, 2);
	assert.throws(() => lookupUrls('https://127.0.0.1', address));
});
