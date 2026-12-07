import assert from 'node:assert/strict';
import test from 'node:test';
import { MAIL_HOSTS, composeActionMode, isFreshdeskUrl, isMailProviderUrl, isRoundcubePage, isSendDropdownMenu, isSendLabel } from '../lib/mail-providers.ts';
import { fallbackSigningIdentity, identityForSender, signingIdentityForSender } from '../lib/sender-identity.ts';
import { splitRecipients } from '../lib/recipient-policy.ts';

test('shared compose controls are enabled for every listed webmail host', () => {
	for (const host of MAIL_HOSTS) {
		assert.equal(isMailProviderUrl(new URL(`https://${host}/`)), true, host);
		assert.equal(isMailProviderUrl(new URL(`https://${host}.example.net/`)), false, `${host} lookalike`);
	}
});

test('path scoped webmail and numbered Rediff hosts remain limited to mail pages', () => {
	for (const url of [
		'https://www.icloud.com/mail',
		'https://icloud.com/mail/inbox',
		'https://ksuite.infomaniak.com/mail',
		'https://posteo.de/webmail',
		'https://f4mail.rediff.com/',
	]) assert.equal(isMailProviderUrl(new URL(url)), true, url);
	for (const url of [
		'https://www.icloud.com/photos',
		'https://posteo.de/',
		'https://mail.gov.in/',
		'https://mail.nic.in/',
		'https://mail.azet.sk/',
		'https://webmail.webglobe.sk/',
		'https://webmail.forpsi.com/',
		'https://mail.google.com.evil.example/',
		'http://mail.google.com/',
	]) assert.equal(isMailProviderUrl(new URL(url)), false, url);
});

test('Freshdesk ticket pages use only the authorized Freshworks host suffixes', () => {
	for (const suffix of ['myfreshworks.com', 'freshworks.com', 'freshdesk.com', 'freshchat.com', 'freshcaller.com', 'freshservice.com']) {
		const url = new URL(`https://account.${suffix}/a/tickets/123`);
		assert.equal(isFreshdeskUrl(url), true, url.href);
		assert.equal(isMailProviderUrl(url), true, url.href);
		assert.equal(isFreshdeskUrl(new URL(`https://account.${suffix}.example.net/a/tickets/123`)), false);
		assert.equal(isFreshdeskUrl(new URL(`https://account.${suffix}/a/admin`)), false);
	}
	assert.equal(isFreshdeskUrl(new URL('http://account.freshdesk.com/a/tickets/123')), false);
});

test('Roundcube mail pages are detected on custom domains by core page markers', () => {
	const page = (task, scripts) => ({
		body: { classList: { contains: (name) => name === task } },
		scripts: scripts.map((src) => ({ src })),
		baseURI: 'https://mail.example.org/',
	});
	assert.equal(isRoundcubePage(page('task-mail', ['https://mail.example.org/program/js/app.min.js'])), true);
	assert.equal(isRoundcubePage(page('task-mail', ['https://mail.example.org/static.php/program/js/app.min.js?s=1'])), true);
	assert.equal(isRoundcubePage(page('task-settings', ['https://mail.example.org/program/js/app.min.js'])), false);
	assert.equal(isRoundcubePage(page('task-mail', ['https://mail.example.org/unrelated/app.min.js'])), false);
});

test('common localized Send labels are recognized', () => {
	for (const label of ['Send', 'Senden', 'Envoyer', 'Odoslať', 'Wyślij', 'Отправить', '发送', '送信', '보내기']) {
		assert.equal(isSendLabel(label), true, label);
	}
	assert.equal(isSendLabel('More send options'), false);
	assert.equal(isSendLabel('Send Later'), false);
	assert.equal(isSendLabel('Send options'), false);
});

test('recipient and setting changes select the main Send action', () => {
	assert.equal(composeActionMode(true, 1), 'primary');
	assert.equal(composeActionMode(false, 1), 'menu');
	assert.equal(composeActionMode(true, 0), 'none');
	assert.equal(composeActionMode(false, 0), 'menu');
	assert.deepEqual([0, 1, 0].map((count) => composeActionMode(true, count)), ['none', 'primary', 'none']);
});

test('only a menu next to the Send dropdown can receive encryption actions', () => {
	const sendDropdown = { left: 936, right: 969, top: 923, bottom: 959, width: 33, height: 36 };
	assert.equal(isSendDropdownMenu(sendDropdown, { left: 800, right: 962, top: 778, bottom: 920, width: 162, height: 142 }), true);
	assert.equal(isSendDropdownMenu(sendDropdown, { left: 800, right: 1060, top: 150, bottom: 550, width: 260, height: 400 }), false);
});

test('the From address selects a matching local key and otherwise uses the default', () => {
	const keys = [
		{ fingerprint: 'A', label: 'Personal', emails: ['person@example.com'] },
		{ fingerprint: 'B', label: 'Work', emails: ['PERSON@work.example'] },
	];
	assert.equal(identityForSender(keys, 'person@work.example', 'A', 'A'), 'B');
	assert.equal(identityForSender(keys, 'unknown@example.com', 'A', 'B'), 'A');
	assert.equal(identityForSender(keys, '', 'missing', 'B'), 'B');
});

test('signing requires a secret key matching the From address', () => {
	const keys = [
		{ fingerprint: 'A', label: 'Sender', emails: ['sender@example.com'] },
		{ fingerprint: 'C', label: 'Second sender key', emails: ['sender@example.com'] },
		{ fingerprint: 'B', label: 'Recipient', emails: ['recipient@onion.email'] },
	];
	assert.equal(signingIdentityForSender(keys, 'SENDER@example.com'), 'A');
	assert.equal(signingIdentityForSender(keys, 'sender@example.com', 'C'), 'C');
	assert.equal(signingIdentityForSender(keys, 'sender@example.com', 'B'), 'A');
	assert.equal(signingIdentityForSender(keys, 'recipient@onion.email'), 'B');
	assert.equal(signingIdentityForSender(keys, 'other@example.com'), '');
	assert.equal(signingIdentityForSender(keys, ''), '');
});

test('undetected From selects the saved private key before the local default', () => {
	const keys = [
		{ fingerprint: 'A', label: 'Local default', emails: ['first@example.com'] },
		{ fingerprint: 'B', label: 'Saved choice', emails: ['second@example.com'] },
	];
	assert.equal(fallbackSigningIdentity(keys, 'B', 'A'), 'B');
	assert.equal(fallbackSigningIdentity(keys, 'missing', 'A'), 'A');
	assert.equal(fallbackSigningIdentity(keys, 'missing', 'also-missing'), 'A');
	assert.equal(fallbackSigningIdentity([], 'B', 'A'), '');
});

test('mixed recipients are separated by exact onion.email domain', () => {
	assert.deepEqual(splitRecipients(['One@Onion.Email', 'two@example.com', 'ONE@onion.email']), {
		onion: ['one@onion.email'], others: ['two@example.com'],
	});
	assert.deepEqual(splitRecipients(['x@sub.onion.email', 'y@onion.email.example']), {
		onion: [], others: ['x@sub.onion.email', 'y@onion.email.example'],
	});
});
