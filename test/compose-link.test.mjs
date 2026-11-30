import assert from 'node:assert/strict';
import test from 'node:test';
import { providerComposeLink, roundcubeComposeLink } from '../lib/compose-link.ts';

test('Roundcube compose links keep mail fields while removing the key query parameter', () => {
	const href = 'https://webmail.example.com/?_task=mail&_action=compose&_to=user%40example.com&_subject=Hello&_body=Hello%20World&key=https%3A%2F%2Fexample.com%2Fpgp.asc#compose';
	assert.deepEqual(roundcubeComposeLink(href), {
		keyUrl: 'https://example.com/pgp.asc',
		recipients: ['user@example.com'],
		cleanUrl: 'https://webmail.example.com/?_task=mail&_action=compose&_to=user%40example.com&_subject=Hello&_body=Hello%20World#compose',
	});
});

test('Roundcube compose keys include To, Cc, and Bcc recipients on custom hosts', () => {
	const link = roundcubeComposeLink('https://mail.example.org/?_task=mail&_action=compose&_to=One%40example.org&_cc=two%40example.org&_bcc=ONE%40example.org&key=%2Fpublic.asc');
	assert.equal(link?.keyUrl, 'https://mail.example.org/public.asc');
	assert.deepEqual(link?.recipients, ['one@example.org', 'two@example.org']);
});

test('non-compose and unaddressed URLs do not register a Roundcube key', () => {
	for (const href of [
		'https://mail.example.org/?_task=mail&_action=show&_to=user%40example.org&key=https%3A%2F%2Fexample.org%2Fk.asc',
		'https://mail.example.org/?_task=mail&_action=compose&key=https%3A%2F%2Fexample.org%2Fk.asc',
		'http://mail.example.org/?_task=mail&_action=compose&_to=user%40example.org&key=https%3A%2F%2Fexample.org%2Fk.asc',
		'https://mail.example.org/?_task=mail&_action=compose&_to=user%40example.org&key=https%3A%2F%2F%5B',
	]) assert.equal(roundcubeComposeLink(href), null);
});

test('Outlook on the web compose endpoint accepts a recipient-bound key query', () => {
	const href = 'https://outlook.office.com/mail/deeplink/compose?to=One%40example.com&cc=two%40example.com&key=https%3A%2F%2Fexample.com%2Fpgp.asc#draft';
	assert.deepEqual(providerComposeLink(href), {
		keyUrl: 'https://example.com/pgp.asc',
		recipients: ['one@example.com', 'two@example.com'],
		cleanUrl: 'https://outlook.office.com/mail/deeplink/compose?to=One%40example.com&cc=two%40example.com#draft',
	});
	assert.deepEqual(providerComposeLink('https://outlook.office.com/mail/0/deeplink/compose?to=mailto%3Auser%40example.com&key=https%3A%2F%2Fexample.com%2Fpgp.asc')?.recipients, ['user@example.com']);
});

test('provider key links require an integrated HTTPS host and a recipient', () => {
	for (const href of [
		'https://outlook.office.com/mail/deeplink/compose?key=https%3A%2F%2Fexample.com%2Fk.asc',
		'http://outlook.office.com/mail/deeplink/compose?to=user%40example.com&key=https%3A%2F%2Fexample.com%2Fk.asc',
		'https://outlook.office.com.evil.test/mail/deeplink/compose?to=user%40example.com&key=https%3A%2F%2Fexample.com%2Fk.asc',
		'https://outlook.office.com/mail/inbox?to=user%40example.com&key=https%3A%2F%2Fexample.com%2Fk.asc',
		'https://mail.yahoo.com/compose?to=user%40example.com&key=https%3A%2F%2Fexample.com%2Fk.asc',
	]) assert.equal(providerComposeLink(href), null);
	for (const host of [
		'outlook.live.com', 'mail.proton.me', 'mail.protonmail.com', 'mail.yahoo.com',
		'mail.yandex.com', 'mail.yandex.ru', 'mail.aol.com', 'app.tuta.com',
		'app.fastmail.com', 'mail.zoho.com', 'mail.zoho.eu', 'vk.mail.ru',
	]) {
		assert.equal(providerComposeLink(`https://${host}/mail/deeplink/compose?to=user%40example.com&key=https%3A%2F%2Fexample.com%2Fk.asc`), null, host);
	}
});
