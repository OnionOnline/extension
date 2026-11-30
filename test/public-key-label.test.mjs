import assert from 'node:assert/strict';
import test from 'node:test';
import { publicKeyLabel } from '../lib/public-key-label.ts';

test('public key labels show email and UID note without the name', () => {
	const key = { fingerprint: 'A'.repeat(40), label: 'Security Team (reports) <security@example.com>', emails: ['security@example.com'] };
	assert.equal(publicKeyLabel(key, [key], 'security@example.com'), 'security@example.com (reports)');
});

test('duplicate visible labels include a key ID', () => {
	const keys = [
		{ fingerprint: 'A'.repeat(40), label: 'Alice <alice@example.com>', emails: ['alice@example.com'] },
		{ fingerprint: 'B'.repeat(40), label: 'Another name <alice@example.com>', emails: ['alice@example.com'] },
	];
	assert.equal(publicKeyLabel(keys[0], keys, 'alice@example.com'), `alice@example.com · ${'A'.repeat(16)}`);
	assert.equal(publicKeyLabel(keys[1], keys, 'alice@example.com'), `alice@example.com · ${'B'.repeat(16)}`);
});

test('recipient address is preferred on a key with multiple UIDs', () => {
	const key = { fingerprint: 'C'.repeat(40), label: 'First (first note) <first@example.com>', emails: ['first@example.com', 'second@example.com'] };
	assert.equal(publicKeyLabel(key, [key], 'second@example.com'), 'second@example.com');
});
