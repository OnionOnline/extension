import assert from 'node:assert/strict';
import test from 'node:test';
import { recipientAccessNote, recipientTargets } from '../lib/recipient-targets.ts';

test('manual encryption defaults to the first recipient only', () => {
	const recipients = ['first@example.com', 'second@onion.email'];
	assert.deepEqual(recipientTargets(recipients, 'primary'), ['first@example.com']);
	assert.deepEqual(recipientTargets(recipients, 'email:second@onion.email'), ['second@onion.email']);
	assert.match(recipientAccessNote(recipients, 'primary'), /cannot decrypt/);
	assert.match(recipientAccessNote(recipients, 'email:second@onion.email'), /Only second@onion.email/);
});

test('a missing or unrelated recipient cannot be selected', () => {
	assert.throws(() => recipientTargets([], 'primary'));
	assert.throws(() => recipientTargets(['first@example.com'], 'all'));
	assert.throws(() => recipientTargets(['first@example.com'], 'email:other@example.com'));
});
