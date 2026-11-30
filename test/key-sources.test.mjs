import assert from 'node:assert/strict';
import test from 'node:test';
import { firstMatchingSource, keyDetectionOrder, KEY_SOURCES } from '../lib/key-sources.ts';

test('new settings use local, key parameter, attachment, servers, then body URL', () => {
	assert.deepEqual(keyDetectionOrder(undefined), KEY_SOURCES);
});

test('saved source order can omit sources but cannot be empty or duplicated', () => {
	assert.deepEqual(keyDetectionOrder(['attachment', 'local']), ['attachment', 'local']);
	assert.throws(() => keyDetectionOrder([]));
	assert.throws(() => keyDetectionOrder(['local', 'local']));
	assert.throws(() => keyDetectionOrder(['local', 'unknown']));
});

test('lookup stops at the first matching enabled source', async () => {
	const tried = [];
	const match = await firstMatchingSource(keyDetectionOrder(['local', 'attachment', 'key-servers']), async (source) => {
		tried.push(source);
		return source === 'attachment' ? 'matching public key' : null;
	});
	assert.equal(match, 'matching public key');
	assert.deepEqual(tried, ['local', 'attachment']);
});
