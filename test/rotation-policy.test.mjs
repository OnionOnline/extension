import assert from 'node:assert/strict';
import { test } from 'node:test';
import { recordRotationCheck } from '../lib/rotation-policy.ts';

const key = (fingerprint) => ({ fingerprint, label: '', emails: ['alice@example.com'], armor: '', server: 'https://example.com/pgp.asc' });

test('a changed published fingerprint creates a stable alert', () => {
	const state = { alerts: {}, checkedAt: {}, ignored: {}, trackedFingerprint: {} };
	recordRotationCheck(state, 'alice@example.com', key('OLD'), key('NEW'), 100);
	assert.equal(state.alerts['alice@example.com'].candidate.fingerprint, 'NEW');
	assert.equal(state.alerts['alice@example.com'].detectedAt, 100);
	recordRotationCheck(state, 'alice@example.com', key('OLD'), key('NEW'), 200);
	assert.equal(state.alerts['alice@example.com'].detectedAt, 100);
	assert.equal(state.checkedAt['alice@example.com'], 200);
});

test('unavailable lookup preserves an alert; matching or ignored keys clear it', () => {
	const state = { alerts: {}, checkedAt: {}, ignored: {}, trackedFingerprint: {} };
	recordRotationCheck(state, 'alice@example.com', key('OLD'), key('NEW'), 100);
	recordRotationCheck(state, 'alice@example.com', key('OLD'), null, 200);
	assert.ok(state.alerts['alice@example.com']);
	state.ignored['alice@example.com'] = 'NEW';
	recordRotationCheck(state, 'alice@example.com', key('OLD'), key('NEW'), 300);
	assert.equal(state.alerts['alice@example.com'], undefined);
	recordRotationCheck(state, 'alice@example.com', key('OLD'), key('OTHER'), 400);
	assert.equal(state.alerts['alice@example.com'].candidate.fingerprint, 'OTHER');
	recordRotationCheck(state, 'alice@example.com', key('OLD'), key('OLD'), 500);
	assert.equal(state.alerts['alice@example.com'], undefined);
});
