import assert from 'node:assert/strict';
import test from 'node:test';
import { nativeSetupCommand } from '../lib/native-setup.ts';
import { id, pins, prefix, tag } from './native/fixtures.mjs';

test('development scripts use local connector archives with the same OS tools', () => {
	for (const system of ['macos', 'linux', 'windows']) {
		const script = nativeSetupCommand(system, 'edge', id);
		assert.match(script, /dist\/onion-native-/);
		assert.match(script, /--register --browser edge --extension-id pbjpjkbpnblpmknhjdejbphnkmfngnfg/);
		assert.doesNotMatch(script, /\bgh\b|\bpy\b|python|https:|setup\.exe/i);
	}
});

test('each release browser uses a verified connector archive without a separate installer', () => {
	for (const system of ['macos', 'linux', 'windows']) {
		for (const browser of ['auto', 'chrome', 'chromium', 'brave', 'opera', 'edge', 'vivaldi', 'firefox']) {
			const command = nativeSetupCommand(system, browser, id, tag, pins());
			assert.ok(command.includes(prefix));
			assert.doesNotMatch(command, /\bgh\b|\bpy\b|python|heads\/main|install-release|onion-setup|setup\.exe|\bsudo\b/i);
			assert.match(command, /\.tar\.gz/);
			assert.ok(command.includes('--register --browser ' + browser));
			assert.ok(command.indexOf('checksum mismatch') < command.indexOf('-xzf'));
			assert.ok(command.indexOf('-xzf') < command.indexOf('--register'));
			assert.equal(command.includes('--extension-id ' + id), browser !== 'firefox');
		}
	}
});
