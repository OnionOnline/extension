import test from 'node:test';
import assert from 'node:assert/strict';
import { providerSettings, routingFields } from '../lib/provider-settings.ts';
import { nativeSetupCommand } from '../lib/native-setup.ts';

test('existing settings migrate to automatic routing and can use a legacy host', () => {
	const settings = providerSettings();
	assert.equal(settings.preferred, 'auto');
	assert.deepEqual(routingFields(settings, false), {});
	assert.equal(routingFields(settings, true).protocolVersion, 2);
	assert.equal(routingFields(settings, true).providerId, undefined);
});

test('user can prefer an application, explicitly pin it, and exclude others', () => {
	const settings = providerSettings();
	settings.preferred = 'sequoia-01';
	settings.disabled = ['gnupg-02', 'gnupg-02'];
	settings.policy = { format: 'v6', signatures: 'pq', encryption: 'hybrid', hardware: false };
	const preferred = routingFields(settings, true);
	assert.equal(preferred.preferredProvider, 'sequoia-01');
	assert.equal(preferred.providerId, undefined);
	assert.deepEqual(preferred.disabledProviders, ['gnupg-02']);
	assert.equal(preferred.policy.encryption, 'hybrid');
	settings.only = true;
	assert.equal(routingFields(settings, true).providerId, settings.preferred);
	assert.throws(() => routingFields(settings, false), /Update/);
	settings.disabled.push(settings.preferred);
	assert.throws(() => providerSettings(settings));
});

test('invalid saved policies never silently revert to automatic', () => {
	const settings = providerSettings();
	settings.policy.format = 'v7';
	assert.throws(() => providerSettings(settings));
	assert.throws(() => providerSettings({ ...providerSettings(), preferred: '../untrusted' }));
	assert.throws(() => routingFields({ ...providerSettings(), only: true }, true));
});

test('automatic setup works for Gecko and exact Chromium IDs only', () => {
	const chrome = nativeSetupCommand('windows', 'auto', 'a'.repeat(32));
	assert.match(chrome, /--browser auto --extension-id a{32}/);
	const firefox = nativeSetupCommand('linux', 'auto', 'extension@onion.email');
	assert.match(firefox, /--browser auto/);
	assert.doesNotMatch(firefox, /--extension-id/);
	assert.throws(() => nativeSetupCommand('macos', 'auto', 'z'.repeat(32)));
});

test('release commands authenticate the exact tag before executing the bootstrap', () => {
	for (const system of ['windows', 'macos', 'linux']) {
		const cmd = nativeSetupCommand(system, 'auto', '', 'v1.2.3');
		assert.doesNotMatch(cmd, /heads\/main/);
		assert.match(cmd, /--source-ref refs\/tags\/v1\.2\.3/);
		assert.match(cmd, /--signer-workflow OnionOnline\/extension\/.github\/workflows\/native-release.yml/);
		assert.ok(cmd.indexOf('gh attestation verify') < cmd.indexOf(' -I '));
	}
	assert.throws(() => nativeSetupCommand('linux', 'auto', '', 'v1.2.3; extra'));
	assert.throws(() => nativeSetupCommand('linux', 'auto; extra', 'a'.repeat(32)));
});
