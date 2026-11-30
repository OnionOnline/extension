import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { nativeSetupCommand } from '../lib/native-setup.ts';

const id = 'abcdefghijklmnopabcdefghijklmnop';

test('POSIX setup downloads an archive and cleans it on success or failure', () => {
	const command = nativeSetupCommand('macos', 'chrome', id);
	assert.match(command, /mktemp -d/);
	assert.match(command, /trap 'rm -rf "\$temp_dir"' EXIT/);
	assert.match(command, /curl --fail --location --silent --show-error/);
	assert.match(command, /tar -xzf/);
	assert.match(command, /python3 "\$temp_dir\/source\/scripts\/setup-native\.py" --browser chrome --extension-id abcdefghijklmnopabcdefghijklmnop/);
	assert.equal(command.includes('git clone'), false);
	assert.equal(nativeSetupCommand('linux', 'firefox').includes('--extension-id'), false);
	if (process.platform === 'win32') return;
	execFileSync('bash', ['-n', '-c', command]);
	const fixture = mkdtempSync(join(tmpdir(), 'onion-setup-test-'));
	try {
		const bin = join(fixture, 'bin');
		mkdirSync(bin);
		const staging = join(fixture, 'staging', 'extension-main', 'scripts');
		mkdirSync(staging, { recursive: true });
		writeFileSync(join(staging, 'setup-native.py'), '# fixture\n');
		const archive = join(fixture, 'source.tar.gz');
		execFileSync('tar', ['-czf', archive, '-C', join(fixture, 'staging'), 'extension-main']);
		writeFileSync(join(bin, 'curl'), '#!/bin/sh\nwhile [ "$#" -gt 0 ]; do if [ "$1" = "-o" ]; then shift; cp "$ARCHIVE_FIXTURE" "$1"; exit $?; fi; shift; done\nexit 1\n', { mode: 0o755 });
		writeFileSync(join(bin, 'python3'), '#!/bin/sh\nprintf "%s" "$1" > "$SETUP_PATH_FILE"\nexit "$SETUP_EXIT_CODE"\n', { mode: 0o755 });
		for (const exitCode of ['0', '7']) {
			const pathFile = join(fixture, `setup-${exitCode}`);
			const env = { ...process.env, PATH: `${bin}:${process.env.PATH}`, TMPDIR: fixture,
				ARCHIVE_FIXTURE: archive, SETUP_PATH_FILE: pathFile, SETUP_EXIT_CODE: exitCode };
			let failed = false;
			try { execFileSync('bash', ['-c', command], { env }); }
			catch { failed = true; }
			assert.equal(failed, exitCode !== '0');
			assert.equal(existsSync(readFileSync(pathFile, 'utf8')), false);
		}
	} finally { rmSync(fixture, { recursive: true, force: true }); }
});

test('Windows setup uses PowerShell and rejects invalid IDs', () => {
	const command = nativeSetupCommand('windows', 'edge', id);
	assert.match(command, /GetTempPath\(\)/);
	assert.match(command, /Invoke-WebRequest -Uri 'https:\/\/github\.com\/OnionOnline\/extension\/archive\/refs\/heads\/main\.zip'/);
	assert.match(command, /Expand-Archive -LiteralPath \$archive/);
	assert.match(command, /finally \{ Remove-Item -LiteralPath \$tempDir -Recurse -Force/);
	assert.match(command, /py -3 \$setup --browser edge/);
	assert.equal(command.includes('git clone'), false);
	assert.throws(() => nativeSetupCommand('windows', 'chrome', 'bad; command'), /extension ID/);
});
