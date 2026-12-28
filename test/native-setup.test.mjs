import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { nativeSetupCommand } from '../lib/native-setup.ts';

const id = 'pbjpjkbpnblpmknhjdejbphnkmfngnfg';
const tag = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const prefix = 'https://github.com/OnionOnline/extension/releases/download/' + tag + '/onion-native-';
const windows = process.platform === 'win32';
const timeout = 30_000;

function connectorArchive(dir, name) {
	// Use a harmless host fixture and the real tar and SHA-256 tools from the OS.
	const host = windows ? '@echo off\r\necho %*\r\nexit /b %CODE%\r\n' : '#!/bin/sh\necho "$*"\nexit "$CODE"\n';
	writeFileSync(join(dir, name), host, { mode: 0o755 });
	return execFileSync(windows ? 'tar.exe' : 'tar', ['-czf', '-', '-C', dir, name], {
		timeout,
		env: { ...process.env, COPYFILE_DISABLE: '1' },
	});
}

function pins(target, payload) {
	const entries = {};
	for (const system of ['darwin', 'linux', 'windows']) {
		for (const arch of ['x64', 'arm64']) {
			const key = system + '-' + arch;
			entries[key] = createHash('sha256').update(key === target ? payload : key).digest('hex');
		}
	}
	return JSON.stringify(entries);
}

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

test('POSIX commands select and verify the download, propagate errors and always clean up', { skip: windows }, () => {
	const dir = mkdtempSync(join(tmpdir(), 'onion shell '));
	try {
		const payload = connectorArchive(dir, 'host');
		writeFileSync(join(dir, 'uname'), '#!/bin/sh\necho "$CPU"\n', { mode: 0o755 });
		writeFileSync(join(dir, 'curl'), '#!/bin/sh\necho "$5"\n[ "$CODE" != 22 ] || exit 22\ncp "$PAYLOAD" "$7"\n', { mode: 0o755 });
		for (const [platform, cpu, target] of [
			['macos', 'arm64', 'darwin-arm64'], ['macos', 'x86_64', 'darwin-x64'],
			['linux', 'aarch64', 'linux-arm64'], ['linux', 'x86_64', 'linux-x64'],
		]) {
			const command = nativeSetupCommand(platform, 'auto', id, tag, pins(target, payload));
			for (const code of ['0', '7', '22', 'corrupt', 'unsupported']) {
				writeFileSync(join(dir, 'payload'), code === 'corrupt' ? Buffer.concat([payload, Buffer.from('changed')]) : payload);
				const env = { ...process.env, PATH: dir + ':' + process.env.PATH, TMPDIR: dir, CODE: code,
					CPU: code === 'unsupported' ? 'i386' : cpu, PAYLOAD: join(dir, 'payload') };
				const shell = platform === 'macos' && existsSync('/bin/zsh') ? '/bin/zsh' : '/bin/sh';
				const result = spawnSync(shell, ['-c', command], { env, encoding: 'utf8', timeout });
				assert.ifError(result.error);
				assert.equal(result.status, Number(code) || (code === '0' ? 0 : 1), result.stderr);
				assert.equal(result.stdout.includes(prefix + target + '.tar.gz\n'), code !== 'unsupported');
				assert.equal(result.stdout.includes('--register --browser auto --extension-id ' + id), code === '0' || code === '7');
				if (code === 'corrupt') assert.match(result.stderr, /checksum mismatch/);
				assert.deepEqual(readdirSync(dir).sort(), ['curl', 'host', 'payload', 'uname']);
			}
		}
	} finally { rmSync(dir, { recursive: true, force: true }); }
});

for (const shell of windows ? ['powershell.exe', 'pwsh'] : ['pwsh']) {
	const available = shell === 'powershell.exe' ||
		spawnSync(shell, ['-NoProfile', '-NonInteractive', '-Command', 'exit'], { timeout }).error?.code !== 'ENOENT';
	test(`${shell} verifies x64 and ARM64 archives and cleans up on failure`,
		{ skip: !available }, () => checkPowerShell(shell));
}

function checkPowerShell(shell) {
	const dir = mkdtempSync(join(tmpdir(), 'onion powershell '));
	try {
		const payload = connectorArchive(dir, windows ? 'host.cmd' : 'host.exe');
		const shellEnv = { ...process.env };
		// Node can carry PowerShell 7 module paths into Windows PowerShell 5.1.
		if (shell === 'powershell.exe') {
			for (const key of Object.keys(shellEnv)) {
				if (key.toUpperCase() === 'PSMODULEPATH') delete shellEnv[key];
			}
		}
		const download = [
			'function Invoke-WebRequest { param([switch]$UseBasicParsing,$Uri,$OutFile)',
			'Write-Output $Uri; [IO.File]::WriteAllText($env:RECORD,$OutFile);',
			'if ($env:CODE -eq "missing") { throw "404" }; Copy-Item -LiteralPath $env:PAYLOAD -Destination $OutFile }',
		].join(' ');
		for (const [cpu, nativeCpu, arch, code] of [
			['AMD64', '', 'x64', '0'], ['ARM64', '', 'arm64', '0'],
			['AMD64', 'ARM64', 'arm64', '0'], ['x86', 'AMD64', 'x64', '7'],
			[' X64 ', ' ', 'x64', 'missing'], ['aarch64', '', 'arm64', 'corrupt'],
			['x86', '', null, 'unsupported'],
		]) {
			const target = 'windows-' + arch;
			const command = nativeSetupCommand('windows', 'firefox', '', tag, pins(target, payload));
			assert.match(command, /host\.exe/);
			// Simulate the CPU after PowerShell has started with the real Windows environment.
			const script = [
				download,
				"function Get-FileHash { throw 'Get-FileHash unavailable' }",
				`$env:PROCESSOR_ARCHITECTURE = '${cpu}'`,
				nativeCpu ? `$env:PROCESSOR_ARCHITEW6432 = '${nativeCpu}'` : '$env:PROCESSOR_ARCHITEW6432 = $null',
				windows ? command.replace('host.exe', 'host.cmd') : 'Set-Alias tar.exe tar\n' + command,
			].join('\n');
			const env = { ...shellEnv, RECORD: join(dir, `path-${cpu.trim()}-${arch}-${code}`),
				PAYLOAD: join(dir, 'payload'), CODE: code };
			writeFileSync(env.PAYLOAD, code === 'corrupt' ? Buffer.concat([payload, Buffer.from('changed')]) : payload);
			const result = spawnSync(shell, ['-NoProfile', '-NonInteractive', '-Command', script], { env, encoding: 'utf8', timeout });
			assert.ifError(result.error);
			assert.equal(result.status === 0, code === '0', `${shell} ${cpu}/${nativeCpu} ${code}\n${result.stderr}`);
			if (code === 'unsupported') {
				assert.match(result.stderr, /requires x64 or ARM64/);
				assert.equal(existsSync(env.RECORD), false);
				continue;
			}
			assert.ok(result.stdout.includes(prefix + target + '.tar.gz'), result.stdout);
			assert.equal(result.stdout.includes('--register --browser firefox'), code === '0' || code === '7');
			if (code === 'corrupt') assert.match(result.stderr, /checksum mismatch/);
			if (code === '7') assert.match(result.stderr, /Registration failed \(7\)/);
			if (code === 'missing') assert.match(result.stderr, /404/);
			assert.equal(existsSync(readFileSync(env.RECORD, 'utf8')), false);
		}
	} finally { rmSync(dir, { recursive: true, force: true }); }
}
