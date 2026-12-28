import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { nativeSetupCommand } from '../../lib/native-setup.ts';
import { connectorArchive, pins, prefix, setupTarget, tag, targetCases, timeout, windows } from './fixtures.mjs';

const powerShellArgs = ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command'];
const powerShellOptions = { encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'pipe'] };
for (const shell of windows ? ['powershell.exe', 'pwsh'] : ['pwsh']) {
	const available = Boolean(setupTarget) || shell === 'powershell.exe' ||
		spawnSync(shell, [...powerShellArgs, 'exit'], powerShellOptions).error?.code !== 'ENOENT';
	test(`${shell} verifies ${setupTarget || 'x64 and ARM64'} archives and cleans up on failure`,
		{ skip: !available }, () => checkPowerShell(shell));
}

function checkPowerShell(shell) {
	const dir = mkdtempSync(join(tmpdir(), 'onion powershell '));
	try {
		const payload = connectorArchive(dir, windows ? 'host.cmd' : 'host.exe');
		const shellEnv = { ...process.env, TEMP: dir, TMP: dir, TMPDIR: dir };
		// Node can carry PowerShell 7 module paths into Windows PowerShell 5.1.
		if (shell === 'powershell.exe') {
			for (const key of Object.keys(shellEnv)) {
				if (key.toUpperCase() === 'PSMODULEPATH') delete shellEnv[key];
			}
		}
		const download = [
			'function Invoke-WebRequest { param([switch]$UseBasicParsing,$Uri,$OutFile)',
			// Only the archive selector needs the simulated CPU. Run tar and the host with the real one.
			'$env:PROCESSOR_ARCHITECTURE = $realCpu; $env:PROCESSOR_ARCHITEW6432 = $realNativeCpu;',
			'[Console]::WriteLine($Uri); [IO.File]::WriteAllText($env:RECORD,$OutFile);',
			'if ($env:CODE -eq "missing") { throw "404" }; [IO.File]::Copy($env:PAYLOAD,$OutFile) }',
		].join(' ');
		let coldStart = shell === 'powershell.exe';
		const cases = targetCases([
			['AMD64', '', 'x64', '0'], ['ARM64', '', 'arm64', '0'],
			['AMD64', 'ARM64', 'arm64', '0'], ['x86', 'AMD64', 'x64', '7'],
			[' X64 ', ' ', 'x64', 'missing'], ['aarch64', '', 'arm64', 'corrupt'],
			// Run the unsupported 32-bit case once per shell on the x64 runner.
			['x86', '', null, 'unsupported'],
		], ([, , arch]) => 'windows-' + (arch ?? 'x64'));
		for (const [cpu, nativeCpu, arch, code] of cases) {
			const target = 'windows-' + arch;
			const command = nativeSetupCommand('windows', 'firefox', '', tag, pins(target, payload));
			assert.match(command, /host\.exe/);
			// Simulate the CPU after PowerShell has started with the real Windows environment.
			const script = [
				// Avoid scanning third-party runner modules in Windows PowerShell 5.1.
				shell === 'powershell.exe' ? '$env:PSModulePath = "$PSHOME\\Modules"' : '',
				'$realCpu = $env:PROCESSOR_ARCHITECTURE; $realNativeCpu = $env:PROCESSOR_ARCHITEW6432',
				download,
				"function Get-FileHash { throw 'Get-FileHash unavailable' }",
				`$env:PROCESSOR_ARCHITECTURE = '${cpu}'`,
				nativeCpu ? `$env:PROCESSOR_ARCHITEW6432 = '${nativeCpu}'` : '$env:PROCESSOR_ARCHITEW6432 = $null',
				"[Console]::Error.WriteLine('Starting setup')",
				windows ? command.replace('host.exe', 'host.cmd') : 'Set-Alias tar.exe tar\n' + command,
			].join('\n');
			const env = { ...shellEnv, RECORD: join(dir, `path-${cpu.trim()}-${arch}-${code}`),
				PAYLOAD: join(dir, 'payload'), CODE: code };
			writeFileSync(env.PAYLOAD, code === 'corrupt' ? Buffer.concat([payload, Buffer.from('changed')]) : payload);
			const label = `${shell} (CPU=${cpu.trim()}, native=${nativeCpu.trim() || 'unset'}, case=${code})`;
			const run = () => spawnSync(shell, [...powerShellArgs, script], { ...powerShellOptions, env });
			let result = run();
			// Retry a stalled first shell launch once. Never rerun an installer that started.
			if (coldStart && result.error?.code === 'ETIMEDOUT' && !result.stderr && !result.stdout && !existsSync(env.RECORD)) {
				console.warn(`${shell} timed out before setup started. Retrying startup once.`);
				result = run();
			}
			coldStart = false;
			if (result.error) {
				let stage = result.stderr?.includes('Starting setup') ? 'archive selection' : 'shell startup';
				if (existsSync(env.RECORD)) {
					const archive = readFileSync(env.RECORD, 'utf8');
					stage = existsSync(archive) ? 'verification or extraction' : 'download';
				}
				if (result.stdout?.includes('--register')) stage = 'registration or cleanup';
				assert.fail(`${label} failed during ${stage} (${result.error.message})\n${result.stderr}`);
			}
			assert.equal(result.status === 0, code === '0', `${label}\n${result.stderr}`);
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
