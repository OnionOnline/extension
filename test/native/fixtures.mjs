import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const id = 'pbjpjkbpnblpmknhjdejbphnkmfngnfg';
export const tag = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).version;
export const prefix = 'https://github.com/OnionOnline/extension/releases/download/' + tag + '/onion-native-';
export const windows = process.platform === 'win32';
export const timeout = 30_000;

// CI distributes the simulated downloads across target machines. Local runs cover every case.
export const setupTarget = process.env.ONION_SETUP_TARGET?.toLowerCase().replace(/^macos-/, 'darwin-');

export function targetCases(cases, targetOf) {
	if (!setupTarget) return cases;
	const selected = cases.filter(row => targetOf(row) === setupTarget);
	if (!selected.length) throw new Error('No setup cases for ' + setupTarget);
	return selected;
}

export function connectorArchive(dir, name) {
	// Use a harmless host fixture and the real tar and SHA-256 tools from the OS.
	const host = windows ? '@echo off\r\necho %*\r\nexit /b %CODE%\r\n' : '#!/bin/sh\necho "$*"\nexit "$CODE"\n';
	writeFileSync(join(dir, name), host, { mode: 0o755 });
	return execFileSync(windows ? 'tar.exe' : 'tar', ['-czf', '-', '-C', dir, name], {
		timeout,
		env: { ...process.env, COPYFILE_DISABLE: '1' },
	});
}

export function pins(target, payload) {
	const entries = {};
	for (const system of ['darwin', 'linux', 'windows']) {
		for (const arch of ['x64', 'arm64']) {
			const key = system + '-' + arch;
			entries[key] = createHash('sha256').update(key === target ? payload : key).digest('hex');
		}
	}
	return JSON.stringify(entries);
}
