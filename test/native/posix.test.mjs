import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { nativeSetupCommand } from '../../lib/native-setup.ts';
import { connectorArchive, id, pins, prefix, tag, targetCases, timeout, windows } from './fixtures.mjs';

test('POSIX commands select and verify the download, propagate errors and always clean up', { skip: windows }, () => {
	const dir = mkdtempSync(join(tmpdir(), 'onion shell '));
	try {
		const payload = connectorArchive(dir, 'host');
		writeFileSync(join(dir, 'uname'), '#!/bin/sh\necho "$CPU"\n', { mode: 0o755 });
		writeFileSync(join(dir, 'curl'), '#!/bin/sh\necho "$5"\n[ "$CODE" != 22 ] || exit 22\ncp "$PAYLOAD" "$7"\n', { mode: 0o755 });
		const cases = targetCases([
			['macos', 'arm64', 'darwin-arm64'], ['macos', 'x86_64', 'darwin-x64'],
			['linux', 'aarch64', 'linux-arm64'], ['linux', 'x86_64', 'linux-x64'],
		], ([, , target]) => target);
		for (const [platform, cpu, target] of cases) {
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
