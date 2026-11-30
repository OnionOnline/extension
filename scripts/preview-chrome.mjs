import { spawn, spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = fileURLToPath(new URL('../', import.meta.url));
const source = path.join(root, '.output/chrome-mv3');
const preview = path.join(root, '.output/chrome-mv3-dev');
const manifest = path.join(preview, 'manifest.json');
const pidFile = path.join(root, '.wxt/chrome-preview-runner.pid');

function syncDirectory(from, to) {
	mkdirSync(to, { recursive: true });
	const names = new Set(readdirSync(from));
	for (const name of readdirSync(to)) {
		if (!names.has(name)) rmSync(path.join(to, name), { recursive: true, force: true });
	}
	for (const name of names) {
		const input = path.join(from, name);
		const output = path.join(to, name);
		if (statSync(input).isDirectory()) syncDirectory(input, output);
		else copyFileSync(input, output);
	}
}

function touchManifest() {
	const now = new Date();
	utimesSync(manifest, now, now);
}

function runnerAlive() {
	if (!existsSync(pidFile)) return false;
	const pid = Number(readFileSync(pidFile, 'utf8'));
	if (!Number.isInteger(pid) || pid < 1) return false;
	try { process.kill(pid, 0); return true; }
	catch { return false; }
}

const build = spawnSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', ['run', 'build'], { cwd: root, stdio: 'inherit' });
if (build.error) throw build.error;
if (build.status !== 0) process.exit(build.status || 1);
syncDirectory(source, preview);

if (runnerAlive()) {
	touchManifest();
	console.log('Chrome preview rebuilt. The running extension will reload. Reload open webmail tabs before testing.');
	process.exit(0);
}

mkdirSync(path.dirname(pidFile), { recursive: true });
const runner = spawn(process.execPath, [
	'node_modules/web-ext/bin/web-ext.js', 'run', '--target', 'chromium',
	'--source-dir', '.output/chrome-mv3-dev', '--chromium-profile', '.wxt/chrome-preview',
	'--profile-create-if-missing', '--keep-profile-changes', '--start-url', 'chrome://extensions/',
	'--arg=--disable-features=DisableLoadExtensionCommandLineSwitch',
], { cwd: root, stdio: ['inherit', 'pipe', 'pipe'] });
if (!runner.pid) throw new Error('Could not start the Chrome preview.');
writeFileSync(pidFile, String(runner.pid));
let reloaded = false;
runner.stdout.on('data', (chunk) => {
	const output = String(chunk);
	process.stdout.write(output);
	if (!reloaded && output.includes('The extension will reload if any source file changes')) {
		reloaded = true;
		setTimeout(() => {
			if (existsSync(manifest)) touchManifest();
		}, 500);
	}
});
runner.stderr.on('data', (chunk) => process.stderr.write(chunk));
runner.on('exit', (code) => {
	if (existsSync(pidFile) && readFileSync(pidFile, 'utf8') === String(runner.pid)) rmSync(pidFile);
	process.exitCode = code || 0;
});
process.on('SIGINT', () => runner.kill('SIGINT'));
process.on('SIGTERM', () => runner.kill('SIGTERM'));
