import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';

const [target, tag] = process.argv.slice(2);
if (!['chrome-mv3', 'firefox-mv3'].includes(target) || !/^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(tag ?? '')) {
	throw new Error('Usage: node scripts/package-release.mjs <chrome-mv3|firefox-mv3> <version-tag>');
}

const version = tag.replace(/^v/, '').split('-')[0];
const packageVersion = JSON.parse(readFileSync('package.json', 'utf8')).version;
if (version !== packageVersion) {
	throw new Error(`Release tag ${tag} does not match package version ${packageVersion}`);
}

const bundleDir = join('.output', target);
const manifestPath = join(bundleDir, 'manifest.json');
if (!existsSync(manifestPath)) {
	throw new Error(`Missing ${manifestPath}; build ${target} first`);
}

const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
if (manifest.version !== version || manifest.manifest_version !== 3) {
	throw new Error(`${target} manifest version does not match release ${tag}`);
}
if (target === 'firefox-mv3') {
	if (manifest.browser_specific_settings?.gecko?.id !== 'extension@onion.email') {
		throw new Error('Firefox manifest has an unexpected add-on ID');
	}
	if (!manifest.browser_specific_settings.gecko.data_collection_permissions?.required?.length) {
		throw new Error('Firefox manifest needs a data collection declaration');
	}
}

mkdirSync('dist', { recursive: true });
const archive = join('dist', `onion-email-extension-${tag}-${target}.zip`);
rmSync(archive, { force: true });
execFileSync('zip', ['-q', '-r', '-X', join('..', '..', archive), '.'], { cwd: bundleDir });
console.log(`Created ${archive}`);
