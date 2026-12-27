import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { connectorHashes } from '../lib/native-setup.ts';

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

// Check the compiled options bundle as well as the build inputs. A development
// build with the same manifest version must never reach the extension stores.
const hashes = connectorHashes(process.env.WXT_NATIVE_SHA256 || '');
const chunks = join(bundleDir, 'chunks');
const options = readdirSync(chunks).filter(name => /^options-.*\.js$/.test(name))
	.map(name => readFileSync(join(chunks, name), 'utf8')).join('\n');
if (process.env.WXT_NATIVE_RELEASE !== tag || !options.includes(tag)
	|| !Object.values(hashes).every(hash => options.includes(hash))) {
	throw new Error('Rebuild the extension with the matching release tag and native connector checksums.');
}

mkdirSync('dist', { recursive: true });
const archive = join('dist', `onion-email-extension-${tag}-${target}.zip`);
rmSync(archive, { force: true });
execFileSync('zip', ['-q', '-r', '-X', join('..', '..', archive), '.'], { cwd: bundleDir });
console.log(`Created ${archive}`);
