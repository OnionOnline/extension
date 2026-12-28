"""Run the copied scripts, then exercise the installed native messaging protocol."""

import importlib.util
import json
import os
import platform
import secrets
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path.cwd()
sys.path.insert(0, str(root / 'native'))
import install

spec = importlib.util.spec_from_file_location('release', root / 'scripts/install-release.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


def run_script(system, browser):
	platform_id = {'Windows': 'windows', 'Darwin': 'macos', 'Linux': 'linux'}[system]
	script = subprocess.check_output([
		'node', '--input-type=module', '-e',
		"import { nativeSetupCommand } from './lib/native-setup.ts'; "
		"console.log(nativeSetupCommand(...process.argv.slice(1)));",
		platform_id, browser, install.CHROME_ID,
	], text=True, timeout=30)
	shell = ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command'] if system == 'Windows' else [
		'/bin/zsh' if system == 'Darwin' else '/bin/sh', '-c',
	]
	env = os.environ.copy()
	if system == 'Windows':
		# Let Windows PowerShell locate its own modules when CI starts Python from pwsh.
		env.pop('PSMODULEPATH', None)
	subprocess.run([*shell, script], cwd=root, env=env, check=True, timeout=90)


def pair_and_ping(host, caller):
	token = secrets.token_hex(32)
	for action in ('register', 'ping'):
		request = json.dumps({'action': action, 'authToken': token, 'protocolVersion': 2}).encode()
		frame = subprocess.run(
			[host, *caller], input=struct.pack('<I', len(request)) + request,
			stdout=subprocess.PIPE, check=True, timeout=30,
		).stdout
		assert len(frame) == struct.unpack('<I', frame[:4])[0] + 4
		result = json.loads(frame[4:])
		assert result['ok'] and result['data']['version'] == 2, result


def test_connector():
	system = platform.system()
	suffix = '.exe' if system == 'Windows' else ''
	archive = root / 'dist' / ('onion-native-' + release.target())
	if system == 'Windows' and any(install.registry(b) for b in ('chrome', 'firefox')):
		raise SystemExit('Run connector tests under a disposable Windows account without registrations.')
	with tempfile.TemporaryDirectory(prefix='onion test ') as folder:
		home = Path(folder)
		os.environ.update(
			HOME=folder, USERPROFILE=folder, LOCALAPPDATA=folder, CFFIXED_USER_HOME=folder,
			XDG_CONFIG_HOME=folder, XDG_DATA_HOME=folder, GNUPGHOME=str(home / 'gnupg'),
		)
		(home / 'gnupg').mkdir(mode=0o700)
		unpacked = release.unpack(archive.with_suffix('.tar.gz'), archive.with_suffix('.sha256'), home / 'test')
		try:
			for browser in ('chrome', 'firefox'):
				run_script(system, browser)
				manifest = install.manifest(browser, system)
				host = Path(install.read(manifest)['path'])
				assert host.is_relative_to(home) and install.valid(browser, system, host, install.CHROME_ID)
				helper = host.parent / ('onion-rpgp' + suffix)
				built = root / 'native/rpgp/target/release' / helper.name
				assert helper.read_bytes() == built.read_bytes(), 'Installed rPGP helper differs from the tested build'
				assert (host.parent / 'THIRD_PARTY_NOTICES.txt').stat().st_size
				caller = [f'chrome-extension://{install.CHROME_ID}/'] if browser == 'chrome' else [
					str(manifest), install.FIREFOX_ID,
				]
				pair_and_ping(host, caller)
		finally:
			subprocess.run([unpacked, '--register', '--uninstall'], check=True, timeout=30, cwd=folder)
		assert not host.exists()
		assert not (host.parent / 'host-runtime').exists()
		for browser in ('chrome', 'firefox'):
			assert not install.manifest(browser, system).exists()
			if system == 'Windows':
				assert install.registry(browser) is None


if __name__ == '__main__':
	test_connector()
