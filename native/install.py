#!/usr/bin/env python3
"""Per-user native messaging registration. No browser settings or extensions are changed."""

import argparse
import json
import os
import platform
import re
import shutil
import tempfile
from pathlib import Path

NAME = 'email.onion.gpg'
FIREFOX_ID = 'extension@onion.email'
CHROME_ID = 'pbjpjkbpnblpmknhjdejbphnkmfngnfg'
# macOS app bundle, macOS profile, Linux profile, Windows registry vendor, Windows executable
BROWSERS = {
	'chrome': (
		'Google Chrome',
		'Google/Chrome',
		'google-chrome',
		r'Google\Chrome',
		'Google/Chrome/Application/chrome.exe',
	),
	'chromium': ('Chromium', 'Chromium', 'chromium', 'Chromium', 'Chromium/Application/chrome.exe'),
	'brave': (
		'Brave Browser',
		'BraveSoftware/Brave-Browser',
		'BraveSoftware/Brave-Browser',
		r'BraveSoftware\Brave-Browser',
		'BraveSoftware/Brave-Browser/Application/brave.exe',
	),
	'edge': (
		'Microsoft Edge',
		'Microsoft Edge',
		'microsoft-edge',
		r'Microsoft\Edge',
		'Microsoft/Edge/Application/msedge.exe',
	),
	'vivaldi': ('Vivaldi', 'Vivaldi', 'vivaldi', 'Vivaldi', 'Vivaldi/Application/vivaldi.exe'),
	'opera': ('Opera', 'com.operasoftware.Opera', 'opera', 'Opera Software', 'Programs/Opera/opera.exe'),
	'firefox': ('Firefox', 'Firefox', '.mozilla/firefox', 'Mozilla', 'Mozilla Firefox/firefox.exe'),
	'firefox-esr': ('Firefox ESR', 'Firefox', '.mozilla/firefox', 'Mozilla', 'Mozilla Firefox ESR/firefox.exe'),
	'firefox-developer': (
		'Firefox Developer Edition',
		'Firefox',
		'.mozilla/firefox',
		'Mozilla',
		'Firefox Developer Edition/firefox.exe',
	),
	'firefox-nightly': (
		'Firefox Nightly',
		'Firefox',
		'.mozilla/firefox',
		'Mozilla',
		'Firefox Nightly/firefox.exe',
	),
	'librewolf': ('LibreWolf', 'LibreWolf', '.librewolf', 'Mozilla', 'LibreWolf/librewolf.exe'),
	'waterfox': ('Waterfox', 'Waterfox', '.waterfox', 'Mozilla', 'Waterfox/waterfox.exe'),
}
# Chrome for Testing has its own per-user manifest directory on macOS and Linux.
if platform.system() in ('Darwin', 'Linux'):
	BROWSERS['chrome-for-testing'] = (
		'Google Chrome for Testing', 'Google/ChromeForTesting', 'google-chrome-for-testing', '', '',
	)
CHROMIUM = {b for b, v in BROWSERS.items() if v[3] != 'Mozilla'}


def config_home():
	path = Path(os.environ.get('XDG_CONFIG_HOME', ''))
	return path if path.is_absolute() else Path.home() / '.config'


def detected(system):
	home = Path.home()
	for browser, (app, mac, linux, _, win) in BROWSERS.items():
		if system == 'Darwin':
			found = any(
				(folder / (app + '.app')).is_dir() for folder in (Path('/Applications'), home / 'Applications')
			)
			if not browser.startswith('firefox-'):
				found |= (home / 'Library/Application Support' / mac).is_dir()
		elif system == 'Linux':
			profile = (config_home() if browser in CHROMIUM else home) / linux
			extra = {
				'chrome': ['google-chrome-stable'],
				'chromium': ['chromium-browser'],
				'brave': ['brave-browser-stable'],
				'firefox-developer': ['firefox-developer-edition'],
				'edge': ['microsoft-edge-stable'],
				'vivaldi': ['vivaldi-stable'],
			}
			commands = [browser, linux.split('/')[-1].lower(), *extra.get(browser, [])]
			if browser.startswith('firefox-'):
				commands.remove('firefox')
			found = (not browser.startswith('firefox-') and profile.is_dir()) or any(
				(Path(d) / name).is_file()
				for name in commands
				for d in ('/usr/bin', '/usr/local/bin', '/snap/bin', home / '.local/bin')
			)
		else:
			found = bool(win) and any(
				(Path(os.environ[k]) / win).is_file()
				for k in ('ProgramFiles', 'ProgramFiles(x86)', 'LOCALAPPDATA')
				if os.environ.get(k)
			)
		if found:
			yield browser


def manifest_directory(browser, system):
	home = Path.home()
	if system == 'Darwin':
		return (
			home
			/ 'Library/Application Support'
			/ (BROWSERS[browser][1] if browser in CHROMIUM else 'Mozilla')
			/ 'NativeMessagingHosts'
		)
	if system == 'Linux':
		if browser not in CHROMIUM:
			return home / '.mozilla/native-messaging-hosts'
		return config_home() / BROWSERS[browser][2] / 'NativeMessagingHosts'
	if system == 'Windows':
		return (
			Path(os.environ.get('LOCALAPPDATA', home / 'AppData/Local'))
			/ 'OnionEmail/NativeMessagingHosts'
			/ (browser if browser in CHROMIUM else 'firefox')
		)
	raise SystemExit('Unsupported operating system.')


def manifest(browser, system):
	return manifest_directory(browser, system) / (NAME + '.json')


def read(path):
	if path.is_symlink():
		raise ValueError('Refusing to follow an installation file symlink.')
	return json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}


def atomic(path, data, mode):
	path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
	fd, stage = tempfile.mkstemp(dir=path.parent)
	try:
		with os.fdopen(fd, 'wb') as stream:
			stream.write(data)
		os.chmod(stage, mode)
		os.replace(stage, path)
	finally:
		Path(stage).unlink(missing_ok=True)


class Installation:
	"""Restore prior bytes and registry values if any installation or validation step fails."""

	def __init__(self):
		self.rollback = []
		self.staging = []

	def __enter__(self):
		return self

	def __exit__(self, kind, *_):
		try:
			if kind:
				for undo in reversed(self.rollback):
					undo()
		finally:
			for stage in self.staging:
				stage.cleanup()

	def runtime(self, directory, source=None):
		"""Swap the whole macOS runtime so stale libraries cannot survive an upgrade."""
		dest = directory / 'host-runtime'
		if dest.is_symlink() or (dest.exists() and not dest.is_dir()):
			raise ValueError('Unsafe runtime directory.')
		if source is None and not dest.exists():
			return
		stage = tempfile.TemporaryDirectory(dir=directory)
		self.staging.append(stage)
		old = Path(stage.name) / 'old'
		new = Path(stage.name) / 'new'
		if source is not None:
			shutil.copytree(source, new, symlinks=True)
		if dest.exists():
			dest.rename(old)
			self.rollback.append(lambda: old.rename(dest))
		if source is not None:
			new.rename(dest)
			self.rollback.append(lambda: dest.rename(new))

	def write(self, path, data=None, mode=0o600):
		if path.is_symlink():
			raise ValueError('Unsafe installation path.')
		if path.exists():
			old, permissions = path.read_bytes(), path.stat().st_mode & 0o777
			self.rollback.append(lambda: atomic(path, old, permissions))
		else:
			self.rollback.append(lambda: path.unlink(missing_ok=True))
		if data is None:
			path.unlink(missing_ok=True)
		else:
			atomic(path, data, mode)

	def json(self, path, data):
		self.write(path, (json.dumps(data, indent='\t') + '\n').encode())

	def register(self, browser, value):
		prev = registry(browser)
		if prev != value:
			self.rollback.append(lambda: registry(browser, prev))
			registry(browser, value)


def registry(browser, value=False):
	import winreg

	subkey = 'Software\\' + BROWSERS[browser][3] + '\\NativeMessagingHosts\\' + NAME
	if value is False:
		try:
			with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
				return winreg.QueryValueEx(key, '')[0]
		except FileNotFoundError:
			return None
	if value is None:
		winreg.DeleteKey(winreg.HKEY_CURRENT_USER, subkey)
	else:
		with winreg.CreateKey(winreg.HKEY_CURRENT_USER, subkey) as key:
			winreg.SetValueEx(key, '', 0, winreg.REG_SZ, value)


def valid(browser, system, host, extension_id):
	path = manifest(browser, system)
	data = read(path)
	if (
		not host.is_file()
		or data.get('name') != NAME
		or data.get('path') != str(host)
		or data.get('type') != 'stdio'
	):
		return False
	if system == 'Windows' and registry(browser) != str(path):
		return False
	callers = read(host.parent / 'auth.json').get('callers', {})
	if browser in CHROMIUM:
		origins = data.get('allowed_origins', [])
		return (
			'allowed_extensions' not in data
			and f'chrome-extension://{extension_id}/' in origins
			and all(re.fullmatch('chrome-extension://[a-p]{32}/', x) and x in callers for x in origins)
		)
	return (
		data.get('allowed_extensions') == [FIREFOX_ID]
		and 'allowed_origins' not in data
		and 'firefox:' + FIREFOX_ID in callers
	)


def register(tx, host, system, browsers, extension_id):
	if not host.is_absolute() or not host.is_file() or not re.fullmatch('[a-p]{32}', extension_id):
		raise ValueError('Expected an installed host and a valid Chromium extension ID.')
	auth = host.parent / 'auth.json'
	callers = read(auth).get('callers', {})
	slots = {}
	for browser in browsers:
		path = manifest(browser, system)
		data = {
			'name': NAME,
			'description': 'Onion Email local OpenPGP bridge',
			'path': str(host),
			'type': 'stdio',
		}
		if browser not in CHROMIUM:
			data['allowed_extensions'] = [FIREFOX_ID]
			caller = 'firefox:' + FIREFOX_ID
		else:
			caller = f'chrome-extension://{extension_id}/'
			old = read(path)
			previous = old.get('allowed_origins', []) if old.get('name') == NAME else []
			data['allowed_origins'] = sorted(
				{
					caller,
					*(
						x
						for x in previous
						if isinstance(x, str)
						and x in callers
						and re.fullmatch('chrome-extension://[a-p]{32}/', x)
					),
				}
			)
		slots[caller] = slots.get(caller, 0) + 1
		tx.json(path, data)
		if system == 'Windows':
			tx.register(browser, str(path))
	for caller, count in slots.items():
		callers.setdefault(caller, {})['pending'] = True if count == 1 else count
	tx.json(auth, {'callers': callers})
	for browser in browsers:
		if not valid(browser, system, host, extension_id):
			raise ValueError('Invalid native manifest for ' + browser)


def uninstall(tx, directory, system, browsers):
	for browser in browsers:
		path = manifest(browser, system)
		doc = read(path)
		if doc.get('name') == NAME and Path(doc.get('path', '')).parent == directory:
			if system == 'Windows' and registry(browser) == str(path):
				tx.register(browser, None)
			tx.write(path)
	if not any(Path(read(manifest(b, system)).get('path', '')).parent == directory for b in BROWSERS):
		if system == 'Darwin':
			tx.runtime(directory)
		for path in [
			directory / 'host.py',
			directory / 'host',
			directory / 'auth.json',
			directory / 'THIRD_PARTY_NOTICES.txt',
			directory / 'onion-rpgp',
			directory / 'onion-rpgp.exe',
			*directory.glob('host-*.exe'),
		]:
			if path.is_file():
				tx.write(path)


if __name__ == '__main__':
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument('--browser', required=True, choices=BROWSERS)
	parser.add_argument('--extension-id', default=CHROME_ID)
	parser.add_argument('--host-path', type=Path)
	args = parser.parse_args()
	system = platform.system()
	host = args.host_path or Path(__file__).resolve().with_name(
		'host.exe' if system == 'Windows' else 'host.py'
	)
	with Installation() as tx:
		register(tx, host, system, [args.browser], args.extension_id)
	print('Native manifest validated. Open Onion Email Settings to test the connection.')
