#!/usr/bin/env python3
"""Register the Onion Email OpenPGP native host for one browser profile family."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import sys

NAME = 'email.onion.gpg'
FIREFOX_ID = 'extension@onion.email'
AUTH_FILE = 'auth.json'


def prepare_authorization(host, browser, extension_id):
	caller = f'firefox:{FIREFOX_ID}' if browser == 'firefox' else f'chrome-extension://{extension_id}/'
	path = host.parent / AUTH_FILE
	try:
		state = json.loads(path.read_text()) if path.exists() else {}
	except (OSError, json.JSONDecodeError):
		state = {}
	callers = state.get('callers') if isinstance(state, dict) else None
	if not isinstance(callers, dict):
		callers = {}
	callers[caller] = {'pending': True}
	staged = path.with_name(f'.{AUTH_FILE}.{os.getpid()}.tmp')
	with os.fdopen(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as file:
		json.dump({'callers': callers}, file)
	os.replace(staged, path)
	if sys.platform != 'win32':
		path.chmod(0o600)


def manifest_directory(browser, system):
	home = Path.home()
	if system == 'Darwin':
		base = home / 'Library' / 'Application Support'
		return {
			'chrome': base / 'Google' / 'Chrome' / 'NativeMessagingHosts',
			'chromium': base / 'Chromium' / 'NativeMessagingHosts',
			'edge': base / 'Microsoft Edge' / 'NativeMessagingHosts',
			'firefox': base / 'Mozilla' / 'NativeMessagingHosts',
		}[browser]
	if system == 'Linux':
		base = Path(os.environ.get('XDG_CONFIG_HOME', home / '.config'))
		return {
			'chrome': base / 'google-chrome' / 'NativeMessagingHosts',
			'chromium': base / 'chromium' / 'NativeMessagingHosts',
			'edge': base / 'microsoft-edge' / 'NativeMessagingHosts',
			'firefox': home / '.mozilla' / 'native-messaging-hosts',
		}[browser]
	if system == 'Windows':
		return home / 'AppData' / 'Local' / 'OnionEmail' / 'NativeMessagingHosts' / browser
	raise SystemExit(f'Unsupported operating system: {system}')


def main():
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument('--browser', required=True, choices=['chrome', 'chromium', 'edge', 'firefox'])
	parser.add_argument('--extension-id', help='Chromium extension ID from the extensions page')
	parser.add_argument('--host-path', type=Path, help='Installed native host path')
	args = parser.parse_args()
	system = platform.system()
	if args.browser != 'firefox' and (not args.extension_id or not args.extension_id.isalnum()):
		parser.error('--extension-id is required for Chromium browsers')
	root = Path(__file__).resolve().parent
	host = args.host_path or root / ('host.exe' if system == 'Windows' else 'host.py')
	if not host.is_absolute():
		parser.error('--host-path must be absolute')
	if not host.is_file():
		raise SystemExit(f'{host} is missing. On Windows, build host.exe as described in README.md.')
	manifest = {
		'name': NAME,
		'description': 'Onion Email local OpenPGP bridge',
		'path': str(host),
		'type': 'stdio',
	}
	if args.browser == 'firefox':
		manifest['allowed_extensions'] = [FIREFOX_ID]
	else:
		manifest['allowed_origins'] = [f'chrome-extension://{args.extension_id}/']
	directory = manifest_directory(args.browser, system)
	directory.mkdir(parents=True, exist_ok=True)
	path = directory / f'{NAME}.json'
	if args.browser != 'firefox' and path.exists():
		try:
			previous = json.loads(path.read_text())
			origins = previous.get('allowed_origins', []) if previous.get('name') == NAME else []
			manifest['allowed_origins'] = sorted(set(manifest['allowed_origins'] + [origin for origin in origins
				if isinstance(origin, str) and re.fullmatch(r'chrome-extension://[a-p]{32}/', origin)]))
		except (OSError, json.JSONDecodeError):
			pass
	path.write_text(json.dumps(manifest, indent=2) + '\n')
	if system == 'Windows':
		import winreg
		registry_path = {
			'chrome': r'Software\Google\Chrome\NativeMessagingHosts',
			'chromium': r'Software\Chromium\NativeMessagingHosts',
			'edge': r'Software\Microsoft\Edge\NativeMessagingHosts',
			'firefox': r'Software\Mozilla\NativeMessagingHosts',
		}[args.browser]
		with winreg.CreateKey(winreg.HKEY_CURRENT_USER, registry_path + '\\' + NAME) as key:
			winreg.SetValueEx(key, '', 0, winreg.REG_SZ, str(path))
	prepare_authorization(host, args.browser, args.extension_id)
	print(f'Installed {path}')
	print('Restart the browser, then open Onion Email Settings.')


if __name__ == '__main__':
	main()
