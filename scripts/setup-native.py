#!/usr/bin/env python3
"""Prepare the Onion Email native host, then register it for installed browsers."""

import argparse
import hashlib
import importlib.util
import io
import os
import platform
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path


def prepare_windows_host(root):
	source = root / 'native' / 'host.py'
	executable = root / 'native' / 'host.exe'
	if executable.exists() and executable.stat().st_mtime >= source.stat().st_mtime:
		return
	if importlib.util.find_spec('PyInstaller') is None:
		raise SystemExit(
			'Install PyInstaller explicitly to build a Windows host from source, or use a verified Windows release.'
		)
	work = root / '.wxt' / 'pyinstaller'
	work.mkdir(parents=True, exist_ok=True)
	dist = root / '.wxt' / 'native-dist'
	subprocess.run(
		[
			sys.executable,
			'-m',
			'PyInstaller',
			'--noconfirm',
			'--onefile',
			'--name',
			'host',
			'--distpath',
			str(dist),
			'--workpath',
			str(work / 'work'),
			'--specpath',
			str(work),
			str(source),
		],
		check=True,
		cwd=root,
	)
	shutil.copy2(dist / 'host.exe', executable)


def installed_host_directory(system):
	home = Path.home()
	if system == 'Windows':
		base = Path(os.environ.get('LOCALAPPDATA', home / 'AppData' / 'Local'))
		if not base.is_absolute():
			base = home / 'AppData' / 'Local'
		return base / 'OnionEmail' / 'NativeHost'
	if system == 'Darwin':
		return home / 'Library' / 'Application Support' / 'OnionEmail' / 'NativeHost'
	if system == 'Linux':
		base = Path(os.environ.get('XDG_DATA_HOME', home / '.local' / 'share'))
		if not base.is_absolute():
			base = home / '.local' / 'share'
		return base / 'onion-email-extension' / 'native-host'
	raise SystemExit(f'Unsupported operating system: {system}')


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'native'))
import discovery
import install


def package(source):
	# A Python zipapp keeps imports independent of the working directory and source checkout.
	interpreter = Path(sys.executable).absolute()
	if ' ' in str(interpreter):
		raise SystemExit('Use a Python interpreter whose path contains no spaces.')
	buf = io.BytesIO()
	buf.write(f'#!{interpreter} -I\n'.encode())
	with zipfile.ZipFile(buf, 'a', compression=zipfile.ZIP_DEFLATED) as archive:
		archive.write(source / 'host.py', '__main__.py')
		for stem in ('connector', 'discovery', 'engines', 'other_engines', 'pgp_packets'):
			module = source / (stem + '.py')
			if module.exists():
				archive.write(module, module.name)
	return buf.getvalue()


def install_host_files(root, system, tx=None):
	tx = tx or install.Installation()
	directory = installed_host_directory(system)
	if directory.is_symlink():
		raise ValueError('Unsafe native host directory.')
	directory.mkdir(parents=True, exist_ok=True, mode=0o700)
	source = root / 'native'
	if system != 'Windows':
		directory.chmod(0o700)
		host = directory / 'host.py'
		tx.write(host, package(source), 0o700)
		if (directory / 'pgp_backend.py').exists():
			tx.write(directory / 'pgp_backend.py')
	else:
		data = (source / 'host.exe').read_bytes()
		host = directory / ('host-' + hashlib.sha256(data).hexdigest()[:16] + '.exe')
		if not host.exists() or host.read_bytes() != data:
			tx.write(host, data, 0o700)
	notice = source / 'THIRD_PARTY_NOTICES.txt'
	if notice.is_file():
		tx.write(directory / notice.name, notice.read_bytes())
	name = 'onion-rpgp' + ('.exe' if system == 'Windows' else '')
	for path in (source / name, source / 'rpgp/target/release' / name):
		if path.is_file():
			tx.write(directory / name, path.read_bytes(), 0o700)
			break
	return host


def report(directory, browsers, system, extension_id):
	for b in browsers:
		path = install.manifest(b, system)
		host = Path(install.read(path).get('path', ''))
		status = (
			'manifest valid'
			if host.parent == directory and install.valid(b, system, host, extension_id)
			else 'missing or invalid manifest'
		)
		print(f'{b:20} {status}')
	print('Safari needs a separate integration. Tor Browser is left unchanged.')
	print('Open Settings in the extension to test browser communication.')


def main():
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument('--browser', default='auto', choices=['auto', 'all', *install.BROWSERS])
	parser.add_argument('--extension-id', default=install.CHROME_ID)
	parser.add_argument('--backend', choices=['auto', 'gnupg', 'gpg', 'sequoia', 'rnp', 'rpgp'])
	modes = parser.add_mutually_exclusive_group()
	for mode in ('doctor', 'dry-run', 'uninstall'):
		modes.add_argument('--' + mode, action='store_true')
	args = parser.parse_args()
	system = platform.system()
	directory = installed_host_directory(system)
	print('Onion Email Native Connector ·', system, platform.machine())
	browsers = (
		[args.browser]
		if args.browser not in ('all', 'auto')
		else list(install.BROWSERS)
		if args.browser == 'all' or args.uninstall
		else list(install.detected(system))
	)
	if args.uninstall:
		with install.Installation() as tx:
			install.uninstall(tx, directory, system, browsers)
		print('Removed selected registrations. Key databases and provider configuration retained.')
		return
	if not browsers:
		print('No supported desktop browser detected. Specify --browser to register a browser explicitly.')
		if not args.doctor and not args.dry_run:
			raise SystemExit(1)
	discovery.ROOT = directory
	config = discovery.local_config(directory)
	if args.backend:
		config['backend'] = 'gnupg' if args.backend == 'gpg' else args.backend
	if not (args.doctor or args.dry_run):
		if system == 'Windows':
			prepare_windows_host(ROOT)
		with install.Installation() as tx:
			host = install_host_files(ROOT, system, tx)
			if args.backend:
				tx.json(directory / 'providers.json', config)
			install.register(tx, host, system, browsers, args.extension_id)
			# Startup smoke test, deliberately no browser credentials or signing requests.
			subprocess.run([str(host)], input=b'', capture_output=True, check=True, timeout=30)
	elif args.dry_run:
		print('Dry run. Would register', ', '.join(browsers) or 'no browsers')
	report(directory, browsers, system, args.extension_id)
	providers, issues = discovery.discover(config)
	for p in providers:
		state = 'probe OK'
		if not args.dry_run:
			info = p.info()
			state = 'store readable' if info['available'] else info['error']
		print(
			p.name,
			p.version,
			state,
			','.join('v' + str(v) for v in p.versions),
			'PQ encryption',
			p.pq_enc,
			'PQ signatures',
			p.pq_sign,
		)
	for issue in issues:
		print(issue['name'], issue['reason'])
	if not providers:
		print('Install GnuPG or Sequoia sq 1.x, then refresh OpenPGP applications in Settings.')


if __name__ == '__main__':
	main()
