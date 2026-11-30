#!/usr/bin/env python3
"""Prepare the Onion Email native host, then register it for one browser."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys


def prepare_windows_host(root):
	source = root / 'native' / 'host.py'
	executable = root / 'native' / 'host.exe'
	if executable.exists() and executable.stat().st_mtime >= source.stat().st_mtime:
		return
	if importlib.util.find_spec('PyInstaller') is None:
		pip_command = [sys.executable, '-m', 'pip', 'install']
		if sys.prefix == sys.base_prefix:
			pip_command.append('--user')
		subprocess.run([*pip_command, 'pyinstaller'], check=True)
	work = root / '.wxt' / 'pyinstaller'
	work.mkdir(parents=True, exist_ok=True)
	dist = root / '.wxt' / 'native-dist'
	subprocess.run([
		sys.executable, '-m', 'PyInstaller', '--noconfirm', '--onefile', '--name', 'host',
		'--distpath', str(dist), '--workpath', str(work / 'work'), '--specpath', str(work), str(source),
	], check=True, cwd=root)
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


def install_host_files(root, system):
	directory = installed_host_directory(system)
	directory.mkdir(parents=True, exist_ok=True, mode=0o700)
	if system != 'Windows':
		directory.chmod(0o700)
		name = 'host.py'
		staged = directory / f'.{name}.{os.getpid()}.tmp'
		shutil.copyfile(root / 'native' / name, staged)
		staged.chmod(0o700)
		os.replace(staged, directory / name)
		(directory / 'pgp_backend.py').unlink(missing_ok=True)
		return directory / 'host.py'
	source = root / 'native' / 'host.exe'
	digest = hashlib.sha256(source.read_bytes()).hexdigest()[:16]
	destination = directory / f'host-{digest}.exe'
	if not destination.exists():
		shutil.copy2(source, destination)
	for old in directory.glob('host-*.exe'):
		if old != destination:
			try:
				old.unlink()
			except OSError:
				pass
	return destination


def main():
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument('--browser', required=True, choices=['chrome', 'chromium', 'edge', 'firefox'])
	parser.add_argument('--extension-id')
	args = parser.parse_args()
	root = Path(__file__).resolve().parents[1]
	system = platform.system()
	if system == 'Windows':
		prepare_windows_host(root)
	host = install_host_files(root, system)
	command = [sys.executable, str(root / 'native' / 'install.py'), '--browser', args.browser,
		'--host-path', str(host)]
	if args.extension_id:
		command.extend(['--extension-id', args.extension_id])
	subprocess.run(command, check=True, cwd=root)


if __name__ == '__main__':
	main()
