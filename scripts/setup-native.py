#!/usr/bin/env python3
"""Prepare the Onion Email native host, then register it for installed browsers."""

import importlib.util
import io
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


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'native'))
import registration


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


def build_host(system, directory, tx):
	if system == 'Windows':
		prepare_windows_host(ROOT)
	return registration.install_host_files(ROOT / 'native', system, directory, tx, package)


if __name__ == '__main__':
	registration.main(sys.argv[1:], build_host)
