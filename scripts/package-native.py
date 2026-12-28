#!/usr/bin/env python3
"""Package the native messaging host and its runtime files for the copied shell script."""

import hashlib
import json
import platform
import subprocess
import sys
import sysconfig
import tarfile
from importlib.metadata import distribution
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

root = Path(__file__).resolve().parents[1]
spec = spec_from_file_location('release', root / 'scripts/install-release.py')
release = module_from_spec(spec)
spec.loader.exec_module(release)


def notices():
	yield 'Python ' + platform.python_version()
	for path in (
		Path(sysconfig.get_path('stdlib')) / 'LICENSE.txt',
		Path(sys.base_prefix) / 'LICENSE.txt',
		Path('/usr/share/doc/python' + sysconfig.get_python_version() + '/copyright'),
	):
		if path.is_file():
			yield path.read_text(encoding='utf-8')
			break
	else:
		raise ValueError('Missing Python license')
	installer = distribution('pyinstaller')
	yield 'PyInstaller ' + installer.version
	yield next(p for p in installer.files if p.name == 'COPYING.txt').read_text(encoding='utf-8')
	rust = subprocess.check_output(['rustc', '-vV'], text=True)
	host = next(line.split()[1] for line in rust.splitlines() if line.startswith('host:'))
	crates = json.loads(
		subprocess.check_output(
			['cargo', 'metadata', '--locked', '--format-version', '1', '--filter-platform', host],
			cwd=root / 'native/rpgp',
		)
	)
	objc2 = []
	for package in crates['packages']:
		if not package['source']:
			continue
		# These crates reference the workspace MIT license but ship without its text.
		if package['repository'] == 'https://github.com/madsmtm/objc2' and 'MIT' in package['license'].split(' OR '):
			objc2.append(package['name'] + ' ' + package['version'])
			continue
		yield package['name'] + ' ' + package['version'] + ' · ' + str(package['license'])
		directory = Path(package['manifest_path']).parent
		root_licenses = [path for path in directory.iterdir() if path.name.upper().startswith('LICENSE')]
		licenses = [
			file
			for file in sorted([*root_licenses, *directory.glob('LICENSES/*')])
			if file.is_file()
		]
		if not licenses:
			raise ValueError('Missing third-party license for ' + package['name'])
		for file in licenses:
			yield file.read_text(encoding='utf-8', errors='replace')
	if objc2:
		yield ', '.join(objc2) + ' · MIT'
		yield (root / 'native/rpgp/objc2-LICENSE.txt').read_text(encoding='utf-8')


def build_host():
	# On macOS, install the runtime alongside the host. A browser-launched process
	# cannot reliably load a dylib that it has just extracted into a temporary folder.
	mode = ['--onedir', '--contents-directory', 'host-runtime'] if system == 'Darwin' else ['--onefile']
	subprocess.run([
		sys.executable, '-m', 'PyInstaller', '--noconfirm', '--noupx', *mode,
		'--paths', str(root / 'native'), '--name', 'host', '--distpath', str(work / 'launcher'),
		'--specpath', str(work), '--workpath', str(work / 'build'), str(root / 'native/host.py'),
	], cwd=root, check=True)


system = platform.system()
suffix = '.exe' if system == 'Windows' else ''
dist = root / 'dist'
dist.mkdir(exist_ok=True)
work = root / '.wxt/native-package'
work.mkdir(parents=True, exist_ok=True)
helper = root / 'native/rpgp/target/release' / ('onion-rpgp' + suffix)
notice = work / 'THIRD_PARTY_NOTICES.txt'
notice.write_text('\n\n'.join(notices()), encoding='utf-8')
build_host()
launcher = work / 'launcher'
if system == 'Darwin':
	launcher /= 'host'

name = 'onion-native-' + release.target()
archive = dist / (name + '.tar.gz')
with tarfile.open(archive, 'w:gz', dereference=True) as out:
	out.add(launcher / ('host' + suffix), arcname='host' + suffix)
	out.add(helper, arcname=helper.name)
	out.add(notice, arcname=notice.name)
	if system == 'Darwin':
		out.add(launcher / 'host-runtime', arcname='host-runtime')
(dist / (name + '.sha256')).write_bytes(
	(hashlib.sha256(archive.read_bytes()).hexdigest() + '  ' + archive.name + '\n').encode()
)
