#!/usr/bin/env python3
"""Create one native connector archive and the checksum manifest signed by CI."""

import hashlib
import json
import platform
import subprocess
import zipfile
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

root = Path(__file__).resolve().parents[1]
spec = spec_from_file_location('release', root / 'scripts/install-release.py')
release = module_from_spec(spec)
spec.loader.exec_module(release)


def notices():
	rust = subprocess.check_output(['rustc', '-vV'], text=True)
	host = next(line.split()[1] for line in rust.splitlines() if line.startswith('host:'))
	crates = json.loads(
		subprocess.check_output(
			['cargo', 'metadata', '--locked', '--format-version', '1', '--filter-platform', host],
			cwd=root / 'native/rpgp',
		)
	)
	for package in crates['packages']:
		if not package['source']:
			continue
		yield package['name'] + ' ' + package['version'] + ' · ' + str(package['license'])
		directory = Path(package['manifest_path']).parent
		licenses = [
			file
			for file in sorted([*directory.glob('LICENSE*'), *directory.glob('LICENSES/*')])
			if file.is_file()
		]
		if not licenses:
			raise ValueError('Missing third-party license for ' + package['name'])
		for file in licenses:
			yield file.read_text(encoding='utf-8', errors='replace')


archive = root / 'dist' / ('onion-native-' + release.target() + '.zip')
archive.parent.mkdir(exist_ok=True)
with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as out:
	for name in release.files(platform.system().lower()):
		path = root / name
		if path.name == 'THIRD_PARTY_NOTICES.txt':
			out.writestr(name, '\n\n'.join(notices()))
			continue
		if path.name.startswith('onion-rpgp'):
			path = root / 'native/rpgp/target/release' / path.name
		out.write(path, name)
archive.with_suffix('.sha256').write_bytes(
	(hashlib.sha256(archive.read_bytes()).hexdigest() + '  ' + archive.name + '\n').encode()
)
