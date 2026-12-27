#!/usr/bin/env python3
"""Install an authenticated platform release from a trusted checkout or attested bootstrap."""

import hashlib
import platform
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO = 'OnionOnline/extension'
WORKFLOW = REPO + '/.github/workflows/native-release.yml'
MODULES = ('host', 'connector', 'discovery', 'engines', 'other_engines', 'pgp_packets', 'install')


def target():
	system = platform.system().lower()
	machine = platform.machine().lower()
	arch = {'arm64': 'arm64', 'aarch64': 'arm64', 'amd64': 'x64', 'x86_64': 'x64'}.get(machine)
	if system not in ('darwin', 'linux', 'windows') or not arch:
		raise SystemExit('Unsupported native release architecture.')
	return system + '-' + arch


def files(system):
	result = [
		'scripts/setup-native.py',
		'native/THIRD_PARTY_NOTICES.txt',
		*['native/' + stem + '.py' for stem in MODULES],
	]
	return result + (
		['native/host.exe', 'native/onion-rpgp.exe'] if system == 'windows' else ['native/onion-rpgp']
	)


def unpack(archive, manifest, stage):
	digest = hashlib.sha256(archive.read_bytes()).hexdigest()
	if manifest.read_text(encoding='ascii').strip() != digest + '  ' + archive.name:
		raise ValueError('Native archive checksum mismatch.')
	expected = files(platform.system().lower())
	with zipfile.ZipFile(archive) as source:
		if (
			sorted(source.namelist()) != sorted(expected)
			or sum(i.file_size for i in source.infolist()) > 128 * 1024 * 1024
		):
			raise ValueError('Unexpected native archive contents.')
		for name in expected:
			dest = stage / name
			dest.parent.mkdir(parents=True, exist_ok=True)
			dest.write_bytes(source.read(name))


def main(tag, *args):
	if not re.fullmatch(r'v?[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?', tag):
		raise SystemExit('Specify an exact version tag, e.g. v1.2.3.')
	with tempfile.TemporaryDirectory(prefix='onion-verified-') as tmp:
		stage = Path(tmp)
		archive = stage / ('onion-native-' + target() + '.zip')
		manifest = archive.with_suffix('.sha256')
		subprocess.run(
			[
				'gh',
				'release',
				'download',
				tag,
				'--repo',
				REPO,
				'--dir',
				tmp,
				'--pattern',
				manifest.name,
				'--pattern',
				archive.name,
			],
			check=True,
		)
		subprocess.run(
			[
				'gh',
				'attestation',
				'verify',
				manifest,
				'--repo',
				REPO,
				'--signer-workflow',
				WORKFLOW,
				'--source-ref',
				'refs/tags/' + tag,
				'--deny-self-hosted-runners',
			],
			check=True,
		)
		unpack(archive, manifest, stage)
		subprocess.run([sys.executable, '-I', stage / 'scripts/setup-native.py', *args], check=True)


if __name__ == '__main__':
	if len(sys.argv) < 2:
		raise SystemExit('Specify a release tag.')
	main(*sys.argv[1:])
