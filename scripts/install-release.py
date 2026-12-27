#!/usr/bin/env python3
"""Optional attestation verification from a trusted checkout."""

import hashlib
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = 'OnionOnline/extension'
WORKFLOW = REPO + '/.github/workflows/native-release.yml'


def target():
	system = platform.system().lower()
	machine = platform.machine().lower()
	arch = {'arm64': 'arm64', 'aarch64': 'arm64', 'amd64': 'x64', 'x86_64': 'x64'}.get(machine)
	if system not in ('darwin', 'linux', 'windows') or not arch:
		raise SystemExit('Unsupported native release architecture.')
	return system + '-' + arch


def unpack(archive, manifest, stage):
	digest = hashlib.sha256(archive.read_bytes()).hexdigest()
	if manifest.read_text(encoding='ascii').strip() != digest + '  ' + archive.name:
		raise ValueError('Native archive checksum mismatch.')
	system = platform.system()
	suffix = '.exe' if system == 'Windows' else ''
	expected = {'host' + suffix, 'onion-rpgp' + suffix, 'THIRD_PARTY_NOTICES.txt'}
	seen = set()
	total = 0
	with tarfile.open(archive, 'r:gz') as source:
		for member in source:
			name = member.name
			parts = name.split('/')
			runtime = system == 'Darwin' and parts[0] == 'host-runtime'
			total += member.size
			if (
				not (name in expected or runtime)
				or not (member.isfile() or (runtime and member.isdir()))
				or any(part in ('', '.', '..') for part in parts)
				or '\\' in name or ':' in name or name in seen or total > 192 * 1024 * 1024
			):
				raise ValueError('Unexpected native archive contents.')
			seen.add(name)
			if member.isfile():
				dest = stage / name
				dest.parent.mkdir(parents=True, exist_ok=True)
				with source.extractfile(member) as stream:
					dest.write_bytes(stream.read())
				dest.chmod(0o700 if member.mode & 0o111 else 0o600)
	if not expected.issubset(seen) or (system == 'Darwin' and not (stage / 'host-runtime').is_dir()):
		raise ValueError('Incomplete native archive contents.')
	return stage / ('host' + suffix)


def main(tag, *args):
	if not re.fullmatch(r'v?[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?', tag):
		raise SystemExit('Specify an exact version tag, e.g. v1.2.3.')
	with tempfile.TemporaryDirectory(prefix='onion-verified-') as tmp:
		stage = Path(tmp)
		name = 'onion-native-' + target()
		archive = stage / (name + '.tar.gz')
		manifest = stage / (name + '.sha256')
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
		host = unpack(archive, manifest, stage)
		subprocess.run([host, '--register', *args], check=True)


if __name__ == '__main__':
	if len(sys.argv) < 2:
		raise SystemExit('Specify a release tag.')
	main(*sys.argv[1:])
