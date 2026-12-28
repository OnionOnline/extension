"""Discover trusted installations, separate key databases from programs and GUIs."""

import hashlib
import json
import os
import platform
import stat
import sys
from pathlib import Path
from urllib.parse import unquote

from engines import GnuPG, run
from other_engines import RNP, RPGP, Sequoia
from pgp_packets import Error, require

SYSTEM = platform.system()
WINDOWS = SYSTEM == 'Windows'
SUFFIX = '.exe' if WINDOWS else ''
ROOT = Path(sys.executable if getattr(sys, 'frozen', False) else sys.argv[0]).resolve().parent
NAMES = {'gpg': GnuPG, 'gpg2': GnuPG, 'sq': Sequoia, 'rnp': RNP, 'onion-rpgp': RPGP}


def safe_location(file, executable=True):
	"""Require an absolute file in a non-public directory. Also check symlink destinations."""
	try:
		if not file.is_absolute() or not file.is_file() or (executable and not os.access(file, os.X_OK)):
			return False
		resolved = file.resolve(strict=True)
		if WINDOWS:
			return not str(resolved).startswith('\\\\') and resolved.suffix.lower() in ('.exe', '.json')
		for entry in [resolved, *resolved.parents]:
			info = entry.stat()
			if info.st_uid not in (0, os.geteuid()) or info.st_mode & stat.S_IWOTH:
				# Private per-user test/build folders under a sticky system temp directory.
				if entry != resolved and info.st_uid == 0 and info.st_mode & stat.S_ISVTX:
					continue
				return False
			if info.st_mode & stat.S_IWGRP:
				if SYSTEM == 'Darwin' and info.st_gid in (0, 80) and entry.is_dir():
					continue
				if info.st_gid != 0:
					return False
		return True
	except (OSError, RuntimeError):
		return False


def windows_dirs():
	import winreg

	for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
		for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
			for name in ('GnuPG', 'GNU\\GnuPG', 'Gpg4win', 'Sequoia', 'RNP', 'GpgFrontend'):
				try:
					with winreg.OpenKey(hive, 'Software\\' + name, 0, winreg.KEY_READ | view) as key:
						folder = Path(winreg.QueryValueEx(key, 'Install Directory')[0])
						if folder.is_absolute():
							yield folder
							yield folder / 'bin'
				except (OSError, TypeError):
					continue
	for var in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'LOCALAPPDATA'):
		base = Path(os.environ.get(var, ''))
		if base.is_absolute():
			for product in ('GnuPG', 'Gpg4win', 'RNP', 'Sequoia', 'GpgFrontend', 'Gpg4win/GnuPG'):
				for directory in (base / product, base / 'Programs' / product):
					yield directory / 'bin'
					yield directory
	yield Path.home() / 'scoop' / 'shims'


def default_dirs():
	if WINDOWS:
		yield from windows_dirs()
	else:
		for d in (
			'/opt/homebrew/bin',
			'/usr/local/bin',
			'/usr/bin',
			'/bin',
			'/opt/local/bin',
			'/usr/local/MacGPG2/bin',
			'/home/linuxbrew/.linuxbrew/bin',
			'/snap/bin',
			'/var/lib/flatpak/exports/bin',
		):
			yield Path(d)
		for d in ('.local/bin', '.linuxbrew/bin', '.local/share/flatpak/exports/bin', '.cargo/bin'):
			yield Path.home() / d
		if SYSTEM == 'Darwin':
			for base in (Path('/Applications'), Path.home() / 'Applications'):
				for app in ('GpgFrontend', 'GPG Keychain', 'GPG Suite', 'GnuPG', 'Sequoia', 'RNP'):
					for sub in ('MacOS', 'Resources/bin', 'Frameworks/bin'):
						yield base / (app + '.app') / 'Contents' / sub


def local_config(root=ROOT):
	config = root / 'providers.json'
	if not config.exists():
		return {}
	require(
		safe_location(config, False) and config.stat().st_size <= 32768, 'Unsafe local provider configuration.'
	)
	data = json.loads(config.read_text())
	require(
		isinstance(data, dict)
		and isinstance(data.get('providers', []), list)
		and len(data.get('providers', [])) <= 32
	)
	return data


def candidates(config):
	# A path outside the installation roots must be named by the local administrator.
	# The native protocol deliberately has no path or command override.
	dirs = list(dict.fromkeys(default_dirs()))
	approved = set(dirs)
	path_dirs = [Path(p) for p in os.get_exec_path() if Path(p) in approved]
	for directory in dict.fromkeys([*path_dirs, *dirs]):
		if not directory.is_absolute() or directory == Path.cwd():
			continue
		for name in ('gpg', 'gpg2', 'sq', 'rnp'):
			file = directory / (name + SUFFIX)
			if not file.is_file():
				continue
			if WINDOWS and not any(root in file.resolve().parents for root in (d.resolve() for d in dirs)):
				continue
			if not WINDOWS and not any(
				file.resolve().is_relative_to(root)
				for root in [
					Path('/usr'),
					Path('/opt'),
					Path('/Applications'),
					Path('/home/linuxbrew'),
					Path('/snap'),
					Path('/var/lib/flatpak'),
					Path.home() / '.cargo',
					Path.home() / '.local',
					Path.home() / 'Applications',
					Path.home() / '.linuxbrew',
				]
			):
				continue
			yield file, None
	helper = ROOT / ('onion-rpgp' + SUFFIX)
	if helper.is_file():
		yield helper, None
	for spec in config.get('providers', []):
		require(isinstance(spec, dict) and isinstance(spec.get('executable'), str))
		home = spec.get('home')
		require(home is None or isinstance(home, str) and Path(home).is_absolute())
		yield Path(spec['executable']), Path(home) if home else None


def frontend_homes():
	bases = [Path.home() / 'Library/Application Support', Path.home() / '.local/share', Path.home() / '.config']
	if WINDOWS:
		bases += [Path(os.environ.get(d, '')) for d in ('APPDATA', 'LOCALAPPDATA') if os.environ.get(d)]
	for root in [base / d for base in bases for d in ('BKTUS/GpgFrontend', 'GpgFrontend')]:
		if not root.is_dir():
			continue
		for profile in [root, *list((root / 'profiles').glob('*'))[:24]]:
			for folder in [profile / 'gnupg', profile / 'gnupg_db', *list((profile / 'dbs').glob('*'))[:24]]:
				if (
					not folder.is_symlink()
					and (folder / 'pubring.kbx').exists()
					and not (folder / 'gf_keydb.sqlite').exists()
				):
					yield folder


def identifier(*parts):
	return hashlib.sha256(json.dumps([str(p) for p in parts]).encode()).hexdigest()[:16]


def binary_info(file):
	s = file.stat()
	return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)


def gnupg_home(file):
	if os.environ.get('GNUPGHOME'):
		return Path(os.environ['GNUPGHOME'])
	conf = file.with_name('gpgconf' + SUFFIX)
	if safe_location(conf):
		try:
			found = Path(unquote(run([conf, '--list-dirs', 'homedir'], timeout=4)[0].decode().strip()))
			if found.is_absolute():
				return found
		except (Error, UnicodeError):
			pass
	return Path(os.environ.get('APPDATA', str(Path.home()))) / 'gnupg' if WINDOWS else Path.home() / '.gnupg'


def discover(config=None):
	config = local_config() if config is None else config
	providers, issues, seen = [], [], set()
	front = list(frontend_homes())
	frontend = bool(
		front
		or any(
			(base / 'GpgFrontend.app').exists()
			for base in (Path('/Applications'), Path.home() / 'Applications')
		)
	)
	for file, home in candidates(config):
		base = file.stem.lower()
		if base not in NAMES or not safe_location(file):
			issues.append(
				{'name': base, 'available': False, 'reason': 'Untrusted path or unsupported application'}
			)
			continue
		file = file.resolve()
		family = NAMES[base]
		if family is GnuPG and home is None:
			home = gnupg_home(file)
		if family is RNP:
			home = home or Path.home() / '.rnp'
		if family is RPGP:
			home = Path.home() / '.onion-email' / 'rpgp'
		label = {GnuPG: 'GnuPG', Sequoia: 'Sequoia sq', RNP: 'RNP', RPGP: 'Onion Email rPGP'}[family]
		if family is GnuPG:
			if 'macgpg' in str(file).lower():
				label = 'MacGPG / GPG Suite'
			elif WINDOWS and (
				'gpg4win' in str(file).lower() or (file.parent.parent.parent / 'Gpg4win').is_dir()
			):
				label = 'Gpg4win / GnuPG'
		homes = [home, *front] if family is GnuPG else [home]
		for store in homes:
			if store and not store.is_absolute():
				continue
			store = store.resolve() if store else None
			try:
				dedup = (binary_info(file)[:2], store)
				if dedup in seen:
					continue
				seen.add(dedup)
				p = family(file, store, label + (' · GpgFrontend' if store in front else ''))
				if family is RNP:
					p.keys_path = file.with_name('rnpkeys' + SUFFIX)
					require(safe_location(p.keys_path), 'Missing rnpkeys.')
				p.probe()
				if family is GnuPG:
					conf = file.with_name('gpgconf' + SUFFIX)
					if safe_location(conf):
						try:
							prefix = [conf, '--homedir', store] if store else [conf]
							for tool in ('gpg', 'gpg-agent'):
								output = run([*prefix, '--list-options', tool], timeout=4)[0].decode(
									'utf-8', 'replace'
								)
								for line in output.splitlines():
									if line.startswith('default-key:'):
										p.default = line.split(':')[-1].strip('"').upper()
									if line.startswith('pinentry-program:') and line.split(':')[-1]:
										p.details['pinentry'] = 'Configured'
							p.details['agent'] = 'Configuration readable'
						except Error:
							pass
				p.database = p.engine + '-' + identifier(p.engine, p.home)
				p.id = p.engine + '-' + identifier(file, p.database)
				p.stamp = binary_info(file)
				p.database_stamp = database_stamp(p)
				providers.append(p)
			except (Error, OSError, ValueError, IndexError):
				issues.append(
					{'name': label, 'available': False, 'reason': 'Unsupported version or runtime check failed'}
				)
	frontend = frontend or any(
		(d / ('gpgfrontend' + SUFFIX)).is_file() or (d / ('GpgFrontend' + SUFFIX)).is_file()
		for d in default_dirs()
	)
	if frontend:
		issues.append(
			{
				'name': 'GpgFrontend / rPGP',
				'available': False,
				'reason': 'GpgFrontend manages its own rPGP database. Import an exported key to use a separate copy in Onion Email.',
			}
		)
		for p in providers:
			if p.engine == 'gnupg':
				p.details['applications'] = ['GpgFrontend (shared GnuPG keyring)']
	return providers, issues


def database_stamp(p):
	if not p.home:
		return ()
	entries = [p.home]
	if p.engine == 'gnupg':
		entries += [
			p.home / d
			for d in ('pubring.kbx', 'pubring.gpg', 'public-keys.d/pubring.db', 'private-keys-v1.d', 'gpg.conf')
		]
	if p.engine == 'rnp':
		entries += [p.home / d for d in ('pubring.gpg', 'secring.gpg', 'pubring.kbx', 'private-keys-v1.d')]
	if p.engine == 'sequoia':
		entries += [p.home / 'certs', p.home / 'keys']
	return tuple(binary_info(f) if f.exists() else None for f in entries)


def current(p):
	try:
		if binary_info(p.path) != p.stamp or not safe_location(p.path):
			return False
		stamp = database_stamp(p)
		if stamp != p.database_stamp:
			p.database_stamp = stamp
			p._cache = None
		return True
	except OSError:
		return False
