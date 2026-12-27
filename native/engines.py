"""Provider adapters. Only fixed argv built here can cross the process boundary."""

import os
import re
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from pgp_packets import MAX_FRAME, Error, annotate, fingerprint, public_blocks, require


# A frozen host must not force its private DLL directory on external applications.
if os.name == 'nt' and getattr(sys, 'frozen', False):
	import ctypes

	ctypes.windll.kernel32.SetDllDirectoryW(None)


class PassphraseRequired(Error):
	def __init__(self, message='Unlock the selected local key and try again.'):
		super().__init__('PASSPHRASE_REQUIRED', message)


class Failure(Error):
	def __init__(self, details):
		self.details = details
		super().__init__('PROVIDER_UNAVAILABLE', 'The OpenPGP application could not complete this operation.')


def run(command, data=b'', timeout=35, check=True):
	# Pipe readers enforce a hard limit even on diagnostics and decompression.
	require(Path(command[0]).is_absolute())
	env = {k: v for k, v in os.environ.items() if not k.startswith(('LD_', 'DYLD_', 'PYTHON'))}
	env.update(LC_ALL='C', LANGUAGE='C')
	try:
		proc = subprocess.Popen(
			[str(v) for v in command],
			stdin=subprocess.PIPE,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			env=env,
			shell=False,
			cwd=str(Path(command[0]).parent),
		)
	except OSError as exc:
		raise Error('PROVIDER_UNAVAILABLE', 'OpenPGP application unavailable. Refresh providers.') from exc
	out, err = bytearray(), bytearray()

	def reader(pipe, buf):
		with pipe:
			while True:
				chunk = pipe.read(65536)
				if not chunk:
					break
				buf.extend(chunk)
				if len(buf) > MAX_FRAME * 4:
					proc.kill()
					break

	def writer():
		try:
			with proc.stdin:
				proc.stdin.write(data)
		except (BrokenPipeError, OSError):
			pass

	threads = [
		threading.Thread(target=reader, args=pair, daemon=True)
		for pair in ((proc.stdout, out), (proc.stderr, err))
	]
	threads.append(threading.Thread(target=writer, daemon=True))
	for t in threads:
		t.start()
	try:
		proc.wait(timeout)
	except subprocess.TimeoutExpired as exc:
		proc.kill()
		proc.wait()
		raise Error('OPERATION_TIMEOUT', 'OpenPGP operation timed out.') from exc
	finally:
		for t in threads:
			t.join(1)
	require(
		max(len(out), len(err)) <= MAX_FRAME * 4 and all(not t.is_alive() for t in threads),
		'Provider response exceeds limits.',
	)
	detail = err.decode('utf-8', 'replace')
	if check and proc.returncode:
		if re.search(r'bad.passphrase|BAD_PASSPHRASE', detail, re.IGNORECASE):
			raise PassphraseRequired('GnuPG rejected the passphrase. Check the selected key.')
		if re.search(r'cancelled|canceled|CANCELED_BY_USER', detail, re.IGNORECASE):
			raise Error('USER_CANCELLED', 'The local key prompt was cancelled.')
		if re.search(
			r'passphrase|pinentry|inappropriate ioctl|password|no pass|unlocked', detail, re.IGNORECASE
		):
			raise PassphraseRequired()
		raise Failure(detail)
	return bytes(out), detail, proc.returncode


OPS = [
	'listKeys',
	'listSecretKeys',
	'getKeyInfo',
	'exportPublicKey',
	'importPublicKey',
	'encrypt',
	'decrypt',
	'sign',
	'verify',
	'encryptAndSign',
]


class Provider:
	operations = OPS
	versions = ()
	password = 'native'

	def __init__(self, executable, home, label):
		self.path, self.home, self.name = Path(executable), home, label
		self.algorithms = []
		self.details = {}
		self.pq_enc = self.pq_sign = False
		self._cache = None

	def command(self, args, data=b'', timeout=45):
		return run([self.path, *args], data, timeout)[0]

	def inventory(self):
		if self._cache is None:
			self._cache = self.list_keys()
		return self._cache

	def list_keys(self):
		raise NotImplementedError

	def info(self):
		result = {
			'id': self.id,
			'engine': self.engine,
			'name': self.name,
			'version': self.version,
			'executable': str(self.path),
			'database': self.database,
			'location': str(self.home or 'System default'),
			'operations': self.operations,
			'keyVersions': self.versions,
			'algorithms': self.algorithms,
			'pqEncryption': self.pq_enc,
			'pqSignatures': self.pq_sign,
			'passphrase': self.password,
			'available': True,
			**self.details,
		}
		try:
			keys = self.inventory()
			result.update(
				keyCount=len(keys),
				secretCount=sum(k['hasSecret'] for k in keys),
				hardware=any(k['hardwareBacked'] for k in keys),
			)
		except Error as exc:
			result.update(available=False, error=exc.code)
		return result

	def inspect(self, data):
		blocks = public_blocks(data)
		require(len(blocks) == 1, 'Expected exactly one public certificate.')
		key = blocks[0]
		require(
			all(x['version'] in self.versions for x in [key, *key['subkeys']]),
			'Unsupported certificate format for this provider.',
			'UNSUPPORTED_KEY_VERSION',
		)
		self.describe(data, key)
		return annotate(key, self)

	def decode_keys(self, data):
		return [self.inspect(data)]

	def verify(self, text, fp):
		raise Error('UNSUPPORTED_ALGORITHM', 'This application cannot verify signatures.')


def gpg_rows(raw):
	rows, primary, part = [], None, None
	for line in raw.decode('utf-8', 'replace').splitlines():
		p = line.split(':') + [''] * 18
		if p[0] in ('pub', 'sec', 'sub', 'ssb'):
			token = p[14]
			part = {
				'usage': ''.join(c for c in p[11] if c in 'seca'),
				'fingerprint': '',
				'revoked': p[1] == 'r',
				'invalid': p[1] in ('i', 'd', 'e') or 'D' in p[11],
				'expires': int(p[6]) if p[6].isdigit() else None,
				'private': p[0] in ('sec', 'ssb') and token != '#',
				'hardware': bool(token and token not in ('+', '#', '-')),
				'curve': p[16],
			}
			if p[0] in ('sec', 'pub'):
				primary = part
				rows.append(primary)
				primary.update(userIds=[], subkeys=[])
			elif primary:
				primary['subkeys'].append(part)
		elif p[0] == 'fpr' and part and not part['fingerprint']:
			part['fingerprint'] = fingerprint(p[9])
		elif p[0] == 'uid' and primary and p[1] not in ('r', 'i', 'e', 'd'):
			primary['userIds'].append(re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m[1], 16)), p[9]))
	return [row for row in rows if row['fingerprint']]


def apply_row(key, row):
	require(row['fingerprint'] == key['fingerprint'], 'Certificate identity mismatch.')
	key['userIds'] = row['userIds']
	parts = {x['fingerprint']: x for x in [row, *row['subkeys']]}
	for packet in [key, *key['subkeys']]:
		meta = parts.get(packet['fingerprint'])
		if not meta:
			packet['invalid'] = True
			continue
		packet.update({k: v for k, v in meta.items() if k not in ('subkeys', 'userIds')})
		if meta.get('curve'):
			packet['algorithm'] = meta['curve']


class GnuPG(Provider):
	engine = 'gnupg'
	password = 'gpg-agent / pinentry'

	def probe(self):
		data = run([self.path, '--version'], timeout=4)[0].decode('utf-8', 'replace')
		m = re.search(r'^gpg(?:2)? \(GnuPG[^)]*\) (\d+\.\d+(?:\.\d+)?)', data)
		require(m and 'libgcrypt' in data, 'Unsupported GnuPG executable.')
		self.version = m[1]
		require(tuple(map(int, self.version.split('.'))) >= (2, 2), 'GnuPG 2.2 or newer required.')
		config = self.command(['--with-colons', '--list-config'], timeout=5).decode()
		for line in config.splitlines():
			if line.startswith(('cfg:pubkeyname:', 'cfg:curve:')):
				self.algorithms.extend(line.split(':', 2)[-1].split(';'))
		self.pq_enc = (
			'Kyber' in self.algorithms
			and '--require-pqc-encryption' in self.command(['--dump-options'], timeout=5).decode().splitlines()
		)
		self.versions = [4] + ([5] if self.pq_enc else [])
		self.default = ''
		self.details.update(agent='Not probed', pinentry='Provider managed')
		return self

	def command(self, args, data=b'', timeout=45, home=None):
		base = home or self.home
		return run(
			[
				self.path,
				'--no-tty',
				'--batch',
				'--yes',
				'--no-auto-key-retrieve',
				*(['--homedir', base] if base else []),
				*args,
			],
			data,
			timeout,
		)[0]

	def export(self, fp):
		return self.command(['--armor', '--export', fingerprint(fp)])

	def list_keys(self):
		if self.home and not Path(self.home).is_dir():
			return []
		opts = ['--with-colons', '--with-fingerprint', '--with-subkey-fingerprint']
		keys = gpg_rows(self.command([*opts, '--list-keys']))
		if not keys:
			return []
		sec = gpg_rows(self.command([*opts, '--list-secret-keys']))
		private = {x['fingerprint']: x for row in sec for x in [row, *row['subkeys']]}
		exported = self.command(['--export-options', 'export-minimal', '--export'])
		packets = {p['fingerprint']: p for p in public_blocks(exported, inventory=True)} if exported else {}
		result = []
		for row in keys:
			key = packets.get(row['fingerprint'])
			if not key:
				continue
			apply_row(key, row)
			for part in [key, *key['subkeys']]:
				secret = private.get(part['fingerprint'])
				if secret:
					part.update(private=secret['private'], hardware=secret['hardware'])
			result.append(annotate(key, self))
		return result

	def describe(self, data, key):
		with tempfile.TemporaryDirectory(prefix='onion-inspect-') as tmp:
			raw = self.command(
				[
					'--with-colons',
					'--with-fingerprint',
					'--with-subkey-fingerprint',
					'--import-options',
					'show-only',
					'--import',
				],
				data,
				home=tmp,
			)
			rows = gpg_rows(raw)
			require(len(rows) == 1, 'Expected a supported public key.', 'UNSUPPORTED_ALGORITHM')
			apply_row(key, rows[0])

	def decode_keys(self, data):
		with tempfile.TemporaryDirectory(prefix='onion-public-') as tmp:
			self.command(['--import'], data, home=tmp)
			rows = gpg_rows(self.command(['--with-colons', '--list-keys'], home=tmp))
			result = []
			for row in rows:
				armor = self.command(['--armor', '--export', row['fingerprint']], home=tmp)
				result.append({**self.inspect(armor), 'armor': armor.decode()})
			return result

	def import_public(self, data):
		self.command(['--import'], data)

	def verify(self, text, fp):
		out = self.command(['--status-fd', '1', '--verify'], text)
		valid = re.findall(rb'(?m)^\[GNUPG:\] VALIDSIG ([A-F0-9]+) .+$', out)
		require(
			valid
			and (
				not fp
				or any(
					fp in line.split()
					for line in out.decode().splitlines()
					if line.startswith('[GNUPG:] VALIDSIG ')
				)
			),
			'Signature verification failed.',
			'INVALID_SIGNATURE',
		)
		return {'valid': True, 'signers': [v.decode() for v in valid]}

	def operate(self, op, text, identity, recipients, options, password):
		args = ['--output', '-']
		if op != 'decrypt':
			args += ['--armor']
			if options.get('legacy'):
				args += ['--rfc4880']
		if op in ('sign', 'encryptAndSign'):
			args += ['--local-user', identity]
		with tempfile.TemporaryDirectory(prefix='onion-operation-') as tmp:
			if recipients:
				if options['encryption'] in ('pq', 'hybrid') or any(r['pqEncryption'] for r in recipients):
					require(self.pq_enc, 'This GnuPG cannot enforce PQ encryption.', 'UNSUPPORTED_ALGORITHM')
					args += ['--require-pqc-encryption']
				args += ['--trust-model', 'always', '--recipient', identity]
				for i, key in enumerate(recipients):
					if key['fingerprint'] == identity:
						continue
					file = Path(tmp) / f'recipient-{i}.asc'
					file.write_text(key['armor'])
					args += ['--recipient-file', file]
				if op == 'encryptAndSign':
					args += ['--sign']
				args += ['--encrypt']
			elif op == 'sign':
				args += ['--clearsign']
			else:
				args += ['--decrypt']
			return self.with_password(args, text, password, tmp)

	def with_password(self, args, text, password, tmp):
		if password is None:
			return self.command(args, text, 90)
		path = Path(tmp) / 'input'
		path.write_bytes(text)
		return self.command(
			['--pinentry-mode', 'loopback', '--passphrase-fd', '0', *args, path], password.encode() + b'\n', 90
		)
