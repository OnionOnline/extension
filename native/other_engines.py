"""Adapters for the sq 1.x interface, RNP command suite, and the isolated rPGP helper."""

import json
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from engines import Failure, PassphraseRequired, Provider, apply_row, run
from pgp_packets import (
	FINGERPRINT,
	Error,
	annotate,
	fingerprint,
	message_info,
	public_blocks,
	require,
)


def date(value):
	for fmt, size in (('%Y-%m-%d %H:%M:%S', 19), ('%Y-%m-%d', 10)):
		try:
			return int(datetime.strptime(value[:size], fmt).replace(tzinfo=timezone.utc).timestamp())
		except ValueError:
			pass
	return None


class Sequoia(Provider):
	engine = 'sequoia'
	password = 'Sequoia key store'

	def cli(self, args, data=b'', timeout=60):
		return self.command([*self.base, *args], data, timeout)

	def probe(self):
		self.base = ['--batch', *(['--home', self.home] if self.home else [])]
		out, err, _ = run([self.path, 'version'], timeout=5)
		version = out.decode() + err
		match = re.match(r'sq (1\.\d+\.\d+)', version)
		require(match and 'sequoia-openpgp' in version, 'Requires Sequoia sq 1.x.')
		self.version = match[1]
		self.password_pipe = Path('/dev/stdin').exists() and b'--password-file' in self.cli(['--help'])
		if self.password_pipe:
			self.password = 'Sequoia key store / protected software key pipe'
		helptext = self.cli(['key', 'generate', '--help'], timeout=5).decode()
		self.versions = [4] + ([6] if 'rfc9580' in helptext.lower() else [])
		self.algorithms = [
			name
			for flag, name in [
				('rsa2k', 'RSA'),
				('cv25519', 'Ed25519/X25519'),
				('cv448', 'Ed448/X448'),
				('mldsa65-ed25519', 'ML-DSA-65/Ed25519'),
				('mldsa87-ed448', 'ML-DSA-87/Ed448'),
				('mlkem768-x25519', 'ML-KEM-768/X25519'),
				('mlkem1024-x448', 'ML-KEM-1024/X448'),
				('slhdsa128s', 'SLH-DSA-SHAKE-128s'),
				('slhdsa128f', 'SLH-DSA-SHAKE-128f'),
				('slhdsa256s', 'SLH-DSA-SHAKE-256s'),
				('nistp256', 'ECDSA/ECDH'),
			]
			if flag in helptext
		]
		self.pq_enc = 6 in self.versions and 'mlkem' in helptext
		self.pq_sign = 6 in self.versions and ('mldsa' in helptext or 'slhdsa' in helptext)
		commands = {
			'encrypt': ['--for-file', '--without-signature', '--signer'],
			'sign': ['--signer', '--cleartext'],
			'verify': ['--signer'],
			'cert export': ['--cert'],
			'cert list': ['--gossip'],
		}
		for command, flags in commands.items():
			usage = self.cli([*command.split(), '--help'], timeout=5).decode()
			require(all(flag in usage for flag in flags), 'Incompatible sq CLI.')
		if not self.home:
			dirs = self.cli(['config', 'inspect', 'paths']).decode()
			m = re.search(r'- certificate store\n\s+- (.+)', dirs)
			if m:
				self.home = Path(m[1])
		return self

	def list_keys(self):
		public = self.cli(['cert', 'list', '--gossip']).decode('utf-8', 'replace')
		private = self.cli(['key', 'list']).decode('utf-8', 'replace')
		secret = {}
		for block in re.split(r'(?m)^ - (?=[0-9A-F]{40})', private):
			lines = block.splitlines()
			if lines and FINGERPRINT.fullmatch(lines[0]):
				secret[lines[0]] = block
		keys = []
		for fp in dict.fromkeys(re.findall(r'(?m)^ - ([A-F0-9]{40}|[A-F0-9]{64})$', public)):
			try:
				key = self.inspect(self.export(fp))
			except Error:
				continue
			if fp in secret:
				chunks = re.split(r'(?m)^   - (?=[0-9A-F]{40})', secret[fp])
				for chunk in chunks:
					for part in [key, *key['subkeys']]:
						if chunk.startswith(part['fingerprint']):
							part['private'] = bool(re.search(r'(?m)^\s+- @\S+:\s+available\b', chunk))
							part['lockedSoftware'] = bool(
								re.search(r'(?m)^\s+- @softkeys/\S+:\s+available, locked\b', chunk)
							)
							part['hardware'] = part['private'] and bool(
								re.search(r'@(openpgp-card|card|smartcard)/', chunk)
							)
			if key['emails'] or fp in secret:
				keys.append(annotate(key, self))
		return keys

	def export(self, fp):
		return self.cli(['cert', 'export', '--cert', fingerprint(fp)])

	def import_public(self, data):
		self.cli(['cert', 'import'], data)

	def describe(self, data, key):
		info = self.cli(['inspect'], data).decode('utf-8', 'replace')
		parts = {x['fingerprint']: x for x in [key, *key['subkeys']]}
		part = None
		uids = []
		for line in info.splitlines():
			label, _, value = line.strip().partition(': ')
			if label in ('Fingerprint', 'Subkey'):
				part = parts.get(value.strip())
				if label == 'Fingerprint':
					require(part is key, 'Unexpected sq fingerprint.')
			elif label == 'UserID':
				if value in key['userIds']:
					uids.append(value)
			elif part and label == 'Key flags':
				part['usage'] = ''.join(
					c
					for name, c in [
						('signing', 's'),
						('encryption', 'e'),
						('certification', 'c'),
						('authentication', 'a'),
					]
					if name in value
				)
			elif part and label == 'Expiration time':
				part['expires'] = date(value)
			elif part and label.lower() in ('revoked', 'revocation time', 'revocation reason'):
				part['revoked'] = True
		require('Fingerprint: ' + key['fingerprint'] in info, 'Certificate could not be verified.')
		key['userIds'] = uids

	def operate(self, op, text, identity, recipients, options, password):
		# sq reads passwords from a file path. On Unix /dev/stdin refers to the anonymous
		# input pipe. Only offer this for protected software keys, never for a card PIN.
		targets = [x['id'] for x in message_info(text.decode())['recipients']] if op == 'decrypt' else []
		locked = any(
			part.get('lockedSoftware')
			and (
				(op == 'decrypt' and any(t in (part['fingerprint'], part['keyId']) for t in targets))
				or (
					op in ('sign', 'encryptAndSign') and key['fingerprint'] == identity and 's' in part['usage']
				)
			)
			for key in self.inventory()
			for part in [key, *key['subkeys']]
		)
		if password is not None and not (self.password_pipe and locked):
			raise Error('PRIVATE_KEY_UNAVAILABLE', 'Unlock the Sequoia key in its native key store first.')
		with tempfile.TemporaryDirectory(prefix='onion-sq-') as tmp:
			if op == 'decrypt':
				args = ['decrypt']
			elif op == 'sign':
				args = ['sign', '--cleartext', '--signer', identity]
			else:
				args = [
					'encrypt',
					*(['--signer', identity] if op == 'encryptAndSign' else ['--without-signature']),
				]
				for i, key in enumerate(recipients):
					file = Path(tmp) / f'public-{i}.asc'
					file.write_text(key['armor'])
					args += ['--for-file', file]
			try:
				if password is not None:
					file = Path(tmp) / 'message'
					file.write_bytes(text)
					return self.cli(['--password-file', '/dev/stdin', *args, file], password.encode())
				return self.cli(args, text)
			except (PassphraseRequired, Failure) as exc:
				if self.password_pipe and locked:
					raise PassphraseRequired('Unlock the selected Sequoia software key.') from exc
				if locked or isinstance(exc, PassphraseRequired):
					raise Error(
						'PRIVATE_KEY_UNAVAILABLE', 'Unlock the Sequoia key in its native key store first.'
					) from exc
				raise

	def verify(self, text, fp):
		self.cli(
			[
				'verify',
				'--cleartext' if text.startswith(b'-----BEGIN PGP SIGNED') else '--message',
				*(['--signer', fp] if fp else []),
			],
			text,
		)
		return {'valid': True}


class RNP(Provider):
	engine = 'rnp'
	versions = (4,)
	password = 'RNP passphrase pipe'

	def probe(self):
		text = self.command(['--version'], timeout=5).decode()
		m = re.search(r'^rnp (0\.(?:17|18)\.\d+)', text)
		require(m and 'Backend:' in text and 'Ribose' in text)
		self.version = m[1]
		require(run([self.keys_path, '--version'], timeout=5)[0].decode().startswith('rnp ' + self.version))
		for line in text.splitlines():
			if line.startswith(('Public key:', 'Curves:')):
				self.algorithms.extend(line.split(':')[1].strip().split(', '))
		return self

	def keys(self, args, data=b'', home=None, empty=False):
		out, detail, status = run(
			[self.keys_path, '--homedir', home or self.home, '--notty', *args], data, check=not empty
		)
		if status:
			if b'Key(s) not found' in out or 'Key(s) not found' in detail:
				return b''
			raise Failure(detail)
		return out

	def rows(self, home=None, secret=False):
		raw = self.keys(['--list-keys', *(['--secret'] if secret else [])], home=home, empty=True)
		rows = []
		primary = part = None
		for line in raw.decode('utf-8', 'replace').splitlines():
			m = re.match(r'^(pub|sec|sub|ssb)\s+.+? [0-9a-f]{16} \d{4}-\d\d-\d\d (.*)', line, re.IGNORECASE)
			if m:
				flags = re.search(r'\[([SCEA]+)\]', m[2])
				exp = re.search(r'EXPIR\w+ ([0-9-]+)', m[2])
				part = {
					'usage': flags[1].lower() if flags else '',
					'expires': date(exp[1]) if exp else None,
					'revoked': 'REVOKED' in line.upper(),
					'invalid': 'INVALID' in line.upper(),
					'fingerprint': '',
				}
				if m[1] in ('sec', 'pub'):
					primary = part
					rows.append(primary)
					primary.update(userIds=[], subkeys=[])
				elif primary:
					primary['subkeys'].append(part)
			elif part and FINGERPRINT.fullmatch(line.strip().upper()):
				part['fingerprint'] = line.strip().upper()
			elif primary and line.startswith('uid ') and '[REVOKED]' not in line:
				primary['userIds'].append(line[3:].strip())
		return rows

	def list_keys(self):
		if not self.home.is_dir():
			return []
		sec = {p['fingerprint'] for r in self.rows(secret=True) for p in [r, *r['subkeys']]}
		result = []
		for row in self.rows():
			key = public_blocks(self.export(row['fingerprint']))[0]
			apply_row(key, row)
			for p in [key, *key['subkeys']]:
				p['private'] = p['fingerprint'] in sec
			result.append(annotate(key, self))
		return result

	def export(self, fp):
		return self.keys(['--export-key', fingerprint(fp)])

	def import_public(self, data):
		self.keys(['--import', '-'], data)

	def describe(self, data, key):
		with tempfile.TemporaryDirectory(prefix='onion-rnp-') as tmp:
			self.keys(['--import', '-'], data, tmp)
			rows = self.rows(home=tmp)
			require(len(rows) == 1, 'RNP could not read this certificate.')
			apply_row(key, rows[0])

	def operate(self, op, text, identity, recipients, options, password):
		with tempfile.TemporaryDirectory(prefix='onion-rnp-') as tmp:
			args = [self.path, '--notty', '--output', '-']
			if op == 'encrypt':
				for key in recipients:
					self.keys(['--import', '-'], key['armor'].encode(), tmp)
				args += ['--homedir', tmp]
			else:
				args += ['--homedir', self.home]
			if op == 'decrypt':
				args += ['--decrypt']
			elif op == 'sign':
				args += ['--clearsign', '--userid', identity]
			else:
				args += ['--encrypt', '--armor', '--cipher', 'AES256']
				if op == 'encryptAndSign':
					args += ['--sign', '--userid', identity]
				for key in recipients:
					args += ['--recipient', key['fingerprint']]
			file = Path(tmp) / 'message'
			file.write_bytes(text)
			return run([*args, '--pass-fd', '0', file], (password or '').encode() + b'\n', 90)[0]

	def verify(self, text, fp):
		_, detail, _ = run([self.path, '--homedir', self.home, '--notty', '--verify', '-'], text)
		reported = re.findall(r'(?m)^[ \t]+([a-fA-F0-9]{40})[ \t]*\r?$', detail)
		require(
			not fp or fp in {value.upper() for value in reported},
			'Could not confirm signer.',
			'INVALID_SIGNATURE',
		)
		return {'valid': True}


class RPGP(Provider):
	engine = 'rpgp'
	password = 'Local protected import'

	def call(self, op, **kwargs):
		reply = json.loads(self.command([], json.dumps({'operation': op, **kwargs}).encode(), timeout=90))
		if reply.get('error') == 'PASSPHRASE_REQUIRED' or (reply.get('error') and kwargs.get('password')):
			raise PassphraseRequired()
		require('result' in reply, 'The local rPGP operation failed.', 'UNSUPPORTED_ALGORITHM')
		return reply['result']

	def probe(self):
		info = self.call('capabilities')
		require(info.get('name') == 'onion-rpgp')
		self.version = info['version']
		self.algorithms = info['algorithms']
		self.versions = info['versions']
		self.pq_enc = self.pq_sign = info['pqc']
		if info.get('keyPicker') is True:
			# rfd uses Zenity for the final confirmation on Linux, even with a file portal.
			if sys.platform.startswith('linux') and not shutil.which('zenity'):
				self.details['needsZenity'] = True
			else:
				self.operations = [*Provider.operations, 'importRpgpKey']
		return self

	def import_from_picker(self):
		reply = json.loads(self.command(['--import-key'], timeout=90))
		require(isinstance(reply, dict))
		if 'error' in reply:
			messages = {
				'read': 'Choose a readable OpenPGP key file up to 4 MiB.',
				'invalid': 'Choose a valid OpenPGP v4 or v6 key export.',
				'multiple': 'Export and select one OpenPGP key at a time.',
				'unprotected': 'Protect the private key and all secret subkeys with a passphrase before exporting.',
				'duplicate': 'This key is already in the rPGP store. No files were replaced.',
				'store': 'Could not save this key. Check the rPGP folder permissions.',
			}
			raise Error('IMPORT_FAILED', messages.get(reply['error'], 'The rPGP import failed.'))
		if reply.get('status') == 'cancelled':
			return {'status': 'cancelled'}
		require(reply.get('status') == 'imported' and reply.get('kind') in ('public', 'secret'))
		fp = fingerprint(reply.get('fingerprint'))
		require((reply.get('version'), len(fp)) in ((4, 40), (6, 64)))
		self._cache = None
		return {'status': 'imported', 'fingerprint': fp, 'kind': reply['kind'], 'version': reply['version']}

	def list_keys(self):
		result = []
		for row in self.call('list'):
			key = public_blocks(row.pop('armor').encode())[0]
			apply_row(key, row)
			result.append(annotate(key, self))
		return result

	def describe(self, data, key):
		import base64

		row = self.call('inspect', data=base64.b64encode(data).decode())
		row.pop('armor', None)
		apply_row(key, row)

	def export(self, fp):
		return self.call('export', identity=fingerprint(fp)).encode()

	def import_public(self, data):
		self.call('import', text=data.decode())

	def verify(self, text, fp):
		return self.call('verify', text=text.decode(), identity=fp)

	def operate(self, op, text, identity, recipients, options, password):
		return self.call(
			op,
			text=text.decode(),
			identity=identity,
			password=password,
			recipients=[r['armor'] for r in recipients],
		).encode()
