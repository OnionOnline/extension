"""Conditional real CLI round trips. No provider is downloaded by the tests."""

import os
import secrets
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from connector import dispatch
from engines import GnuPG, PassphraseRequired
from other_engines import RNP, RPGP, Sequoia
from pgp_packets import Error, message_info

RELEASE = Path(__file__).resolve().parent / 'rpgp/target/release'
SUFFIX = '.exe' if os.name == 'nt' else ''
HELPER = RELEASE / ('onion-rpgp' + SUFFIX)
TEST_KEY = RELEASE / 'examples' / ('test_key' + SUFFIX)


class EngineTests(unittest.TestCase):
	def setUp(self):
		self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
		self.enterContext(patch.dict(os.environ, GNUPGHOME=str(self.root / 'gnupg')))

	def isolate_profile(self):
		# Use a temporary profile only for engines with profile-based key stores.
		# Nesting Windows Local AppData here made GnuPG's agent socket path too long.
		self.enterContext(
			patch.dict(
				os.environ,
				HOME=str(self.root),
				USERPROFILE=str(self.root),
				XDG_DATA_HOME=str(self.root / 'data'),
				XDG_CONFIG_HOME=str(self.root / 'config'),
				XDG_CACHE_HOME=str(self.root / 'cache'),
			)
		)

	def run_cli(self, args, data=b''):
		return subprocess.run(
			args, cwd=self.root, input=data, check=True, capture_output=True, timeout=90
		).stdout

	def cycle(self, p, version, pq, sign_pq, password=None, algorithms=(31, 36)):
		p.database = p.id = 'isolated'

		def call(action, **kwargs):
			return dispatch(dict(action=action, protocolVersion=2, providerId=p.id, **kwargs), ([p], [], {}))

		keys = call('listSecretKeys')
		self.assertEqual(len(keys), 1)
		key = keys[0]
		self.assertEqual((key['version'], key['pqEncryption'], key['pqSignatures']), (version, pq, sign_pq))
		fp = key['fingerprint']
		armor = call('exportPublicKey', fingerprint=fp)
		self.assertNotIn('PRIVATE KEY', armor)
		text = 'Local round trip\n'
		policy = {
			'format': 'v' + str(version),
			'encryption': 'hybrid' if pq else 'auto',
			'signatures': ('pq' if algorithms[0] in (32, 33, 34) else 'hybrid') if sign_pq else 'auto',
		}
		options = {'text': text, 'identity': fp, 'policy': policy, 'passphrase': password}
		signed = call('sign', **options)
		self.assertTrue(call('verify', text=signed, fingerprint=fp)['valid'])
		with self.assertRaises(Error):
			call('verify', text=signed.replace('Local round trip', 'Changed'), fingerprint=fp)
		encrypted = call(
			'encryptAndSign',
			keys=[{'email': 'fixture@example.org', 'fingerprint': fp, 'armor': armor}],
			**options,
		)
		self.assertEqual(call('decrypt', text=encrypted, passphrase=password), text)
		if sign_pq or version == 6:
			self.assertEqual(message_info(signed)['signatures'][0]['algorithmId'], algorithms[0])
			self.assertEqual(message_info(encrypted)['recipients'][0]['algorithmId'], algorithms[1])
		if algorithms[0] in (32, 33, 34):
			policy['signatures'] = 'hybrid'
			with self.assertRaisesRegex(Error, 'post-quantum policy'):
				call('sign', **options)

	@unittest.skipUnless(shutil.which('sq'), 'Sequoia sq unavailable')
	def test_v6_algorithm_variants(self):
		self.isolate_profile()
		sq = shutil.which('sq')
		usage = self.run_cli([sq, 'key', 'generate', '--help']).decode()
		if 'slhdsa128s' not in usage:
			self.skipTest('Requires configurable v6 signing and encryption algorithms')
		for sign, enc, ids in [
			('ed25519', 'x25519', (27, 25)),
			('ed448', 'x448', (28, 26)),
			('mldsa65-ed25519', 'mlkem768-x25519', (30, 35)),
			('slhdsa128s', 'mlkem768-x25519', (32, 35)),
			('slhdsa128f', 'mlkem768-x25519', (33, 35)),
			('slhdsa256s', 'mlkem1024-x448', (34, 36)),
		]:
			with self.subTest(sign=sign, enc=enc):
				home = self.root / sign
				p = Sequoia(sq, home, 'sq')
				p.probe()
				self.run_cli(
					[
						sq,
						'--home',
						home,
						'--batch',
						'key',
						'generate',
						'--own-key',
						'--without-password',
						'--email=fixture@example.org',
						'--profile=rfc9580',
						'--signing-algorithm=' + sign,
						'--encryption-algorithm=' + enc,
						'--rev-cert=' + sign + '.rev',
					]
				)
				self.cycle(p, 6, ids[1] >= 35, ids[0] >= 30, algorithms=ids)

	@unittest.skipUnless(shutil.which('gpg'), 'GnuPG unavailable')
	def test_librepgp(self):
		home = self.root / 'gnupg'
		home.mkdir(mode=0o700)
		(home / 'gpg.conf').write_text('pinentry-mode error\n', encoding='ascii')
		p = GnuPG(shutil.which('gpg'), home, 'GnuPG')
		p.probe()
		if not p.pq_enc:
			self.skipTest('LibrePGP hybrid encryption unavailable')

		def setup_gpg(stage, args, data=b'', *, timeout=20):
			result = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
			if result.returncode:
				detail = result.stderr.decode(errors='replace').strip()[-2000:]
				self.fail(f'LibrePGP {stage} failed (exit {result.returncode})\n{detail}')
			return result.stdout

		conf = [p.path.with_name('gpgconf' + SUFFIX), '--homedir', home]
		if os.name == 'nt':
			socket = setup_gpg('socket lookup', [*conf, '--list-dirs', 'agent-socket'])
			self.assertTrue(socket.strip(), 'GnuPG did not report its agent socket')
			self.assertFalse(
				Path(os.fsdecode(socket.strip())).resolve().is_relative_to(self.root.resolve()),
				'Keep the Windows profile outside the disposable keyring to avoid an overlong agent socket',
			)
		self.addCleanup(setup_gpg, 'agent cleanup', [*conf, '--kill', 'all'])
		setup_gpg('agent startup', [*conf, '--launch', 'gpg-agent'])
		setup_gpg(
			'key generation',
			[
				p.path, '--homedir', home, '--batch', '--no-tty', '--pinentry-mode', 'loopback',
				'--passphrase-fd', '0', '--default-new-key-algo', 'ed448/cert,sign+kyber1024_cv448/encr',
				'--quick-generate-key', 'fixture@example.org', 'default', 'default', '1d',
			],
			b'\n',
			timeout=60,
		)
		self.cycle(p, 5, True, False)

	@unittest.skipUnless(shutil.which('sq'), 'Sequoia sq unavailable')
	def test_modern_pq(self):
		self.isolate_profile()
		home = self.root / 'sq'
		p = Sequoia(shutil.which('sq'), home, 'sq')
		try:
			p.probe()
		except Error:
			self.skipTest('Requires compatible sq 1.x')
		if not any('ML-DSA-87' in name for name in p.algorithms):
			self.skipTest('Modern PQ suite unavailable')
		self.run_cli(
			[
				p.path,
				'--home',
				home,
				'--batch',
				'key',
				'generate',
				'--own-key',
				'--without-password',
				'--email=fixture@example.org',
				'--profile=rfc9580',
				'--cipher-suite=mldsa87-ed448',
				'--rev-cert=fixture.rev',
			]
		)
		self.cycle(p, 6, True, True)

	@unittest.skipUnless(shutil.which('rnp') and shutil.which('rnpkeys'), 'RNP unavailable')
	def test_rnp_v4(self):
		self.isolate_profile()
		home = self.root / 'rnp'
		home.mkdir(mode=0o700)
		p = RNP(shutil.which('rnp'), home, 'RNP')
		p.keys_path = Path(shutil.which('rnpkeys'))
		p.probe()
		self.run_cli(
			[
				p.keys_path,
				'--homedir',
				home,
				'--generate-key',
				'--userid',
				'fixture@example.org',
				'--numbits',
				'2048',
				'--pass-fd',
				'0',
				'--notty',
			],
			b'local-test\nlocal-test\n',
		)
		self.cycle(p, 4, False, False, 'local-test')

	@unittest.skipUnless(HELPER.exists(), 'Build native/rpgp first')
	def test_helper_rejects_malformed_secret(self):
		self.isolate_profile()
		with self.assertRaises(subprocess.CalledProcessError):
			self.run_cli([HELPER, '--import-secret'], b'not a key')

	@unittest.skipUnless(HELPER.is_file() and TEST_KEY.is_file(), 'Build onion-rpgp and the test_key example')
	def test_rpgp_v6(self):
		self.isolate_profile()
		home = self.root / '.onion-email/rpgp'
		password = secrets.token_hex(16)
		raw = self.run_cli([TEST_KEY], password.encode())
		self.run_cli([HELPER, '--import-secret'], raw)
		self.assertEqual(len(list(home.glob('*.secret'))), 1)
		provider = RPGP(HELPER, home, 'rPGP').probe()
		self.cycle(provider, 6, True, True, password)
		identity = provider.inventory()[0]['fingerprint']
		with self.assertRaises(PassphraseRequired):
			provider.operate('sign', b'trial', identity, [], {}, 'wrong-password')

	@unittest.skipUnless(
		HELPER.is_file() and shutil.which('sq'),
		'Sequoia interoperability requires sq and the built helper',
	)
	def test_rpgp_sequoia_interop(self):
		self.isolate_profile()
		sq = shutil.which('sq')
		if b'mldsa87-ed448' not in self.run_cli([sq, 'key', 'generate', '--help']):
			self.skipTest('Requires a Modern PQ fixture generator')
		(self.root / 'password').write_bytes(b'local-test')
		for protected in (False, True):
			name = 'protected' if protected else 'unprotected'
			self.run_cli(
				[
					sq,
					'--home',
					self.root / 'sq',
					'--batch',
					'key',
					'generate',
					'--own-key',
					'--new-password-file=password' if protected else '--without-password',
					'--output=' + name,
					'--rev-cert=' + name + '.rev',
					'--email=fixture@example.org',
					'--profile=rfc9580',
					'--cipher-suite=mldsa87-ed448',
				]
			)
			raw = (self.root / name).read_bytes()
			if protected:
				self.run_cli([HELPER, '--import-secret'], raw)
			else:
				with self.assertRaises(subprocess.CalledProcessError):
					self.run_cli([HELPER, '--import-secret'], raw)
		profile = self.root / 'protected-sq'
		self.run_cli([sq, '--home', profile, '--batch', 'key', 'import', 'protected'])
		software = Sequoia(sq, profile, 'sq')
		software.probe()
		if software.password_pipe:
			self.cycle(software, 6, True, True, 'local-test')
			identity = software.inventory()[0]['fingerprint']
			with self.assertRaises(PassphraseRequired):
				software.operate('sign', b'trial', identity, [], {}, None)
		p = RPGP(HELPER, self.root / '.onion-email/rpgp', 'rPGP')
		p.probe()
		self.cycle(p, 6, True, True, 'local-test')
		self.run_cli(
			[
				sq,
				'--home',
				self.root / 'sq',
				'--batch',
				'key',
				'generate',
				'--own-key',
				'--email=second@example.org',
				'--profile=rfc9580',
				'--cipher-suite=mldsa87-ed448',
				'--without-password',
				'--rev-cert=second.rev',
			]
		)
		other = Sequoia(sq, self.root / 'sq', 'Sequoia')
		other.id = other.database = 'sequoia'
		other.probe()
		keys = []
		for provider in (p, other):
			key = next(key for key in provider.inventory() if key['hasSecret'])
			keys.append(
				{
					'fingerprint': key['fingerprint'],
					'email': key['emails'][0],
					'armor': provider.export(key['fingerprint']).decode(),
				}
			)

		def call(provider, action, **fields):
			return dispatch(
				dict(
					protocolVersion=2,
					providerId=provider.id,
					action=action,
					passphrase='local-test' if provider is p else None,
					**fields,
				),
				([p, other], [], {}),
			)

		for signer, reader, sender in ((p, other, keys[0]), (other, p, keys[1])):
			cipher = call(
				signer,
				'encryptAndSign',
				text='Cross-engine',
				identity=sender['fingerprint'],
				keys=keys,
				policy={'format': 'v6', 'encryption': 'hybrid', 'signatures': 'hybrid'},
			)
			self.assertEqual(len(message_info(cipher)['recipients']), 2)
			self.assertEqual(call(reader, 'decrypt', text=cipher), 'Cross-engine')
