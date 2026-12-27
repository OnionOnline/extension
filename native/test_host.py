import base64
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import host
from connector import dispatch
from engines import PassphraseRequired, gpg_rows


def action(name, **args):
	return dispatch({'action': name, 'protocolVersion': 2, 'backend': 'gpg', **args})


def gpg(args, data=b''):
	return subprocess.run(
		['gpg', '--batch', *args], input=data, check=True, capture_output=True, timeout=45
	).stdout


class HostTests(unittest.TestCase):
	def setUp(self):
		# Only the disposable GNUPGHOME created by each integration test may be accessed.
		exe = shutil.which('gpg')
		self.enterContext(patch('discovery.candidates', return_value=[(Path(exe), None)] if exe else []))
		self.enterContext(patch('discovery.frontend_homes', return_value=[]))

	def test_parse_keys(self):
		data = b'pub:-:2048:1:ABC:::::::scSC:\nfpr:::::::::0123456789ABCDEF0123456789ABCDEF01234567:\nuid:::::::::Test User <test@example.com>:\n'
		self.assertEqual(gpg_rows(data)[0]['userIds'], ['Test User <test@example.com>'])

	def test_rejects_invalid_input(self):
		with self.assertRaises(ValueError):
			action('detectKeyVersion', armor='not a key')
		with self.assertRaises(ValueError):
			action('detectKeyVersion', data='not a key')
		with self.assertRaises(ValueError):
			host.decrypt({'text': 'not a message'})
		with self.assertRaises(ValueError):
			action('detectKeyVersion', armor='')

	def test_passphrase_code_is_returned_by_native_protocol(self):
		payload = json.dumps({'action': 'decrypt', 'text': '-----BEGIN PGP MESSAGE-----'}).encode()
		incoming = type('Input', (), {'buffer': io.BytesIO(struct.pack('<I', len(payload)) + payload)})()
		outgoing = type('Output', (), {'buffer': io.BytesIO()})()
		with (
			patch.object(host.sys, 'stdin', incoming),
			patch.object(host.sys, 'stdout', outgoing),
			patch.object(host, 'authorized_request', side_effect=lambda request, argv: host.handle(request)),
			patch.object(host, 'decrypt', side_effect=PassphraseRequired('Passphrase needed.')),
		):
			host.main()
		frame = outgoing.buffer.getvalue()
		response = json.loads(frame[4 : 4 + struct.unpack('<I', frame[:4])[0]])
		self.assertEqual(response['code'], 'PASSPHRASE_REQUIRED')
		self.assertNotIn('passphrase', response.get('data', ''))

	def test_native_protocol_redacts_passphrase_from_client_error(self):
		payload = json.dumps({'action': 'decrypt', 'passphrase': 'private-test-secret'}).encode()
		incoming = type('Input', (), {'buffer': io.BytesIO(struct.pack('<I', len(payload)) + payload)})()
		outgoing = type('Output', (), {'buffer': io.BytesIO()})()
		with (
			patch.object(host.sys, 'stdin', incoming),
			patch.object(host.sys, 'stdout', outgoing),
			patch.object(host, 'authorized_request', side_effect=lambda request, argv: host.handle(request)),
			patch.object(
				host, 'decrypt', side_effect=host.Error('INVALID_REQUEST', 'Client echoed private-test-secret')
			),
		):
			host.main()
		frame = outgoing.buffer.getvalue()
		response = json.loads(frame[4 : 4 + struct.unpack('<I', frame[:4])[0]])
		self.assertEqual(response['error'], 'Client echoed [redacted]')

	def test_native_host_requires_automatic_pairing_for_each_browser_origin(self):
		caller = f'chrome-extension://{"a" * 32}/'
		other = f'chrome-extension://{"b" * 32}/'
		token = 'ab' * 32
		with tempfile.TemporaryDirectory() as directory:
			path = Path(directory) / 'auth.json'
			path.write_text(json.dumps({'callers': {caller: {'pending': True}}}))
			with patch.object(host, 'AUTH_PATH', str(path)):
				with self.assertRaises(host.AuthorizationRequired):
					host.authorized_request({'action': 'ping', 'authToken': token}, ['host.py', caller])
				self.assertEqual(
					host.authorized_request({'action': 'register', 'authToken': token}, ['host.py', caller]),
					{'version': 2},
				)
				self.assertEqual(
					host.authorized_request({'action': 'ping', 'authToken': token}, ['host.py', caller]),
					{'version': 2},
				)
				with self.assertRaises(host.AuthorizationDenied):
					host.authorized_request({'action': 'ping', 'authToken': 'cd' * 32}, ['host.py', caller])
				with self.assertRaises(host.AuthorizationDenied):
					host.authorized_request({'action': 'ping', 'authToken': token}, ['host.py', other])
				if os.name != 'nt':
					self.assertEqual(path.stat().st_mode & 0o777, 0o600)

	@unittest.skipUnless(shutil.which('gpg') and shutil.which('gpgconf'), 'GnuPG CLI required')
	def test_gpg_round_trip(self):
		with tempfile.TemporaryDirectory() as home:
			old = os.environ.get('GNUPGHOME')
			os.environ['GNUPGHOME'] = home
			try:
				subprocess.run(
					[
						'gpg',
						'--batch',
						'--pinentry-mode',
						'loopback',
						'--passphrase',
						'',
						'--quick-generate-key',
						'Test User <test@example.com>',
						'rsa2048',
						'encr',
						'1d',
					],
					check=True,
					capture_output=True,
					timeout=30,
				)
				identity = action('identities')[0]['fingerprint']
				self.assertEqual(action('keyring')['defaultFingerprint'], identity)
				self.assertEqual(action('localPublic', email='test@example.com')['fingerprint'], identity)
				self.assertEqual(action('publicKeys')[0]['fingerprint'], identity)
				self.assertEqual(
					action('localPublicFingerprint', fingerprint=identity)['fingerprint'], identity
				)
				armor = gpg(['--batch', '--armor', '--export', identity]).decode()
				self.assertEqual(action('inspect', armor=armor)['fingerprint'], identity)
				self.assertEqual(
					action('parsePublicKeys', data=base64.b64encode(armor.encode()).decode())[0]['fingerprint'],
					identity,
				)
				binary = gpg(['--batch', '--export', identity])
				self.assertEqual(
					action('parsePublicKeys', data=base64.b64encode(binary).decode())[0]['fingerprint'],
					identity,
				)
				ciphertext = action(
					'encrypt',
					text='private test message',
					identity=identity,
					keys=[{'email': 'test@example.com', 'fingerprint': identity, 'armor': armor}],
				)
				self.assertEqual(host.decrypt({'text': ciphertext}), 'private test message')
				self.assertEqual(action('exportPublic', identity=identity), armor)
				self_ciphertext = action('encrypt', text='short note', identity=identity, keys=[])
				self.assertEqual(host.decrypt({'text': self_ciphertext}), 'short note')
			finally:
				if old is None:
					os.environ.pop('GNUPGHOME', None)
				else:
					os.environ['GNUPGHOME'] = old

	@unittest.skipUnless(shutil.which('gpg') and shutil.which('gpgconf'), 'GnuPG CLI required')
	def test_sign_message(self):
		with tempfile.TemporaryDirectory() as home:
			old = os.environ.get('GNUPGHOME')
			os.environ['GNUPGHOME'] = home
			try:
				subprocess.run(
					[
						'gpg',
						'--batch',
						'--pinentry-mode',
						'loopback',
						'--passphrase',
						'',
						'--quick-generate-key',
						'Signer <signer@example.com>',
						'rsa2048',
						'sign',
						'1d',
					],
					check=True,
					capture_output=True,
					timeout=30,
				)
				fingerprint = action('identities')[0]['fingerprint']
				signed = action('sign', text='signed test message', identity=fingerprint)
				self.assertIn('-----BEGIN PGP SIGNED MESSAGE-----', signed)
				self.assertIn('signed test message', signed)
				gpg(['--verify'], signed.encode())
			finally:
				if old is None:
					os.environ.pop('GNUPGHOME', None)
				else:
					os.environ['GNUPGHOME'] = old

	@unittest.skipUnless(shutil.which('gpg') and shutil.which('gpgconf'), 'GnuPG CLI required')
	def test_protected_signing_key_uses_passphrase_pipe(self):
		with tempfile.TemporaryDirectory() as home:
			old = os.environ.get('GNUPGHOME')
			os.environ['GNUPGHOME'] = home
			try:
				subprocess.run(
					[
						'gpg',
						'--batch',
						'--pinentry-mode',
						'loopback',
						'--passphrase-fd',
						'0',
						'--quick-generate-key',
						'Protected Signer <signer@example.com>',
						'rsa2048',
						'sign',
						'1d',
					],
					input=b'test-passphrase\n',
					check=True,
					capture_output=True,
					timeout=60,
				)
				fingerprint = action('identities')[0]['fingerprint']
				subprocess.run(
					['gpgconf', '--homedir', home, '--kill', 'gpg-agent'],
					check=True,
					capture_output=True,
					timeout=20,
				)
				with self.assertRaisesRegex(PassphraseRequired, 'GnuPG rejected the passphrase'):
					action(
						'sign',
						text='protected signed message',
						identity=fingerprint,
						passphrase='wrong-passphrase',
					)
				signed = action(
					'sign',
					text='protected signed message',
					identity=fingerprint,
					passphrase='test-passphrase',
				)
				self.assertIn('-----BEGIN PGP SIGNED MESSAGE-----', signed)
				payload = json.dumps(
					{
						'action': 'sign',
						'text': 'native protocol signing test',
						'identity': fingerprint,
						'passphrase': 'test-passphrase',
					}
				).encode()
				incoming = type(
					'Input', (), {'buffer': io.BytesIO(struct.pack('<I', len(payload)) + payload)}
				)()
				outgoing = type('Output', (), {'buffer': io.BytesIO()})()
				with (
					patch.object(host.sys, 'stdin', incoming),
					patch.object(host.sys, 'stdout', outgoing),
					patch.object(
						host, 'authorized_request', side_effect=lambda request, argv: host.handle(request)
					),
				):
					host.main()
				frame = outgoing.buffer.getvalue()
				response = json.loads(frame[4 : 4 + struct.unpack('<I', frame[:4])[0]])
				self.assertTrue(response['ok'], response.get('error'))
				gpg(['--verify'], response['data'].encode())
			finally:
				if old is None:
					os.environ.pop('GNUPGHOME', None)
				else:
					os.environ['GNUPGHOME'] = old

	@unittest.skipUnless(shutil.which('gpg') and shutil.which('gpgconf'), 'GnuPG CLI required')
	def test_sign_then_encrypt_for_external_recipient(self):
		with tempfile.TemporaryDirectory() as signer_home, tempfile.TemporaryDirectory() as recipient_home:
			old = os.environ.get('GNUPGHOME')
			try:
				os.environ['GNUPGHOME'] = signer_home
				subprocess.run(
					[
						'gpg',
						'--batch',
						'--pinentry-mode',
						'loopback',
						'--passphrase-fd',
						'0',
						'--quick-generate-key',
						'Sender <sender@example.com>',
						'rsa2048',
						'sign,encr',
						'1d',
					],
					input=b'signing-passphrase\n',
					check=True,
					capture_output=True,
					timeout=60,
				)
				identity = action('identities')[0]['fingerprint']
				os.environ['GNUPGHOME'] = recipient_home
				subprocess.run(
					[
						'gpg',
						'--batch',
						'--pinentry-mode',
						'loopback',
						'--passphrase',
						'',
						'--quick-generate-key',
						'Recipient <recipient@example.com>',
						'rsa2048',
						'encr',
						'1d',
					],
					check=True,
					capture_output=True,
					timeout=60,
				)
				recipient = action('identities')[0]['fingerprint']
				armor = gpg(['--batch', '--armor', '--export', recipient]).decode()
				os.environ['GNUPGHOME'] = signer_home
				subprocess.run(
					['gpgconf', '--homedir', signer_home, '--kill', 'gpg-agent'],
					check=True,
					capture_output=True,
					timeout=20,
				)
				request = {
					'text': 'signed and encrypted test',
					'identity': identity,
					'keys': [{'email': 'recipient@example.com', 'fingerprint': recipient, 'armor': armor}],
				}
				with self.assertRaises(PassphraseRequired):
					action('encryptAndSign', **request)
				with self.assertRaisesRegex(PassphraseRequired, 'GnuPG rejected'):
					action('encryptAndSign', **{**request, 'passphrase': 'wrong-passphrase'})
				ciphertext = action('encryptAndSign', **{**request, 'passphrase': 'signing-passphrase'})
				self.assertIn('-----BEGIN PGP MESSAGE-----', ciphertext)
				self.assertEqual(
					host.decrypt({'text': ciphertext, 'passphrase': 'signing-passphrase'}),
					'signed and encrypted test',
				)
				with tempfile.TemporaryDirectory() as verify_directory:
					message_path = Path(verify_directory) / 'message.asc'
					message_path.write_text(ciphertext)
					verified = subprocess.run(
						[
							'gpg',
							'--batch',
							'--pinentry-mode',
							'loopback',
							'--passphrase-fd',
							'0',
							'--status-fd',
							'2',
							'--decrypt',
							str(message_path),
						],
						input=b'signing-passphrase\n',
						check=True,
						capture_output=True,
						timeout=60,
					)
					self.assertIn(b'[GNUPG:] GOODSIG', verified.stderr)
					self.assertIn(f'[GNUPG:] VALIDSIG {identity}'.encode(), verified.stderr)
			finally:
				if old is None:
					os.environ.pop('GNUPGHOME', None)
				else:
					os.environ['GNUPGHOME'] = old

	@unittest.skipUnless(shutil.which('gpg') and shutil.which('gpgconf'), 'GnuPG CLI required')
	def test_protected_key_decrypts_through_passphrase_pipe(self):
		with tempfile.TemporaryDirectory() as home:
			old = os.environ.get('GNUPGHOME')
			os.environ['GNUPGHOME'] = home
			try:
				subprocess.run(
					[
						'gpg',
						'--batch',
						'--pinentry-mode',
						'loopback',
						'--passphrase-fd',
						'0',
						'--quick-generate-key',
						'Protected User <protected@example.com>',
						'rsa2048',
						'encr',
						'1d',
					],
					input=b'test-passphrase\n',
					check=True,
					capture_output=True,
					timeout=60,
				)
				fingerprint = action('identities')[0]['fingerprint']
				ciphertext = gpg(
					['--batch', '--armor', '--trust-model', 'always', '--encrypt', '--recipient', fingerprint],
					b'protected test message',
				).decode()
				subprocess.run(
					['gpgconf', '--homedir', home, '--kill', 'gpg-agent'],
					check=True,
					capture_output=True,
					timeout=20,
				)
				with self.assertRaises(PassphraseRequired):
					host.decrypt({'text': ciphertext, 'passphrase': 'wrong-passphrase'})
				self.assertEqual(
					host.decrypt({'text': ciphertext, 'passphrase': 'test-passphrase'}),
					'protected test message',
				)
			finally:
				if old is None:
					os.environ.pop('GNUPGHOME', None)
				else:
					os.environ['GNUPGHOME'] = old


if __name__ == '__main__':
	unittest.main()
