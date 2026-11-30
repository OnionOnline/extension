import os
import base64
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import host


class HostTests(unittest.TestCase):
	def test_parse_keys(self):
		data = b'pub:-:2048:1:ABC:::::::scSC:\nfpr:::::::::0123456789ABCDEF0123456789ABCDEF01234567:\nuid:::::::::Test User <test@example.com>:\n'
		self.assertEqual(host.parse_keys(data)[0]['emails'], ['test@example.com'])

	def test_rejects_invalid_input(self):
		with self.assertRaises(ValueError):
			host.inspect('not a key')
		with self.assertRaises(ValueError):
			host.parse_public_keys('not a key')
		with self.assertRaises(ValueError):
			host.decrypt({'text': 'not a message'})
		with self.assertRaisesRegex(ValueError, 'version 4 GnuPG identity'):
			host.encrypt({'text': 'message', 'identity': 'A' * 64, 'keys': [{}]})

	def test_passphrase_code_is_returned_by_native_protocol(self):
		payload = json.dumps({'action': 'decrypt', 'text': '-----BEGIN PGP MESSAGE-----'}).encode()
		incoming = type('Input', (), {'buffer': io.BytesIO(struct.pack('<I', len(payload)) + payload)})()
		outgoing = type('Output', (), {'buffer': io.BytesIO()})()
		with patch.object(host.sys, 'stdin', incoming), patch.object(host.sys, 'stdout', outgoing), \
			patch.object(host, 'authorized_request', side_effect=lambda request, argv: host.handle(request)), \
			patch.object(host, 'decrypt', side_effect=host.PassphraseRequired('Passphrase needed.')):
			host.main()
		frame = outgoing.buffer.getvalue()
		response = json.loads(frame[4:4 + struct.unpack('<I', frame[:4])[0]])
		self.assertEqual(response['code'], 'PASSPHRASE_REQUIRED')
		self.assertNotIn('passphrase', response.get('data', ''))

	def test_native_protocol_redacts_passphrase_from_client_error(self):
		payload = json.dumps({'action': 'decrypt', 'passphrase': 'private-test-secret'}).encode()
		incoming = type('Input', (), {'buffer': io.BytesIO(struct.pack('<I', len(payload)) + payload)})()
		outgoing = type('Output', (), {'buffer': io.BytesIO()})()
		with patch.object(host.sys, 'stdin', incoming), patch.object(host.sys, 'stdout', outgoing), \
			patch.object(host, 'authorized_request', side_effect=lambda request, argv: host.handle(request)), \
			patch.object(host, 'decrypt', side_effect=ValueError('Client echoed private-test-secret')):
			host.main()
		frame = outgoing.buffer.getvalue()
		response = json.loads(frame[4:4 + struct.unpack('<I', frame[:4])[0]])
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
				self.assertEqual(host.authorized_request({'action': 'register', 'authToken': token}, ['host.py', caller]), {'version': 2})
				self.assertEqual(host.authorized_request({'action': 'ping', 'authToken': token}, ['host.py', caller]), {'version': 2})
				with self.assertRaises(host.AuthorizationDenied):
					host.authorized_request({'action': 'ping', 'authToken': 'cd' * 32}, ['host.py', caller])
				with self.assertRaises(host.AuthorizationDenied):
					host.authorized_request({'action': 'ping', 'authToken': token}, ['host.py', other])
				if os.name != 'nt':
					self.assertEqual(path.stat().st_mode & 0o777, 0o600)

	def test_gpg_round_trip(self):
		with tempfile.TemporaryDirectory() as home:
			old = os.environ.get('GNUPGHOME')
			os.environ['GNUPGHOME'] = home
			try:
				subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '',
					'--quick-generate-key', 'Test User <test@example.com>', 'rsa2048', 'encr', '1d'],
					check=True, capture_output=True, timeout=30)
				identity = host.identities()[0]['fingerprint']
				self.assertEqual(host.keyring()['defaultFingerprint'], identity)
				self.assertEqual(host.local_public('test@example.com')['fingerprint'], identity)
				self.assertEqual(host.public_keys()[0]['fingerprint'], identity)
				self.assertEqual(host.local_public_fingerprint(identity)['fingerprint'], identity)
				armor = host.run_gpg(['--batch', '--armor', '--export', identity]).decode()
				self.assertEqual(host.inspect(armor)['fingerprint'], identity)
				self.assertEqual(host.parse_public_keys(base64.b64encode(armor.encode()).decode())[0]['fingerprint'], identity)
				binary = host.run_gpg(['--batch', '--export', identity])
				self.assertEqual(host.parse_public_keys(base64.b64encode(binary).decode())[0]['fingerprint'], identity)
				ciphertext = host.encrypt({'text': 'private test message', 'identity': identity,
					'keys': [{'email': 'test@example.com', 'fingerprint': identity, 'armor': armor}]})
				self.assertEqual(host.decrypt({'text': ciphertext}), 'private test message')
				self.assertEqual(host.export_public(identity), armor)
				self_ciphertext = host.encrypt({'text': 'short note', 'identity': identity, 'keys': []})
				self.assertEqual(host.decrypt({'text': self_ciphertext}), 'short note')
			finally:
				if old is None:
					os.environ.pop('GNUPGHOME', None)
				else:
					os.environ['GNUPGHOME'] = old

	def test_sign_message(self):
		with tempfile.TemporaryDirectory() as home:
			old = os.environ.get('GNUPGHOME')
			os.environ['GNUPGHOME'] = home
			try:
				subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '',
					'--quick-generate-key', 'Signer <signer@example.com>', 'rsa2048', 'sign', '1d'],
					check=True, capture_output=True, timeout=30)
				fingerprint = host.identities()[0]['fingerprint']
				signed = host.sign({'text': 'signed test message', 'identity': fingerprint})
				self.assertIn('-----BEGIN PGP SIGNED MESSAGE-----', signed)
				self.assertIn('signed test message', signed)
				host.run_gpg(['--verify'], signed.encode())
			finally:
				if old is None:
					os.environ.pop('GNUPGHOME', None)
				else:
					os.environ['GNUPGHOME'] = old

	def test_protected_signing_key_uses_passphrase_pipe(self):
		with tempfile.TemporaryDirectory() as home:
			old = os.environ.get('GNUPGHOME')
			os.environ['GNUPGHOME'] = home
			try:
				subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase-fd', '0',
					'--quick-generate-key', 'Protected Signer <signer@example.com>', 'rsa2048', 'sign', '1d'],
					input=b'test-passphrase\n', check=True, capture_output=True, timeout=60)
				fingerprint = host.identities()[0]['fingerprint']
				subprocess.run(['gpgconf', '--homedir', home, '--kill', 'gpg-agent'],
					check=True, capture_output=True, timeout=20)
				with self.assertRaisesRegex(host.PassphraseRequired, 'GnuPG rejected the passphrase'):
					host.sign({'text': 'protected signed message', 'identity': fingerprint, 'passphrase': 'wrong-passphrase'})
				signed = host.sign({'text': 'protected signed message', 'identity': fingerprint, 'passphrase': 'test-passphrase'})
				self.assertIn('-----BEGIN PGP SIGNED MESSAGE-----', signed)
				payload = json.dumps({'action': 'sign', 'text': 'native protocol signing test',
					'identity': fingerprint, 'passphrase': 'test-passphrase'}).encode()
				incoming = type('Input', (), {'buffer': io.BytesIO(struct.pack('<I', len(payload)) + payload)})()
				outgoing = type('Output', (), {'buffer': io.BytesIO()})()
				with patch.object(host.sys, 'stdin', incoming), patch.object(host.sys, 'stdout', outgoing), \
					patch.object(host, 'authorized_request', side_effect=lambda request, argv: host.handle(request)):
					host.main()
				frame = outgoing.buffer.getvalue()
				response = json.loads(frame[4:4 + struct.unpack('<I', frame[:4])[0]])
				self.assertTrue(response['ok'], response.get('error'))
				host.run_gpg(['--verify'], response['data'].encode())
			finally:
				if old is None:
					os.environ.pop('GNUPGHOME', None)
				else:
					os.environ['GNUPGHOME'] = old

	def test_sign_then_encrypt_for_external_recipient(self):
		with tempfile.TemporaryDirectory() as signer_home, tempfile.TemporaryDirectory() as recipient_home:
			old = os.environ.get('GNUPGHOME')
			try:
				os.environ['GNUPGHOME'] = signer_home
				subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase-fd', '0',
					'--quick-generate-key', 'Sender <sender@example.com>', 'rsa2048', 'sign,encr', '1d'],
					input=b'signing-passphrase\n', check=True, capture_output=True, timeout=60)
				identity = host.identities()[0]['fingerprint']
				os.environ['GNUPGHOME'] = recipient_home
				subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '',
					'--quick-generate-key', 'Recipient <recipient@example.com>', 'rsa2048', 'encr', '1d'],
					check=True, capture_output=True, timeout=60)
				recipient = host.identities()[0]['fingerprint']
				armor = host.run_gpg(['--batch', '--armor', '--export', recipient]).decode()
				os.environ['GNUPGHOME'] = signer_home
				subprocess.run(['gpgconf', '--homedir', signer_home, '--kill', 'gpg-agent'],
					check=True, capture_output=True, timeout=20)
				request = {'text': 'signed and encrypted test', 'identity': identity,
					'keys': [{'email': 'recipient@example.com', 'fingerprint': recipient, 'armor': armor}]}
				with self.assertRaises(host.PassphraseRequired):
					host.encrypt_and_sign(request)
				with self.assertRaisesRegex(host.PassphraseRequired, 'GnuPG rejected'):
					host.encrypt_and_sign({**request, 'passphrase': 'wrong-passphrase'})
				ciphertext = host.encrypt_and_sign({**request, 'passphrase': 'signing-passphrase'})
				self.assertIn('-----BEGIN PGP MESSAGE-----', ciphertext)
				self.assertEqual(host.decrypt({'text': ciphertext, 'passphrase': 'signing-passphrase'}),
					'signed and encrypted test')
				with tempfile.TemporaryDirectory() as verify_directory:
					message_path = Path(verify_directory) / 'message.asc'
					message_path.write_text(ciphertext)
					verified = subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback',
						'--passphrase-fd', '0', '--status-fd', '2', '--decrypt', str(message_path)],
						input=b'signing-passphrase\n', check=True, capture_output=True, timeout=60)
					self.assertIn(b'[GNUPG:] GOODSIG', verified.stderr)
					self.assertIn(f'[GNUPG:] VALIDSIG {identity}'.encode(), verified.stderr)
			finally:
				if old is None:
					os.environ.pop('GNUPGHOME', None)
				else:
					os.environ['GNUPGHOME'] = old

	def test_protected_key_decrypts_through_passphrase_pipe(self):
		with tempfile.TemporaryDirectory() as home:
			old = os.environ.get('GNUPGHOME')
			os.environ['GNUPGHOME'] = home
			try:
				subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase-fd', '0',
					'--quick-generate-key', 'Protected User <protected@example.com>', 'rsa2048', 'encr', '1d'],
					input=b'test-passphrase\n', check=True, capture_output=True, timeout=60)
				fingerprint = host.identities()[0]['fingerprint']
				ciphertext = host.run_gpg(['--batch', '--armor', '--trust-model', 'always', '--encrypt',
					'--recipient', fingerprint], b'protected test message').decode()
				subprocess.run(['gpgconf', '--homedir', home, '--kill', 'gpg-agent'],
					check=True, capture_output=True, timeout=20)
				with self.assertRaises(host.PassphraseRequired):
					host.decrypt({'text': ciphertext, 'passphrase': 'wrong-passphrase'})
				self.assertEqual(host.decrypt({'text': ciphertext, 'passphrase': 'test-passphrase'}),
					'protected test message')
			finally:
				if old is None:
					os.environ.pop('GNUPGHOME', None)
				else:
					os.environ['GNUPGHOME'] = old


if __name__ == '__main__':
	unittest.main()
