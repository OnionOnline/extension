"""Policy, discovery and transport regressions. All certificate operations use disposable stores."""

import base64
import hashlib
import importlib.util
import json
import os
import platform
import struct
import subprocess
import sys
import tempfile
import unittest
import tarfile
from pathlib import Path
from unittest.mock import patch

import connector
import discovery
import engines
import install
import registration
from other_engines import RPGP
from pgp_packets import (
	MAX_FRAME,
	Error,
	annotate,
	key_packet,
	public_armor,
	public_blocks,
)
from test_setup import setup_native

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('release', ROOT / 'scripts/install-release.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


def packet(version, algo):
	return bytes([version, 0, 0, 0, 1, algo]) + (b'' if version == 4 else b'\0\0\0\x04') + b'\0\0\0\1'


class Stub(engines.Provider):
	engine = 'gnupg'
	versions = (4, 5, 6)

	def __init__(self, id, version='2.5.24', fmt=6):
		super().__init__(Path('/user/private/bin/gpg'), Path('/user/private/keyring'), 'GnuPG')
		self.id = id
		self.database = 'shared'
		self.version = version
		self.pq_enc = self.pq_sign = True
		key = key_packet(packet(fmt, 31 if fmt == 6 else 1))
		sub = key_packet(packet(fmt, 36 if fmt == 6 else 1))
		sub.update(private=True, usage='e')
		key.update(usage='cs', private=True, userIds=['Name <private@example.org>'], subkeys=[sub])
		self.key = annotate(key, self)

	def list_keys(self):
		return [self.key]

	def export(self, fp):
		return b'fake public data'

	def inspect(self, data):
		return self.recipient


def call(providers, action, **values):
	return connector.dispatch({'protocolVersion': 2, 'action': action, **values}, (providers, [], {}))


class ConnectorTests(unittest.TestCase):
	def test_picker_requires_enabled_rpgp_and_refuses_browser_input(self):
		p = RPGP('/local/onion-rpgp', None, 'rPGP')
		p.id = p.database = 'rpgp-01'
		p.version = '0.1.1'
		p._cache = []
		other = Stub('gnupg-01')
		with patch.object(p, 'command') as pick:
			def request(**fields):
				return call([p, other], 'importRpgpKey', **{'targetProvider': p.id, **fields})

			with self.assertRaisesRegex(Error, 'Update'):
				request()
			p.operations = [*p.operations, 'importRpgpKey']
			for fields in (
				{'providerId': other.id}, {'disabledProviders': [p.id]}, {'targetProvider': other.id},
				{'targetProvider': ''}, {'path': 'secret.asc'}, {'data': 'key'}, {'armor': 'secret'},
				{'confirm': True}, {'passphrase': 'secret'}, {'args': []},
			):
				with self.assertRaises(Error):
					request(**fields)
			pick.assert_not_called()
			pick.return_value = b'{"status":"cancelled"}'
			self.assertEqual(request(), {'status': 'cancelled'})
			self.assertEqual(p._cache, [])
			pick.assert_called_once_with(['--import-key'], timeout=90)
			pick.return_value = b'{"error":"unprotected"}'
			with self.assertRaisesRegex(Error, 'passphrase'):
				request()
			imported = {'status': 'imported', 'fingerprint': 'AB' * 32, 'version': 6, 'kind': 'secret'}
			pick.return_value = json.dumps({**imported, 'path': '/private', 'secret': 'omit'}).encode()
			self.assertEqual(request(providerId=p.id), imported)
			self.assertIsNone(p._cache)

	def test_packet_versions_are_not_fingerprint_guesses(self):
		for version, size in [(4, 40), (5, 64), (6, 64)]:
			body = packet(version, 1)
			raw = bytes([0xC6, len(body)]) + body
			key = call([], 'detectKeyVersion', data=base64.b64encode(raw).decode())
			self.assertEqual((key['version'], len(key['fingerprint'])), (version, size))
			self.assertEqual(public_blocks(public_armor(raw).encode())[0], key)
		for bad in (
			b'',
			b'\xc5\x06' + packet(4, 1),
			b'\xc6\xff\x00',
			b'\xc6\x06' + packet(7, 1),
			b'\xc6\xe0\x00',
		):
			with self.assertRaises(Error):
				public_blocks(bad)

	def test_routing_preference_pin_disable_and_deduplication(self):
		a, b = Stub('old', '2.2.41'), Stub('new')
		providers = [a, b]
		keys = call(providers, 'listKeys')
		self.assertEqual(len(keys), 1)
		self.assertEqual(keys[0]['providers'], ['new', 'old'])
		self.assertEqual(len(call(providers, 'listKeyDatabases')), 1)
		self.assertEqual(call(providers, 'listKeys', preferredProvider='old')[0]['providers'], ['old', 'new'])
		self.assertEqual(call(providers, 'listKeys', disabledProviders=['new'])[0]['providers'], ['old'])
		self.assertEqual(call(providers, 'listKeys', providerId='new')[0]['providers'], ['new'])
		self.assertEqual(len(call([a, Stub('other', fmt=4)], 'listKeys')), 2)
		for fields in (
			{'providerId': 'gone'},
			{'providerId': 'old', 'disabledProviders': ['old']},
			{'disabledProviders': ['old', 'new']},
		):
			with self.assertRaises(Error):
				call(providers, 'listKeys', **fields)

	def test_diagnostic_redaction_and_protocol_errors(self):
		p = Stub('one')
		p.details['pinentry'] = 'Configured'
		data = json.dumps(call([p], 'getDiagnostics'))
		for secret in ('private', '/user', p.key['fingerprint'], 'example.org'):
			self.assertNotIn(secret, data)
		for name in ('getCapabilities', 'discoverProviders', 'listProviders', 'refreshProviders'):
			self.assertEqual(call([p], name)['protocolVersion'], 2)
		for args in (
			{'protocolVersion': 3},
			{'identity': '../../x'},
			{'executable': '/tmp/untrusted'},
			{'policy': {'format': 'v8'}},
			{'policy': {'signatures': 'allow-all'}},
		):
			with self.assertRaises(Error):
				call([p], 'sign', text='x', **args)

	def test_strict_rules_and_legacy_decryption(self):
		p = Stub('new')
		strict = {'format': 'v6', 'encryption': 'hybrid', 'signatures': 'hybrid'}
		p.recipient = p.key
		body = packet(6, 31)
		recip = {
			'email': 'private@example.org',
			'armor': public_armor(bytes([0xC6, len(body)]) + body),
			'fingerprint': p.key['fingerprint'],
		}
		args = {'identity': p.key['fingerprint'], 'keys': [recip], 'policy': strict}
		self.assertTrue(call([p], 'checkRecipientCompatibility', sign=True, **args)['compatible'])
		with self.assertRaisesRegex(Error, 'requires a signature'):
			call([p], 'checkRecipientCompatibility', **args)
		old = Stub('old', fmt=4)
		with self.assertRaisesRegex(Error, 'key format'):
			call(
				[old],
				'checkRecipientCompatibility',
				identity=old.key['fingerprint'],
				keys=[],
				policy={'format': 'v6'},
			)
		with self.assertRaisesRegex(Error, 'hardware'):
			call(
				[old],
				'checkRecipientCompatibility',
				identity=old.key['fingerprint'],
				keys=[],
				policy={'hardware': True},
			)
		with (
			patch.object(old, 'operate', return_value=b'old mail', create=True),
			patch.object(connector, 'message_info', return_value={'recipients': []}),
		):
			self.assertEqual(
				call([old], 'decrypt', text='-----BEGIN PGP MESSAGE-----', policy=strict), 'old mail'
			)

	def test_revoked_expired_mixed_and_omitted_recipients(self):
		p = Stub('sender')
		for marker in ({'revoked': True}, {'expires': 1}, {'invalid': True}):
			with self.assertRaises(Error):
				connector.check_key({**p.key, **marker}, 'e', connector.policy({}))
		other = Stub('other', fmt=4).key
		p.recipient = other
		with self.assertRaisesRegex(Error, 'Mixed certificate'):
			connector.plan(
				p,
				'encrypt',
				p.key['fingerprint'],
				[({'email': 'private@example.org', 'armor': 'certificate'}, b'', other)],
				connector.policy({}),
			)
		with (
			patch.object(connector, 'message_info', return_value={'recipients': []}),
			self.assertRaisesRegex(Error, 'omitted'),
		):
			connector.validate_result('encrypt', b'ciphertext', [p.key], connector.policy({}))

	def test_timeout_and_untrusted_locations(self):
		with self.assertRaises(Error) as exc:
			engines.run([sys.executable, '-c', 'import time; time.sleep(3)'], timeout=0.1)
		self.assertEqual(exc.exception.code, 'OPERATION_TIMEOUT')
		self.assertFalse(discovery.safe_location(Path('gpg')))
		with tempfile.TemporaryDirectory() as tmp:
			f = Path(tmp) / 'gpg'
			f.write_text('#!/bin/sh\nexit 1\n')
			f.chmod(0o777)
			self.assertFalse(discovery.safe_location(f))
			with (
				patch.object(discovery, 'candidates', return_value=[(f, None)]),
				patch.object(discovery.GnuPG, 'probe') as probe,
			):
				self.assertFalse(discovery.discover({})[0])
				probe.assert_not_called()

	def test_windows_registration_and_browser_family_locations(self):
		with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
			directory = Path(tmp) / 'OnionEmail/NativeHost'
			directory.mkdir(parents=True)
			host = directory / 'host-test.exe'
			host.write_bytes(b'placeholder')
			reg = {}

			def emulate(browser, value=False):
				if value is False:
					return reg.get(browser)
				if value is None:
					reg.pop(browser, None)
				else:
					reg[browser] = value

			with patch.object(install, 'registry', side_effect=emulate), install.Installation() as tx:
				install.register(tx, host, 'Windows', ['firefox', 'edge', 'brave'], install.CHROME_ID)
				self.assertEqual(set(reg), {'firefox', 'edge', 'brave'})
				self.assertEqual(
					install.read(Path(reg['firefox']))['allowed_extensions'], ['extension@onion.email']
				)
				self.assertEqual(
					install.read(Path(reg['edge']))['allowed_origins'],
					['chrome-extension://' + install.CHROME_ID + '/'],
				)
				install.uninstall(tx, directory, 'Windows', ['edge'])
				self.assertEqual(set(reg), {'firefox', 'brave'})
				self.assertTrue(host.exists())
		for system in ('Darwin', 'Linux', 'Windows'):
			self.assertEqual(install.manifest('firefox-esr', system), install.manifest('firefox', system))
			self.assertNotEqual(install.manifest('chrome', system), install.manifest('brave', system))

	def test_key_store_and_binary_changes_invalidate_inventory(self):
		with tempfile.TemporaryDirectory() as tmp, patch.object(discovery, 'safe_location', return_value=True):
			p = Stub('one')
			p.home = Path(tmp)
			p.path = p.home / 'fixture'
			p.path.write_bytes(b'test')
			p.stamp = discovery.binary_info(p.path)
			p.database_stamp = discovery.database_stamp(p)
			p.inventory()
			self.assertTrue(discovery.current(p))
			(p.home / 'pubring.kbx').write_bytes(b'changed')
			self.assertTrue(discovery.current(p))
			self.assertIsNone(p._cache)
			p.path.write_bytes(b'new version')
			self.assertFalse(discovery.current(p))
			p.path.unlink()
			self.assertFalse(discovery.current(p))

	def test_public_import_requires_destination_confirmation_and_fingerprint(self):
		p = Stub('target')
		p.recipient = p.key
		body = packet(6, 31)
		fields = {'armor': public_armor(bytes([0xC6, len(body)]) + body), 'fingerprint': p.key['fingerprint']}
		with patch.object(p, 'import_public', create=True) as perform:
			for extra in (
				{},
				{'confirm': True},
				{'providerId': 'target'},
				{'providerId': 'target', 'confirm': True, 'fingerprint': 'A' * 64},
			):
				with self.assertRaises(Error):
					call([p], 'importPublicKey', **{**fields, **extra})
			perform.assert_not_called()
			call([p], 'importPublicKey', providerId='target', confirm=True, **fields)
			perform.assert_called_once()

	def test_release_refuses_bad_checksum_and_unexpected_files(self):
		with tempfile.TemporaryDirectory() as tmp:
			z = Path(tmp) / 'archive.tar.gz'
			m = Path(tmp) / 'manifest'
			with tarfile.open(z, 'w:gz') as archive:
				archive.addfile(tarfile.TarInfo('../outside'))
			m.write_text('0' * 64 + '  archive.tar.gz')
			with self.assertRaisesRegex(ValueError, 'checksum'):
				release.unpack(z, m, Path(tmp))
			m.write_text(hashlib.sha256(z.read_bytes()).hexdigest() + '  archive.tar.gz')
			with self.assertRaisesRegex(ValueError, 'contents'):
				release.unpack(z, m, Path(tmp))
			with patch.object(
				release.subprocess, 'run', side_effect=[None, subprocess.CalledProcessError(1, 'gh')]
			) as run:
				with self.assertRaises(subprocess.CalledProcessError):
					release.main('v1.2.3')
				self.assertEqual(run.call_count, 2)
				self.assertIn('--signer-workflow', run.call_args.args[0])
				self.assertIn('refs/tags/v1.2.3', run.call_args.args[0])

	@unittest.skipIf(os.name == 'nt', 'Windows uses real HKCU registration')
	def test_installed_host_pairing_rollback_and_uninstall(self):
		with (
			tempfile.TemporaryDirectory() as tmp,
			patch.dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=tmp + '/.config', GNUPGHOME=tmp + '/keyring'),
		):
			system = platform.system()
			browsers = ['firefox', 'brave', 'chrome']
			directory = registration.installed_host_directory(system)
			with install.Installation() as tx:
				host = setup_native.build_host(system, directory, tx)
				install.register(tx, host, system, browsers, install.CHROME_ID)
			for b in browsers:
				self.assertTrue(install.valid(b, system, host, install.CHROME_ID))
			with self.assertRaises(ValueError), install.Installation() as tx:
				install.register(tx, host, system, ['brave'], '*')
			origin = 'chrome-extension://' + install.CHROME_ID + '/'

			def framed(action):
				payload = json.dumps({'action': action, 'protocolVersion': 2, 'authToken': 'ab' * 32}).encode()
				return struct.pack('<I', len(payload)) + payload

			def invoke(data, caller=origin):
				return subprocess.run(
					[host, caller], input=data, capture_output=True, check=True, timeout=10
				).stdout

			self.assertEqual(invoke(b'\x01\x00'), b'')
			self.assertEqual(invoke(struct.pack('<I', MAX_FRAME + 1)), b'')
			self.assertEqual(
				json.loads(invoke(framed('ping'), 'chrome-extension://unregistered/')[4:])['code'],
				'AUTH_DENIED',
			)
			self.assertTrue(json.loads(invoke(framed('register'))[4:])['ok'])
			with install.Installation() as tx:
				install.register(tx, host, system, browsers, install.CHROME_ID)
			self.assertEqual(json.loads(invoke(framed('ping'))[4:])['data']['protocolVersion'], 2)
			with self.assertRaises(RuntimeError), install.Installation() as tx:
				tx.write(host, b'incomplete')
				raise RuntimeError()
			self.assertTrue(json.loads(invoke(framed('ping'))[4:])['ok'])
			with install.Installation() as tx:
				install.uninstall(tx, directory, system, ['brave'])
			self.assertTrue(host.exists())
			with install.Installation() as tx:
				install.uninstall(tx, directory, system, list(install.BROWSERS))
			self.assertFalse(host.exists())
			self.assertFalse(install.manifest('firefox', system).exists())
