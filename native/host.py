#!/usr/bin/env python3
"""Onion Email native messaging host. Requires a local GnuPG installation."""
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

AUTH_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'auth.json')
AUTH_TOKEN = re.compile(r'^[a-f0-9]{64}$')
CHROME_CALLER = re.compile(r'^chrome-extension://[a-p]{32}/?$')
FIREFOX_CALLER = 'firefox:extension@onion.email'

MAX_FRAME = 1024 * 1024
MAX_TEXT = 512 * 1024
FINGERPRINT = re.compile(r'^[A-F0-9]{40,64}$')
ARMOR = re.compile(r'^-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]+-----END PGP PUBLIC KEY BLOCK-----\s*$')


class PassphraseRequired(ValueError):
	code = 'PASSPHRASE_REQUIRED'


class AuthorizationRequired(ValueError):
	code = 'AUTH_REQUIRED'


class AuthorizationDenied(ValueError):
	code = 'AUTH_DENIED'


def browser_caller(argv):
	if len(argv) > 1 and CHROME_CALLER.fullmatch(argv[1]):
		return argv[1].rstrip('/') + '/'
	if len(argv) > 2 and argv[2] == 'extension@onion.email':
		return FIREFOX_CALLER
	return None


def read_authorizations():
	try:
		with open(AUTH_PATH, encoding='utf-8') as file:
			state = json.load(file)
	except (OSError, json.JSONDecodeError) as exc:
		raise AuthorizationDenied('Native host authorization is missing. Reinstall the host from Settings.') from exc
	if not isinstance(state, dict) or not isinstance(state.get('callers'), dict):
		raise AuthorizationDenied('Native host authorization is invalid. Reinstall the host from Settings.')
	return state


def write_authorizations(state):
	staged = f'{AUTH_PATH}.{os.getpid()}.tmp'
	with os.fdopen(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as file:
		json.dump(state, file)
	os.replace(staged, AUTH_PATH)
	if os.name != 'nt':
		os.chmod(AUTH_PATH, 0o600)


def authorized_request(request, argv):
	caller = browser_caller(argv)
	if not caller:
		raise AuthorizationDenied('Browser caller could not be verified.')
	if not isinstance(request, dict):
		raise ValueError('Invalid request.')
	state = read_authorizations()
	entry = state['callers'].get(caller)
	if not isinstance(entry, dict):
		raise AuthorizationDenied('This browser is not registered for the native host. Reinstall it from Settings.')
	token = request.get('authToken')
	if not isinstance(token, str) or not AUTH_TOKEN.fullmatch(token):
		raise AuthorizationDenied('Native host credential is missing or invalid.')
	digest = hashlib.sha256(bytes.fromhex(token)).hexdigest()
	if request.get('action') == 'register':
		if not entry.get('pending'):
			raise AuthorizationDenied('This browser is already paired. Rerun native host setup to pair it again.')
		state['callers'][caller] = {'sha256': digest}
		write_authorizations(state)
		return {'version': 2}
	if entry.get('pending'):
		raise AuthorizationRequired('Native host pairing is ready.')
	if not hmac.compare_digest(entry.get('sha256', ''), digest):
		raise AuthorizationDenied('Native host credential does not match. Rerun setup from Settings to pair again.')
	return handle(request)


class GpgFailure(ValueError):
	def __init__(self, message, details):
		super().__init__(message)
		self.details = details


def gpg_binary():
	for candidate in (shutil.which('gpg'), '/opt/homebrew/bin/gpg', '/usr/local/bin/gpg', '/usr/bin/gpg'):
		if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
			return candidate
	raise ValueError('GnuPG is not installed or is not on the native host PATH.')


def run_gpg(args, data=b'', home=None, timeout=45):
	command = [gpg_binary(), '--no-tty', '--yes']
	if home:
		command += ['--homedir', home]
	command += args
	try:
		result = subprocess.run(command, input=data, stdout=subprocess.PIPE,
			stderr=subprocess.PIPE, timeout=timeout, check=False)
	except FileNotFoundError as exc:
		raise ValueError('GnuPG is not installed or is not on PATH.') from exc
	except subprocess.TimeoutExpired as exc:
		raise ValueError('GnuPG timed out. Check your passphrase prompt and try again.') from exc
	if result.returncode:
		message = result.stderr.decode('utf-8', 'replace').strip().splitlines()
		raise GpgFailure(message[-1][:300] if message else 'GnuPG failed.', result.stderr.decode('utf-8', 'replace'))
	return result.stdout


def parse_keys(output):
	keys = []
	current = None
	for line in output.decode('utf-8', 'replace').splitlines():
		parts = line.split(':')
		kind = parts[0]
		if kind in ('sec', 'pub'):
			current = {'fingerprint': '', 'label': '', 'emails': []}
			keys.append(current)
		elif kind == 'fpr' and current and not current['fingerprint']:
			current['fingerprint'] = parts[9].upper()
		elif kind == 'uid' and current:
			label = parts[9]
			if not current['label']:
				current['label'] = label
			for email in re.findall(r'<([^<>\s]+@[^<>\s]+)>', label):
				if email.lower() not in current['emails']:
					current['emails'].append(email.lower())
	return [key for key in keys if key['fingerprint']]


def inspect(armor):
	if not isinstance(armor, str) or len(armor) > MAX_TEXT or not ARMOR.fullmatch(armor):
		raise ValueError('Expected an ASCII armored public key.')
	output = run_gpg(['--batch', '--with-colons', '--import-options', 'show-only', '--import'], armor.encode())
	keys = parse_keys(output)
	if len(keys) != 1:
		raise ValueError('A key server must return exactly one public key.')
	return keys[0]


def parse_public_keys(encoded):
	if not isinstance(encoded, str) or len(encoded) > MAX_FRAME:
		raise ValueError('Public key response is too large.')
	try:
		data = base64.b64decode(encoded, validate=True)
	except (binascii.Error, ValueError) as exc:
		raise ValueError('Invalid public key data.') from exc
	if not data or len(data) > MAX_TEXT:
		raise ValueError('Public key response is empty or too large.')
	with tempfile.TemporaryDirectory(prefix='onion-email-key-') as home:
		os.chmod(home, 0o700)
		run_gpg(['--batch', '--import'], data, home)
		keys = parse_keys(run_gpg(['--batch', '--with-colons', '--list-keys'], home=home))
		return [{**key, 'armor': run_gpg(['--batch', '--armor', '--export', key['fingerprint']], home=home).decode()}
			for key in keys]


def identities():
	return parse_keys(run_gpg(['--batch', '--with-colons', '--list-secret-keys']))


def keyring():
	keys = identities()
	default = ''
	config_binary = os.path.join(os.path.dirname(gpg_binary()), 'gpgconf')
	if os.path.isfile(config_binary):
		try:
			result = subprocess.run([config_binary, '--list-options', 'gpg'], capture_output=True,
				text=True, timeout=10, check=True)
			for line in result.stdout.splitlines():
				if line.startswith('default-key:'):
					default = line.split(':')[-1].strip('"').upper()
					break
		except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
			pass
	selected = next((key['fingerprint'] for key in keys if key['fingerprint'] == default or
		key['fingerprint'].endswith(default) and default), '')
	return {
		'identities': keys,
		'defaultFingerprint': selected or (keys[0]['fingerprint'] if keys else ''),
		'gpgVersion': run_gpg(['--version']).decode('utf-8', 'replace').splitlines()[0],
		'gpgPath': gpg_binary(),
	}


def local_public(email):
	if not isinstance(email, str) or not re.fullmatch(r'[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+', email):
		raise ValueError('Enter a valid email address.')
	for key in parse_keys(run_gpg(['--batch', '--with-colons', '--list-keys'])):
		if email.lower() not in key['emails']:
			continue
		armor = run_gpg(['--batch', '--armor', '--export', key['fingerprint']]).decode()
		if armor:
			return {**key, 'armor': armor, 'server': 'Local GnuPG keyring'}
	return None


def public_keys():
	return parse_keys(run_gpg(['--batch', '--with-colons', '--list-keys']))


def local_public_fingerprint(fingerprint):
	if not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint.upper()):
		raise ValueError('Choose a valid local public key.')
	key = next((item for item in public_keys() if item['fingerprint'] == fingerprint.upper()), None)
	if not key:
		raise ValueError('The selected public key is no longer in your local keyring.')
	armor = run_gpg(['--batch', '--armor', '--export', key['fingerprint']]).decode()
	if not armor:
		raise ValueError('Could not export the selected public key.')
	return {**key, 'armor': armor, 'server': 'Local GnuPG keyring'}


def encrypt(request):
	text = request.get('text')
	keys = request.get('keys')
	identity = request.get('identity')
	if not isinstance(text, str) or not text or len(text) > MAX_TEXT:
		raise ValueError('Enter text shorter than 512 KB.')
	if not isinstance(keys, list) or len(keys) > 30:
		raise ValueError('Choose up to 30 recipient keys.')
	if not isinstance(identity, str) or not FINGERPRINT.fullmatch(identity):
		raise ValueError('Select one of your GnuPG identities in Settings.')
	if len(identity) != 40:
		raise ValueError('RFC 4880 compatibility mode requires a version 4 GnuPG identity.')
	if identity not in [key['fingerprint'] for key in identities()]:
		raise ValueError('The selected identity is not in your secret keyring.')
	with tempfile.TemporaryDirectory(prefix='onion-email-') as home:
		os.chmod(home, 0o700)
		own_public = run_gpg(['--batch', '--armor', '--export', identity])
		if not own_public:
			raise ValueError('Could not export your public key.')
		run_gpg(['--batch', '--import'], own_public, home)
		fingerprints = [identity]
		for item in keys:
			if not isinstance(item, dict):
				raise ValueError('Invalid recipient key.')
			armor = item.get('armor')
			expected = item.get('fingerprint')
			email = item.get('email')
			key = inspect(armor)
			if key['fingerprint'] != expected or email not in key['emails']:
				raise ValueError(f'Recipient key does not match {email}.')
			if len(key['fingerprint']) != 40:
				raise ValueError(f'RFC 4880 compatibility mode requires a version 4 key for {email}.')
			run_gpg(['--batch', '--import'], armor.encode(), home)
			fingerprints.append(expected)
		args = ['--batch', '--rfc4880', '--armor', '--trust-model', 'always', '--encrypt']
		for fingerprint in dict.fromkeys(fingerprints):
			args += ['--recipient', fingerprint]
		return run_gpg(args, text.encode(), home).decode()


def encrypt_and_sign(request):
	text = request.get('text')
	keys = request.get('keys')
	identity = request.get('identity')
	passphrase = request.get('passphrase')
	if not isinstance(text, str) or not text or len(text.encode()) > MAX_TEXT:
		raise ValueError('Enter text shorter than 512 KB.')
	if not isinstance(keys, list) or not 1 <= len(keys) <= 30:
		raise ValueError('Choose 1 to 30 recipient keys.')
	if not isinstance(identity, str) or not FINGERPRINT.fullmatch(identity) or len(identity) != 40:
		raise ValueError('Choose a version 4 signing key matching the From address.')
	if identity not in [key['fingerprint'] for key in identities()]:
		raise ValueError('The selected signing key is not in your secret keyring.')
	if passphrase is not None and (not isinstance(passphrase, str) or not passphrase or len(passphrase) > 4096 or '\n' in passphrase or '\r' in passphrase):
		raise ValueError('Invalid passphrase.')
	with tempfile.TemporaryDirectory(prefix='onion-email-sign-encrypt-') as directory:
		os.chmod(directory, 0o700)
		args = ['--batch', '--rfc4880', '--armor', '--output', '-', '--trust-model', 'always',
			'--local-user', identity, '--sign', '--encrypt', '--recipient', identity]
		seen = {identity}
		for index, item in enumerate(keys):
			if not isinstance(item, dict):
				raise ValueError('Invalid recipient key.')
			armor = item.get('armor')
			expected = item.get('fingerprint')
			email = item.get('email')
			key = inspect(armor)
			if key['fingerprint'] != expected or email not in key['emails']:
				raise ValueError(f'Recipient key does not match {email}.')
			if len(key['fingerprint']) != 40:
				raise ValueError(f'RFC 4880 compatibility mode requires a version 4 key for {email}.')
			if expected in seen:
				continue
			seen.add(expected)
			path = os.path.join(directory, f'recipient-{index}.asc')
			with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as file:
				file.write(armor.encode())
			args += ['--recipient-file', path]
		try:
			if passphrase is None:
				return run_gpg(args, text.encode(), timeout=90).decode()
			message_path = os.path.join(directory, 'message.txt')
			with os.fdopen(os.open(message_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as file:
				file.write(text.encode())
			return run_gpg(['--pinentry-mode', 'loopback', '--passphrase-fd', '0', *args, message_path],
				(passphrase + '\n').encode(), timeout=90).decode()
		except GpgFailure as exc:
			if re.search(r'bad.passphrase|BAD_PASSPHRASE', exc.details, re.I):
				raise PassphraseRequired('GnuPG rejected the passphrase for this signing key. Check the From address and key ID.') from exc
			if passphrase is None and re.search(r'missing.passphrase|no pinentry|inappropriate ioctl|passphrase|operation cancelled', exc.details, re.I):
				raise PassphraseRequired('Enter the passphrase for the From signing key.') from exc
			raise


def decrypt(request):
	text = request.get('text')
	if not isinstance(text, str) or len(text) > MAX_TEXT or not text.startswith('-----BEGIN PGP MESSAGE-----'):
		raise ValueError('Expected an ASCII armored PGP message shorter than 512 KB.')
	passphrase = request.get('passphrase')
	if passphrase is not None and (not isinstance(passphrase, str) or not passphrase or len(passphrase) > 4096 or '\n' in passphrase or '\r' in passphrase):
		raise ValueError('Invalid passphrase.')
	if passphrase is not None:
		with tempfile.TemporaryDirectory(prefix='onion-email-decrypt-') as directory:
			path = os.path.join(directory, 'message.asc')
			with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as file:
				file.write(text.encode())
			try:
				return run_gpg(['--batch', '--pinentry-mode', 'loopback', '--passphrase-fd', '0', '--decrypt', path],
					(passphrase + '\n').encode(), timeout=90).decode('utf-8', 'replace')
			except GpgFailure as exc:
				if re.search(r'bad.passphrase|missing.passphrase|no pinentry|inappropriate ioctl|passphrase', exc.details, re.I):
					raise PassphraseRequired('Incorrect passphrase. Try again.') from exc
				raise
	try:
		return run_gpg(['--decrypt'], text.encode(), timeout=90).decode('utf-8', 'replace')
	except GpgFailure as exc:
		if re.search(r'bad.passphrase|missing.passphrase|no pinentry|inappropriate ioctl|pinentry not available|passphrase', exc.details, re.I):
			raise PassphraseRequired('This key needs a passphrase to decrypt the message.') from exc
		raise


def sign(request):
	text = request.get('text')
	identity = request.get('identity')
	passphrase = request.get('passphrase')
	if not isinstance(text, str) or not text or len(text.encode()) > MAX_TEXT:
		raise ValueError('Enter text shorter than 512 KB.')
	if not isinstance(identity, str) or not FINGERPRINT.fullmatch(identity) or len(identity) != 40:
		raise ValueError('Choose a version 4 signing key in Settings.')
	if identity not in [key['fingerprint'] for key in identities()]:
		raise ValueError('The selected signing key is not in your secret keyring.')
	if passphrase is not None and (not isinstance(passphrase, str) or not passphrase or len(passphrase) > 4096 or '\n' in passphrase or '\r' in passphrase):
		raise ValueError('Invalid passphrase.')
	args = ['--batch', '--rfc4880', '--armor', '--local-user', identity, '--output', '-', '--clearsign']
	try:
		if passphrase is None:
			return run_gpg(args, text.encode(), timeout=90).decode()
		with tempfile.TemporaryDirectory(prefix='onion-email-sign-') as directory:
			path = os.path.join(directory, 'message.txt')
			with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as file:
				file.write(text.encode())
			return run_gpg(['--pinentry-mode', 'loopback', '--passphrase-fd', '0', *args, path],
				(passphrase + '\n').encode(), timeout=90).decode()
	except GpgFailure as exc:
		if re.search(r'bad.passphrase|BAD_PASSPHRASE', exc.details, re.I):
			raise PassphraseRequired('GnuPG rejected the passphrase for this signing key. Check the key ID above; decryption may use a different key or subkey.') from exc
		if passphrase is None and re.search(r'missing.passphrase|no pinentry|inappropriate ioctl|passphrase|operation cancelled', exc.details, re.I):
			raise PassphraseRequired('Enter the passphrase for the selected signing key.') from exc
		raise


def export_public(identity):
	if not isinstance(identity, str) or not FINGERPRINT.fullmatch(identity):
		raise ValueError('Choose a local OpenPGP identity.')
	if identity not in [key['fingerprint'] for key in identities()]:
		raise ValueError('The selected identity is not in your secret keyring.')
	return run_gpg(['--batch', '--armor', '--export', identity]).decode()


def handle(request):
	if not isinstance(request, dict):
		raise ValueError('Invalid request.')
	action = request.get('action')
	if request.get('backend', 'gpg') != 'gpg':
		raise ValueError('This extension uses GnuPG in RFC 4880 compatibility mode. Import your key into GnuPG.')
	if action == 'ping':
		return {'version': 2}
	if action == 'identities':
		return identities()
	if action == 'keyring':
		return keyring()
	if action == 'localPublic':
		return local_public(request.get('email'))
	if action == 'publicKeys':
		return public_keys()
	if action == 'localPublicFingerprint':
		return local_public_fingerprint(request.get('fingerprint'))
	if action == 'inspect':
		return inspect(request.get('armor'))
	if action == 'parsePublicKeys':
		return parse_public_keys(request.get('data'))
	if action == 'encrypt':
		return encrypt(request)
	if action == 'encryptAndSign':
		return encrypt_and_sign(request)
	if action == 'decrypt':
		return decrypt(request)
	if action == 'sign':
		return sign(request)
	if action == 'exportPublic':
		return export_public(request.get('identity'))
	raise ValueError('Unknown action.')


def main():
	while True:
		header = sys.stdin.buffer.read(4)
		if not header:
			return
		if len(header) != 4:
			return
		length = struct.unpack('<I', header)[0]
		if length > MAX_FRAME:
			return
		payload = sys.stdin.buffer.read(length)
		if len(payload) != length:
			return
		request = None
		try:
			request = json.loads(payload)
			response = {'ok': True, 'data': authorized_request(request, sys.argv)}
		except (ValueError, TypeError, UnicodeError, json.JSONDecodeError) as exc:
			message = str(exc)
			for secret in (request.get('passphrase'), request.get('authToken')) if isinstance(request, dict) else ():
				if isinstance(secret, str) and secret:
					message = message.replace(secret, '[redacted]')
			response = {'ok': False, 'error': message[:300]}
			if isinstance(exc, (PassphraseRequired, AuthorizationRequired, AuthorizationDenied)):
				response['code'] = exc.code
		output = json.dumps(response).encode()
		sys.stdout.buffer.write(struct.pack('<I', len(output)))
		sys.stdout.buffer.write(output)
		sys.stdout.buffer.flush()


if __name__ == '__main__':
	main()
