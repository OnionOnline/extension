#!/usr/bin/env python3
"""Authenticated Onion Email native messaging transport."""

import hashlib
import hmac
import json
import os
import re
import struct
import sys

from connector import dispatch
from discovery import ROOT
from pgp_packets import MAX_FRAME, Error, require, text_bytes

AUTH_PATH = str(ROOT / 'auth.json')
AUTH_TOKEN = re.compile(r'^[a-f0-9]{64}$')
CHROME_CALLER = re.compile(r'^chrome-extension://[a-p]{32}/?$')
FIREFOX_CALLER = 'firefox:extension@onion.email'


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
		raise AuthorizationDenied(
			'Native host authorization is missing. Reinstall the host from Settings.'
		) from exc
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
		raise TypeError('Invalid request.')
	state = read_authorizations()
	entry = state['callers'].get(caller)
	if not isinstance(entry, dict):
		raise AuthorizationDenied(
			'This browser is not registered for the native host. Reinstall it from Settings.'
		)
	token = request.get('authToken')
	if not isinstance(token, str) or not AUTH_TOKEN.fullmatch(token):
		raise AuthorizationDenied('Native host credential is missing or invalid.')
	digest = hashlib.sha256(bytes.fromhex(token)).hexdigest()
	if request.get('action') == 'register':
		if not entry.get('pending'):
			raise AuthorizationDenied(
				'This browser is already paired. Rerun native host setup to pair it again.'
			)
		trusted = entry.get('paired', [])
		if entry.get('sha256'):
			trusted.append(entry['sha256'])
		trusted = list(dict.fromkeys([*trusted, digest]))[-16:]
		state['callers'][caller] = {'paired': trusted, 'pending': max(0, int(entry['pending']) - 1)}
		write_authorizations(state)
		return {'version': 2}
	if any(hmac.compare_digest(value, digest) for value in [entry.get('sha256', ''), *entry.get('paired', [])]):
		return handle(request)
	if entry.get('pending'):
		raise AuthorizationRequired('Native host pairing is ready.')
	raise AuthorizationDenied('Native host credential does not match. Rerun setup from Settings to pair again.')


def handle(request):
	require(isinstance(request, dict))
	if request.get('action') == 'ping':
		return {'version': 2, **({'protocolVersion': 2} if request.get('protocolVersion') == 2 else {})}
	if request.get('action') == 'decrypt':
		return decrypt(request)
	return dispatch(request)


def decrypt(request):
	require(text_bytes(request.get('text')).startswith(b'-----BEGIN PGP MESSAGE-----'))
	return dispatch({**request, 'action': 'decrypt'})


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
		except (ValueError, TypeError, UnicodeError, RecursionError, OSError, IndexError, KeyError) as exc:
			message = (
				str(exc)
				if isinstance(exc, (Error, AuthorizationRequired, AuthorizationDenied))
				else 'Invalid native request.'
			)
			for secret in (
				(request.get('passphrase'), request.get('authToken')) if isinstance(request, dict) else ()
			):
				if isinstance(secret, str) and secret:
					message = message.replace(secret, '[redacted]')
			response = {'ok': False, 'error': message[:300]}
			response['code'] = getattr(exc, 'code', 'INVALID_REQUEST')
		output = json.dumps(response, ensure_ascii=True).encode()
		if len(output) > MAX_FRAME:
			output = b'{"ok":false,"error":"Response exceeds native frame limit.","code":"RESPONSE_TOO_LARGE"}'
		sys.stdout.buffer.write(struct.pack('<I', len(output)))
		sys.stdout.buffer.write(output)
		sys.stdout.buffer.flush()


if __name__ == '__main__':
	# Browser invocations always identify their caller first and use framed stdio.
	if getattr(sys, 'frozen', False) and sys.argv[1:2] == ['--register']:
		from registration import register_bundle

		register_bundle(sys.argv[2:])
	else:
		main()
