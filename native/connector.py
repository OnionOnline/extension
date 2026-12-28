"""Negotiation and fail-closed routing for the local OpenPGP providers."""

import copy
import os
import re
import time

from discovery import ROOT, current, discover, local_config
from engines import OPS, Failure
from pgp_packets import (
	EMAIL,
	MAX_FRAME,
	Error,
	decode64,
	fingerprint,
	is_pq,
	message_info,
	public_armor,
	public_blocks,
	require,
	text_bytes,
	usable,
)

POLICY_ERROR = 'SECURITY_POLICY_VIOLATION'
ACTIONS = OPS + [
	'importRpgpKey',
	'discoverProviders',
	'listProviders',
	'refreshProviders',
	'listKeyDatabases',
	'getCapabilities',
	'getDiagnostics',
	'checkRecipientCompatibility',
	'detectKeyVersion',
	'detectMessageAlgorithms',
]
_cache = None


def invalidate():
	global _cache
	_cache = None


def inventory(refresh=False):
	global _cache
	conf = ROOT / 'providers.json'
	stamp = (
		os.environ.get('GNUPGHOME'),
		os.environ.get('HOME'),
		conf.stat().st_mtime_ns if conf.exists() else None,
	)
	if (
		not refresh
		and _cache
		and stamp == _cache[0]
		and time.monotonic() < _cache[1]
		and all(current(p) for p in _cache[2])
	):
		return _cache[2:]
	config = local_config()
	providers, issues = discover(config)
	_cache = stamp, time.monotonic() + 30, providers, issues, config
	return _cache[2:]


def policy(request):
	value = request.get('policy', {})
	require(
		isinstance(value, dict) and set(value) <= {'format', 'encryption', 'signatures', 'hardware'},
		'Invalid security policy.',
	)
	out = {'format': 'auto', 'encryption': 'auto', 'signatures': 'auto', 'hardware': False, **value}
	require(
		out['format'] in ('auto', 'v4', 'v5', 'v6') and type(out['hardware']) is bool,
		'Invalid key format policy.',
	)
	for key in ('encryption', 'signatures'):
		require(out[key] in ('auto', 'classical', 'pq', 'hybrid'), 'Unsupported algorithm policy.')
	return out


def check_key(key, flag, opts):
	require(usable(key), 'Key expired, revoked or invalid.', 'KEY_NOT_FOUND')
	version = opts['format']
	if version != 'auto':
		require(
			version == 'v' + str(key['version']),
			'A primary key conflicts with the selected key format.',
			POLICY_ERROR,
		)
	parts = [x for x in [key, *key['subkeys']] if usable(x) and flag in x['usage']]
	if flag == 's':
		require(any(p['private'] for p in parts), 'No usable private signing key.', 'PRIVATE_KEY_UNAVAILABLE')
		if opts['hardware']:
			require(
				all(x['hardware'] for x in parts if x['private']),
				'A hardware signing key is required.',
				POLICY_ERROR,
			)
	require(parts, 'No usable encryption key.', 'UNSUPPORTED_ALGORITHM')
	require(
		version == 'auto' or all(version == 'v' + str(x['version']) for x in parts),
		'A subkey conflicts with the selected key format.',
		POLICY_ERROR,
	)
	mode = opts['encryption' if flag == 'e' else 'signatures']
	if mode in ('pq', 'hybrid'):
		require(
			all(is_pq(x, flag, mode == 'hybrid') for x in parts),
			'Every usable '
			+ ('encryption' if flag == 'e' else 'signing')
			+ ' key must satisfy the post-quantum policy.',
			POLICY_ERROR,
		)
	return parts


def validate_result(op, data, recipients, options):
	require(0 < len(data) <= MAX_FRAME, 'Invalid or oversized OpenPGP result.')
	if op == 'decrypt':
		return data.decode('utf-8', 'replace')
	out = data.decode('utf-8')
	got = message_info(out)
	if op == 'sign':
		require(got['signatures'], 'Missing signature.')
		if options['signatures'] in ('pq', 'hybrid'):
			require(
				all(is_pq(x, 's', options['signatures'] == 'hybrid') for x in got['signatures']),
				'Unexpected signature algorithm.',
				POLICY_ERROR,
			)
		return out
	expected = []
	for key in recipients:
		parts = check_key(key, 'e', options)
		expected.append([(x['fingerprint'], x['keyId'], x['algorithmId']) for x in parts])
	matched = set()
	for actual in got['recipients']:
		indices = [
			i
			for i, parts in enumerate(expected)
			if any(actual['id'] in (f, k) and actual['algorithmId'] == a for f, k, a in parts)
		]
		require(len(indices) == 1, 'Unexpected or ambiguous encrypted recipient.', POLICY_ERROR)
		matched.add(indices[0])
	require(
		len(matched) == len(expected),
		'The engine omitted a recipient. Delivery stopped.',
		'INCOMPATIBLE_RECIPIENTS',
	)
	return out


def diagnostic(providers, issues):
	return {
		'protocolVersion': 2,
		'providers': [
			{
				k: v
				for k, v in p.info().items()
				if k
				in (
					'engine',
					'version',
					'available',
					'keyVersions',
					'operations',
					'pqEncryption',
					'pqSignatures',
					'error',
					'pinentry',
					'agent',
				)
			}
			for p in providers
		],
		'unavailable': [{'reason': i['reason']} for i in issues],
	}


def merge(providers, secret=False):
	result = {}
	for p in providers:
		for key in p.inventory():
			if secret and not key['hasSecret']:
				continue
			id = (key['version'], key['fingerprint'])
			if id not in result:
				result[id] = copy.deepcopy(key)
			else:
				item = result[id]
				for field in ('providers', 'databases'):
					item[field] = list(dict.fromkeys(item[field] + key[field]))
				for field in ('hasSecret', 'hardwareBacked', 'revoked', 'invalid'):
					item[field] = bool(item.get(field) or key.get(field))
	return list(result.values())


def active(providers, request, config):
	exact = request.get('providerId')
	preferred = request.get('preferredProvider') or config.get('backend', 'auto')
	disabled = request.get('disabledProviders', [])
	require(
		isinstance(disabled, list)
		and len(disabled) <= 256
		and all(isinstance(s, str) and len(s) <= 100 for s in disabled)
		and isinstance(preferred, str)
		and len(preferred) <= 100
	)
	if exact is not None:
		require(
			isinstance(exact, str) and any(p.id == exact for p in providers),
			'Selected provider was removed. Refresh Settings.',
			'PROVIDER_NOT_FOUND',
		)
		require(exact not in disabled, 'Selected provider is disabled.', POLICY_ERROR)
	backend = request.get('backend', 'auto')
	require(backend in ('auto', 'gpg', 'gnupg', 'sequoia', 'rnp', 'rpgp'))
	pool = [
		p
		for p in providers
		if p.id not in disabled
		and (not exact or p.id == exact)
		and (backend == 'auto' or p.engine == ('gnupg' if backend == 'gpg' else backend))
	]

	def rank(p):
		return (
			preferred not in (p.id, p.engine),
			['gnupg', 'sequoia', 'rpgp', 'rnp'].index(p.engine),
			tuple(-int(x) for x in re.findall(r'\d+', p.version)),
			p.id,
		)

	return sorted(pool, key=rank)


def recipient_inputs(request):
	items = request.get('keys')
	require(isinstance(items, list) and len(items) <= 30, 'Choose up to 30 recipient keys.')
	for item in items:
		require(
			isinstance(item, dict) and isinstance(item.get('email'), str) and EMAIL.fullmatch(item['email'])
		)
		data = text_bytes(item.get('armor'))
		blocks = public_blocks(data)
		require(
			len(blocks) == 1 and blocks[0]['fingerprint'] == fingerprint(item.get('fingerprint')),
			'Recipient certificate mismatch.',
		)
		yield item, data, blocks[0]


def plan(p, op, identity, items, options):
	own = next((k for k in p.inventory() if k['fingerprint'] == identity and k['hasSecret']), None)
	require(own, 'Select an identity with a private key in an enabled provider.', 'PRIVATE_KEY_UNAVAILABLE')
	require(op in p.operations, 'Operation unavailable.', 'UNSUPPORTED_ALGORITHM')
	if options['hardware'] and op != 'sign':
		parts = check_key(own, 'e', options)
		require(
			all(x['private'] and x['hardware'] for x in parts),
			'A hardware-backed encryption key is required.',
			POLICY_ERROR,
		)
	if op in ('sign', 'encryptAndSign'):
		check_key(own, 's', options)
		if options['signatures'] in ('pq', 'hybrid'):
			require(p.pq_sign, 'Provider cannot sign with a PQ key.', 'UNSUPPORTED_ALGORITHM')
		if op == 'sign':
			return []
	elif options['signatures'] in ('pq', 'hybrid'):
		raise Error(POLICY_ERROR, 'This policy requires a signature. Choose Sign & Encrypt.')
	keys = {identity: {**own, 'armor': p.export(identity).decode()}}
	for item, data, meta in items:
		require(
			meta['version'] in p.versions,
			'No common provider for the selected key versions. Send separate messages.',
			'INCOMPATIBLE_RECIPIENTS',
		)
		key = p.inspect(data)
		require(item['email'].lower() in key['emails'], 'Recipient email does not match the certificate.')
		if key['fingerprint'] in keys:
			continue
		if p.engine == 'rnp' and op == 'encryptAndSign':
			require(
				any(k['fingerprint'] == key['fingerprint'] for k in p.inventory()),
				'RNP signing requires local recipient keys.',
				'INCOMPATIBLE_RECIPIENTS',
			)
		keys[key['fingerprint']] = {**key, 'armor': item['armor']}
	for key in keys.values():
		check_key(key, 'e', options)
	if len({k['version'] for k in keys.values()}) != 1:
		raise Error(
			'INCOMPATIBLE_RECIPIENTS',
			'Mixed certificate versions. Use compatible keys or send separate messages.',
		)
	if any(k['pqEncryption'] for k in keys.values()):
		require(p.pq_enc, 'No compatible hybrid encryption support.', 'UNSUPPORTED_ALGORITHM')
		require(
			all(k['pqEncryption'] for k in keys.values()),
			'Mixed classical and post-quantum recipients. Send separate messages.',
			'INCOMPATIBLE_RECIPIENTS',
		)
		require(
			all(all(is_pq(x, 'e') for x in check_key(k, 'e', options)) for k in keys.values()),
			'A certificate also has a usable classical encryption key. Choose an unambiguous certificate.',
			POLICY_ERROR,
		)
	return list(keys.values())


def execute(request, providers, opts):
	action = request['action']
	password = request.get('passphrase')
	require(
		password is None
		or isinstance(password, str)
		and 0 < len(password) <= 4096
		and not re.search(r'[\r\n\x00]', password),
		'Invalid passphrase.',
	)
	if action in ('decrypt', 'verify', 'detectMessageAlgorithms'):
		text = text_bytes(request.get('text'))
		if action == 'detectMessageAlgorithms':
			return message_info(request['text'])
		if action == 'verify':
			expected = fingerprint(request['fingerprint']) if request.get('fingerprint') else ''
			for p in providers:
				try:
					return p.verify(text, expected)
				except Error:
					continue
			raise Error('INVALID_SIGNATURE', 'No enabled provider could verify this signature.')
		require(text.startswith(b'-----BEGIN PGP MESSAGE-----'), 'Expected an armored OpenPGP message.')
		recipients = message_info(request['text'])['recipients']
		for p in providers:
			if recipients and not any(
				x['private']
				and any(not r['id'].strip('0') or r['id'] in (x['keyId'], x['fingerprint']) for r in recipients)
				for key in p.inventory()
				for x in [key, *key['subkeys']]
			):
				continue
			# Historical mail may predate the current outgoing policy.
			try:
				return validate_result(action, p.operate(action, text, '', [], opts, password), [], opts)
			except Failure:
				continue
		raise Error(
			'PRIVATE_KEY_UNAVAILABLE', 'No enabled provider could decrypt this message with a local key.'
		)
	op = (
		action
		if action != 'checkRecipientCompatibility'
		else ('encryptAndSign' if request.get('sign') else 'encrypt')
	)
	text = text_bytes(request.get('text')) if action != 'checkRecipientCompatibility' else b''
	identity = fingerprint(request.get('identity'))
	require(
		not any(k['fingerprint'] == identity and k['revoked'] for p in providers for k in p.inventory()),
		'The selected local identity has been revoked.',
		'KEY_NOT_FOUND',
	)
	items = list(recipient_inputs(request)) if op != 'sign' else []
	revoked = {k['fingerprint'] for p in providers for k in p.inventory() if k['revoked']}
	require(
		not any(key['fingerprint'] in revoked for _, _, key in items),
		'A recipient key has been revoked.',
		'KEY_NOT_FOUND',
	)
	require(op != 'encryptAndSign' or items, 'Choose at least one recipient.')
	failures = []
	for p in providers:
		try:
			recipients = plan(p, op, identity, items, opts)
		except Error as exc:
			failures.append(exc)
			continue
		if action == 'checkRecipientCompatibility':
			return {'compatible': True, 'providerId': p.id, 'recipientCount': len(recipients)}
		raw = p.operate(op, text, identity, recipients, opts, password)
		return validate_result(op, raw, recipients, opts)
	raise next((e for e in failures if e.code != 'PRIVATE_KEY_UNAVAILABLE'), failures[0])


def dispatch(request, pool=None):
	action = request.get('action')
	require(isinstance(action, str))
	require(
		not any(
			name in request
			for name in ('executable', 'path', 'command', 'args', 'home', 'env', 'store', 'keyring', 'shell')
		),
		'Local paths and commands are not accepted.',
	)
	if 'sign' in request:
		require(type(request['sign']) is bool)
	require(request.get('protocolVersion', 2) == 2, 'Unsupported native protocol version.')
	if action == 'detectMessageAlgorithms':
		return message_info(request.get('text'))
	if action == 'detectKeyVersion':
		data = text_bytes(request.get('armor')) if 'armor' in request else decode64(request.get('data'))
		keys = public_blocks(data)
		require(len(keys) == 1)
		return keys[0]
	providers, issues, config = pool or inventory(action in ('discoverProviders', 'refreshProviders'))
	if action == 'getDiagnostics':
		return diagnostic(providers, issues)
	if action in ('getCapabilities', 'discoverProviders', 'listProviders', 'refreshProviders'):
		return {
			'protocolVersion': 2,
			'operations': ACTIONS,
			'providers': [p.info() for p in providers],
			'unavailable': issues,
		}
	chosen = active(providers, request, config)
	if action == 'importRpgpKey':
		# The browser can select an enabled helper, never supply a key, file path or confirmation.
		require(request.get('protocolVersion') == 2 and set(request) <= {
			'action', 'authToken', 'protocolVersion', 'targetProvider', 'providerId',
			'preferredProvider', 'disabledProviders', 'policy',
		})
		target = next((p for p in chosen if p.id == request.get('targetProvider') and p.engine == 'rpgp'), None)
		require(target, 'Enable rPGP and save your application settings first.', 'PROVIDER_NOT_FOUND')
		require(action in target.operations, 'Update the native connector to import rPGP keys.', 'UNSUPPORTED_OPERATION')
		require(target.info()['available'], 'Check the rPGP key store before importing.', 'PROVIDER_UNAVAILABLE')
		return target.import_from_picker()
	if action == 'listKeyDatabases':
		return [
			{'id': d, 'providers': [p.id for p in chosen if p.database == d]}
			for d in dict.fromkeys(p.database for p in chosen)
		]
	if not chosen:
		raise Error('PROVIDER_NOT_FOUND', 'Enable or install an OpenPGP application, then refresh Settings.')
	if action in ('inspect', 'parsePublicKeys', 'importPublicKey'):
		data = (
			decode64(request.get('data')) if action == 'parsePublicKeys' else text_bytes(request.get('armor'))
		)
		blocks = public_blocks(data)
		for p in chosen:
			if any(key['version'] not in p.versions for key in blocks):
				continue
			try:
				if action == 'parsePublicKeys':
					keys = p.decode_keys(data)
					for key in keys:
						if 'armor' not in key:
							key['armor'] = public_armor(data)
					require(len(keys) == len(blocks))
					return keys
				key = p.inspect(data)
			except Error:
				continue
			if action == 'inspect':
				return key
			require(
				request.get('confirm') is True
				and request.get('providerId') == p.id
				and fingerprint(request.get('fingerprint')) == key['fingerprint'],
				'Confirm the destination and public fingerprint before import.',
			)
			p.import_public(data)
			p._cache = None
			return {'fingerprint': key['fingerprint'], 'providerId': p.id}
		raise Error('UNSUPPORTED_ALGORITHM', 'No enabled provider can read this public certificate.')
	# Recheck secret availability and revocations immediately before authorizing a new operation.
	if action in ('encrypt', 'sign', 'encryptAndSign', 'checkRecipientCompatibility'):
		for p in chosen:
			p._cache = None
	chosen = [p for p in chosen if p.info()['available']]
	require(chosen, 'OpenPGP provider or key store unavailable. Check Settings.', 'PROVIDER_UNAVAILABLE')
	if action in ('listKeys', 'publicKeys', 'listSecretKeys', 'identities', 'keyring'):
		keys = merge(chosen, action not in ('listKeys', 'publicKeys'))
		if action != 'keyring':
			return keys
		keys = [key for key in keys if usable(key) and (key['sign'] or key['encrypt'])]
		opts = policy(request)

		def suitable(k):
			return (
				usable(k)
				and (opts['format'] == 'auto' or opts['format'] == 'v' + str(k['version']))
				and (opts['encryption'] not in ('pq', 'hybrid') or k['pqEncryption'])
				and (opts['signatures'] not in ('pq', 'hybrid') or k['pqSignatures'])
				and (not opts['hardware'] or k['hardwareBacked'])
			)

		candidates = [k for k in keys if suitable(k)]
		default = next(
			(
				k['fingerprint']
				for p in chosen
				if getattr(p, 'default', '')
				for k in candidates
				if p.id in k['providers'] and k['fingerprint'].endswith(p.default)
			),
			None,
		)
		return {
			'identities': keys,
			'defaultFingerprint': default
			or next(
				(k['fingerprint'] for k in candidates if k['encrypt']),
				candidates[0]['fingerprint'] if candidates else '',
			),
			'gpgVersion': ', '.join(p.name + ' ' + p.version for p in chosen),
			'gpgPath': str(chosen[0].path),
		}
	if action in ('getKeyInfo', 'localPublic', 'localPublicFingerprint', 'exportPublic', 'exportPublicKey'):
		email = request.get('email')
		if action == 'localPublic':
			require(isinstance(email, str) and EMAIL.fullmatch(email), 'Enter a valid email address.')
			keys = [k for k in merge(chosen) if email.lower() in k['emails'] and k['encrypt'] and usable(k)]
			if not keys:
				return None
			keys.sort(key=lambda k: (not k['pqEncryption'], -k['created']))
			key = keys[0]
		else:
			fp = fingerprint(request.get('fingerprint', request.get('identity')))
			key = next((k for k in merge(chosen) if k['fingerprint'] == fp), None)
			require(key, 'No matching key in an enabled application.', 'KEY_NOT_FOUND')
		if action == 'getKeyInfo':
			return key
		p = next(p for p in chosen if p.id in key['providers'])
		armor = p.export(key['fingerprint'])
		require(public_blocks(armor)[0]['fingerprint'] == key['fingerprint'])
		if action.startswith('export'):
			return armor.decode()
		return {**key, 'armor': armor.decode(), 'server': 'Local ' + p.name}
	require(
		action in ('encrypt', 'sign', 'encryptAndSign', 'decrypt', 'verify', 'checkRecipientCompatibility'),
		'Unknown action.',
	)
	opts = policy(request)
	if 'protocolVersion' not in request and action in ('encrypt', 'sign', 'encryptAndSign'):
		opts.update(format='v4', legacy=True)
	return execute(request, chosen, opts)
