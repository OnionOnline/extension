"""Bounded public packet metadata. Signature and integrity checks belong to the engines."""

import base64
import binascii
import hashlib
import re
import time

MAX_FRAME = 1024 * 1024
MAX_TEXT = 512 * 1024
FINGERPRINT = re.compile(r'(?:[A-F0-9]{40}|[A-F0-9]{64})')
EMAIL = re.compile(r'[^\s<>,@]+@[^\s<>,@]+\.[^\s<>,@]+')
ALGORITHMS = {
	1: 'RSA',
	2: 'RSA',
	3: 'RSA',
	8: 'LibrePGP Kyber',
	16: 'ElGamal',
	17: 'DSA',
	18: 'ECDH',
	19: 'ECDSA',
	22: 'EdDSA',
	25: 'X25519',
	26: 'X448',
	27: 'Ed25519',
	28: 'Ed448',
	30: 'ML-DSA-65/Ed25519',
	31: 'ML-DSA-87/Ed448',
	32: 'SLH-DSA-SHAKE-128s',
	33: 'SLH-DSA-SHAKE-128f',
	34: 'SLH-DSA-SHAKE-256s',
	35: 'ML-KEM-768/X25519',
	36: 'ML-KEM-1024/X448',
}


class Error(ValueError):
	def __init__(self, code, message):
		self.code = code
		super().__init__(message)


def require(ok, message='Invalid OpenPGP request.', code='INVALID_REQUEST'):
	if not ok:
		raise Error(code, message)


def fingerprint(value):
	require(
		isinstance(value, str) and FINGERPRINT.fullmatch(value.upper()),
		'Select a full 40- or 64-digit fingerprint.',
	)
	return value.upper()


def text_bytes(value):
	require(
		isinstance(value, str) and value and len(value.encode()) <= MAX_TEXT, 'Enter up to 512 KiB of text.'
	)
	return value.encode()


def decode64(value):
	try:
		return base64.b64decode(value, validate=True)
	except (ValueError, binascii.Error, TypeError) as exc:
		raise Error('INVALID_REQUEST', 'Invalid base64 data.') from exc


def unarmor(data, kind):
	require(isinstance(data, bytes) and 0 < len(data) <= MAX_FRAME)
	if data[0] & 128:
		return data
	begin, end = [b'-----' + marker + b' PGP ' + kind + b'-----' for marker in (b'BEGIN', b'END')]
	lines = data.strip().splitlines()
	require(
		len(lines) > 3 and lines[0] == begin and lines[-1] == end and b'' in lines,
		'Expected one armored OpenPGP block.',
	)
	start = lines.index(b'')
	require(all(b':' in line for line in lines[1:start]))
	encoded = lines[start + 1 : -1]
	if encoded and encoded[-1].startswith(b'='):
		require(len(decode64(encoded.pop()[1:])) == 3)
	return decode64(b''.join(encoded))


def packets(data, envelope=False):
	pos = 0
	for _ in range(4096):
		if pos == len(data):
			return
		first = data[pos]
		pos += 1
		require(first & 128 and pos < len(data), 'Malformed OpenPGP packet.')
		if first & 64:
			tag = first & 63
			n = data[pos]
			pos += 1
			if 192 <= n < 224:
				require(pos < len(data))
				n = (n - 192) * 256 + 192 + data[pos]
				pos += 1
			elif n == 255:
				require(pos + 4 <= len(data))
				n = int.from_bytes(data[pos : pos + 4], 'big')
				pos += 4
			elif n >= 224:
				require(envelope and tag in (8, 9, 18, 20), 'Unsupported partial packet.')
				n = len(data) - pos
		else:
			tag = (first >> 2) & 15
			count = 1 << (first & 3)
			if count == 8:
				require(envelope)
				n = len(data) - pos
			else:
				require(pos + count <= len(data))
				n = int.from_bytes(data[pos : pos + count], 'big')
				pos += count
		require(pos + n <= len(data), 'Truncated OpenPGP packet.')
		yield tag, data[pos : pos + n]
		pos += n
	raise Error('INVALID_REQUEST', 'Too many OpenPGP packets.')


def key_packet(body):
	require(
		len(body) >= 6 and body[0] in (4, 5, 6),
		'This key packet version is unsupported.',
		'UNSUPPORTED_KEY_VERSION',
	)
	version, algo = body[0], body[5]
	length = 2 if version == 4 else 4
	require(length == 4 or len(body) < 65536)
	prefix = bytes([0x99 + version - 4]) + len(body).to_bytes(length, 'big')
	digest = hashlib.sha1 if version == 4 else hashlib.sha256
	fp = digest(prefix + body).hexdigest().upper()
	return {
		'fingerprint': fp,
		'version': version,
		'algorithmId': algo,
		'algorithm': ALGORITHMS.get(algo, str(algo)),
		'created': int.from_bytes(body[1:5], 'big'),
		'expires': None,
		'revoked': False,
		'usage': '',
		'private': False,
		'hardware': False,
		'keyId': fp[-16:] if version == 4 else fp[:16],
	}


def public_armor(data):
	# A binary recipient attachment must remain byte-exact for subsequent engine inspection.
	if data.lstrip().startswith(b'-----'):
		return data.decode('ascii')
	return (
		'-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n'
		+ base64.encodebytes(data).decode('ascii')
		+ '-----END PGP PUBLIC KEY BLOCK-----\n'
	)


def public_blocks(data, inventory=False):
	require(
		0 < len(data) <= (MAX_FRAME * 4 if inventory else MAX_TEXT), 'Public key data is empty or too large.'
	)
	if data.lstrip().startswith(b'-----'):
		chunks = data.strip().split(b'-----END PGP PUBLIC KEY BLOCK-----')
		require(1 < len(chunks) <= 32 and chunks[-1] == b'')
		raw = b''.join(
			unarmor(block.strip() + b'\n-----END PGP PUBLIC KEY BLOCK-----', b'PUBLIC KEY BLOCK')
			for block in chunks[:-1]
		)
	else:
		raw = data
	blocks = []
	for tag, body in packets(raw):
		require(tag in (6, 14, 2, 13, 17), 'Only public OpenPGP certificates are accepted.')
		if tag == 6:
			require(inventory or len(blocks) < 31)
			blocks.append({**key_packet(body), 'subkeys': [], 'userIds': []})
		require(blocks, 'Missing primary public key.')
		if tag == 14:
			blocks[-1]['subkeys'].append(key_packet(body))
		elif tag == 13:
			blocks[-1]['userIds'].append(body.decode('utf-8', 'replace'))
	require(blocks)
	return blocks


def usable(part):
	return (
		not part.get('revoked')
		and not part.get('invalid')
		and (not part.get('expires') or part['expires'] > time.time())
	)


def annotate(key, provider):
	emails = []
	for label in key['userIds']:
		for addr in re.findall(r'<([^<>\s]+@[^<>\s]+)>', label) or [label]:
			if EMAIL.fullmatch(addr.strip()) and addr.strip().lower() not in emails:
				emails.append(addr.strip().lower())
	key.update(
		label=next(iter(key['userIds']), ''),
		emails=emails,
		providers=[provider.id],
		databases=[provider.database],
	)
	parts = [key, *key['subkeys']]
	key['hasSecret'] = any(x['private'] for x in parts)
	key['hardwareBacked'] = any(x['hardware'] for x in parts)
	for op, flag in [('sign', 's'), ('encrypt', 'e'), ('certify', 'c'), ('authenticate', 'a')]:
		key[op] = usable(key) and any(usable(x) and flag in x['usage'] for x in parts)
	key['pqEncryption'] = any(is_pq(x, 'e') and usable(x) and 'e' in x['usage'] for x in parts)
	key['pqSignatures'] = any(is_pq(x, 's') and usable(x) and 's' in x['usage'] for x in parts)
	return key


def is_pq(x, flag, hybrid=False):
	if flag == 'e':
		return (x['version'] == 5 and x['algorithmId'] == 8) or (
			x['version'] == 6 and x['algorithmId'] in (35, 36)
		)
	return x['version'] == 6 and x['algorithmId'] in ((30, 31) if hybrid else (30, 31, 32, 33, 34))


def message_info(text):
	raw = text_bytes(text)
	if raw.startswith(b'-----BEGIN PGP SIGNED MESSAGE-----'):
		raw = raw[raw.rfind(b'-----BEGIN PGP SIGNATURE-----') :]
	kind = b'SIGNATURE' if raw.startswith(b'-----BEGIN PGP SIGNATURE-----') else b'MESSAGE'
	recipients, signatures = [], []
	for tag, body in packets(unarmor(raw, kind), True):
		if tag == 1:
			require(len(body) >= 10 and body[0] in (3, 6))
			if body[0] == 3:
				ident, algo = body[1:9], body[9]
			else:
				n = body[1]
				require(n in (0, 21, 33) and len(body) > n + 2)
				ident, algo = body[3 : n + 2], body[n + 2]
			recipients.append(
				{'id': ident.hex().upper(), 'algorithmId': algo, 'algorithm': ALGORITHMS.get(algo, str(algo))}
			)
		elif tag == 2:
			require(len(body) > 3)
			signatures.append(
				{'version': body[0], 'algorithmId': body[2], 'algorithm': ALGORITHMS.get(body[2], str(body[2]))}
			)
		elif tag in (8, 9, 18, 20):
			break
	return {'recipients': recipients, 'signatures': signatures}
