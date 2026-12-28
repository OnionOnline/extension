//! Isolated rPGP adapter. Secret imports stay in the local picker or --import-secret.
mod picker;

use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use pgp::{
	composed::{
		CleartextSignedMessage, Deserializable, Message, MessageBuilder, SignedPublicKey,
		SignedSecretKey,
	},
	crypto::{
		aead::{AeadAlgorithm, ChunkSize},
		hash::HashAlgorithm,
		sym::SymmetricKeyAlgorithm,
	},
	packet::{Signature, SignatureType},
	types::{ExpirationDuration, KeyDetails, KeyVersion, Password, Timestamp},
};
use serde_json::{json, Value};
use std::{
	collections::BTreeMap,
	fs,
	io::{self, Read, Write},
	path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const LIMIT: u64 = 4 * 1024 * 1024;
type Store = BTreeMap<String, (SignedPublicKey, Option<SignedSecretKey>)>;

fn bounded(reader: impl Read) -> Result<Zeroizing<Vec<u8>>> {
	let mut bytes = Zeroizing::new(Vec::new());
	reader.take(LIMIT + 1).read_to_end(&mut bytes)?;
	ensure!(bytes.len() as u64 <= LIMIT);
	Ok(bytes)
}

fn home() -> Result<PathBuf> {
	let dir = std::env::home_dir()
		.context("missing home")?
		.join(".onion-email")
		.join("rpgp");
	ensure!(!dir.is_symlink() && !dir.parent().unwrap().is_symlink());
	Ok(dir)
}

fn public(raw: &[u8]) -> Result<SignedPublicKey> {
	let key = SignedPublicKey::from_reader_single(raw)?.0;
	key.verify_bindings()?;
	ensure!(matches!(key.version(), KeyVersion::V4 | KeyVersion::V6));
	Ok(key)
}

fn secret(raw: &[u8]) -> Result<SignedSecretKey> {
	let key = SignedSecretKey::from_reader_single(raw)?.0;
	key.verify_bindings()?;
	ensure!(matches!(key.version(), KeyVersion::V4 | KeyVersion::V6));
	ensure!(protected(&key));
	Ok(key)
}

fn protected(key: &SignedSecretKey) -> bool {
	key.primary_key.secret_params().is_encrypted()
		&& key
			.secret_subkeys
			.iter()
			.all(|s| s.key.secret_params().is_encrypted())
}

#[cfg(unix)]
fn prepare_store(dir: &Path) -> Result<()> {
	use rustix::fs::{fchmod, fstat, mkdir, open, Mode, OFlags};
	use rustix::{io::Errno, process::geteuid};

	// Restrict the app directory before opening its child. Never chmod the user's home.
	ensure!(dir.ends_with(".onion-email/rpgp"));
	for path in [dir.parent().context("missing store parent")?, dir] {
		match mkdir(path, Mode::RWXU) {
			Ok(()) | Err(Errno::EXIST) => {}
			Err(e) => return Err(e.into()),
		}
		let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
		let fd = open(path, flags, Mode::empty())?;
		ensure!(fstat(&fd)?.st_uid == geteuid().as_raw());
		fchmod(&fd, Mode::RWXU)?;
	}
	Ok(())
}

fn save(dir: &Path, fingerprint: String, kind: &str, data: &[u8]) -> Result<()> {
	#[cfg(unix)]
	prepare_store(dir)?;
	#[cfg(not(unix))]
	fs::create_dir_all(dir)?;
	let mut file = tempfile::NamedTempFile::new_in(dir)?;
	#[cfg(unix)]
	rustix::fs::fchmod(
		file.as_file(),
		rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
	)?;
	file.write_all(data)?;
	file.as_file().sync_all()?;
	file.persist_noclobber(dir.join(format!("{fingerprint}.{kind}")))?;
	Ok(())
}

fn keys(dir: &Path) -> Result<Store> {
	let mut store = Store::new();
	if !dir.exists() {
		return Ok(store);
	}
	for entry in fs::read_dir(dir)?.take(1024) {
		let entry = entry?;
		if !entry.file_type()?.is_file() {
			continue;
		}
		let path = entry.path();
		let ext = path.extension().and_then(|x| x.to_str()).unwrap_or("");
		if !matches!(ext, "public" | "secret") {
			continue;
		}
		let raw = bounded(fs::File::open(&path)?)?;
		let (cert, sk) = if ext == "secret" {
			let sk = secret(&raw)?;
			(sk.to_public_key(), Some(sk))
		} else {
			(public(&raw)?, None)
		};
		let fp = cert.fingerprint().to_string().to_ascii_uppercase();
		ensure!(path.file_stem().and_then(|x| x.to_str()) == Some(fp.as_str()));
		if sk.is_some() || !store.contains_key(&fp) {
			store.insert(fp, (cert, sk));
		}
	}
	Ok(store)
}

fn part<'a>(
	key: &impl KeyDetails,
	sigs: impl Iterator<Item = &'a Signature>,
	private: bool,
	revoked: bool,
) -> Value {
	let mut usage = String::new();
	let mut expires = None;
	let mut invalid = true;
	if let Some(sig) = sigs.max_by_key(|s| s.created()) {
		let flags = sig.key_flags();
		if flags.sign() {
			usage.push('s');
		}
		if flags.encrypt_comms() || flags.encrypt_storage() {
			usage.push('e');
		}
		if flags.certify() {
			usage.push('c');
		}
		if flags.authentication() {
			usage.push('a');
		}
		if let Some(ExpirationDuration::Expiring { duration }) = sig.key_expiration_time() {
			expires = Some(u64::from(key.created_at().as_secs()) + u64::from(duration.get()));
		}
		invalid = sig.created().is_none_or(|t| t > Timestamp::now());
		if let (Some(t), Some(ExpirationDuration::Expiring { duration })) =
			(sig.created(), sig.signature_expiration_time())
		{
			invalid |= t.as_secs().saturating_add(duration.get()) <= Timestamp::now().as_secs();
		}
	}
	json!({"fingerprint":key.fingerprint().to_string().to_ascii_uppercase(),"usage":usage,"expires":expires,
		"revoked":revoked,"invalid":invalid,"private":private})
}

fn metadata(cert: &SignedPublicKey, sk: Option<&SignedSecretKey>) -> Result<Value> {
	let details = &cert.details;
	let users: Vec<_> = details
		.users
		.iter()
		.filter(|u| {
			!u.signatures.is_empty()
				&& !u
					.signatures
					.iter()
					.any(|s| s.typ() == Some(SignatureType::CertRevocation))
		})
		.collect();
	let signatures = details.direct_signatures.iter().chain(
		users
			.iter()
			.flat_map(|u| u.signatures.iter())
			.filter(|_| cert.version() == KeyVersion::V4),
	);
	let mut row = part(
		&cert.primary_key,
		signatures,
		sk.is_some(),
		!details.revocation_signatures.is_empty(),
	);
	row["userIds"] = json!(users
		.iter()
		.map(|u| String::from_utf8_lossy(u.id.id()))
		.collect::<Vec<_>>());
	row["armor"] = json!(cert.to_armored_string(Default::default())?);
	row["subkeys"] = Value::Array(
		cert.public_subkeys
			.iter()
			.map(|k| {
				let private = sk.is_some_and(|s| {
					s.secret_subkeys
						.iter()
						.any(|p| p.key.fingerprint() == k.key.fingerprint())
				});
				let revoked = k
					.signatures
					.iter()
					.any(|s| s.typ() == Some(SignatureType::SubkeyRevocation));
				part(
					&k.key,
					k.signatures
						.iter()
						.filter(|s| s.typ() == Some(SignatureType::SubkeyBinding)),
					private,
					revoked,
				)
			})
			.collect(),
	);
	Ok(row)
}

fn usable(row: &Value, op: char) -> bool {
	!row["revoked"].as_bool().unwrap_or(true)
		&& !row["invalid"].as_bool().unwrap_or(true)
		&& row["expires"]
			.as_u64()
			.is_none_or(|t| t > u64::from(Timestamp::now().as_secs()))
		&& row["usage"].as_str().is_some_and(|s| s.contains(op))
}

fn run(req: Value) -> Result<Value> {
	let op = req["operation"].as_str().context("operation")?;
	if op == "capabilities" {
		return Ok(
			json!({"name":"onion-rpgp","version":env!("CARGO_PKG_VERSION"),"versions":[4,6],"pqc":true,"keyPicker":true,
			"algorithms":["RSA","Ed25519/X25519","Ed448/X448","ML-DSA-65/Ed25519","ML-DSA-87/Ed448","ML-KEM-768/X25519","ML-KEM-1024/X448","SLH-DSA"]}),
		);
	}
	let dir = home()?;
	let text = req["text"].as_str().unwrap_or_default();
	let identity = req["identity"].as_str().unwrap_or_default();
	if op == "inspect" {
		return metadata(
			&public(&STANDARD.decode(req["data"].as_str().context("data")?)?)?,
			None,
		);
	}
	if op == "import" {
		let cert = public(text.as_bytes())?;
		save(
			&dir,
			cert.fingerprint().to_string().to_ascii_uppercase(),
			"public",
			cert.to_armored_string(Default::default())?.as_bytes(),
		)?;
		return Ok(json!(true));
	}
	let store = keys(&dir)?;
	let pw = Password::from(req["password"].as_str().unwrap_or_default());
	let mut rng = rand::rng();
	match op {
		"list" => Ok(Value::Array(
			store
				.values()
				.map(|(cert, sk)| metadata(cert, sk.as_ref()))
				.collect::<Result<_>>()?,
		)),
		"export" => Ok(json!(store
			.get(identity)
			.context("key")?
			.0
			.to_armored_string(Default::default())?)),
		"verify" => {
			let msg = CleartextSignedMessage::from_string(text)?.0;
			for (fp, (cert, _)) in &store {
				if !identity.is_empty() && fp != identity {
					continue;
				}
				let row = metadata(cert, None)?;
				let valid = (usable(&row, 's') && msg.verify(&cert.primary_key).is_ok())
					|| cert.public_subkeys.iter().enumerate().any(|(i, k)| {
						usable(&row["subkeys"][i], 's') && msg.verify(&k.key).is_ok()
					});
				if valid {
					return Ok(json!({"valid":true,"fingerprint":fp}));
				}
			}
			bail!("signature")
		}
		"decrypt" => {
			for sk in store.values().filter_map(|(_, s)| s.as_ref()) {
				let msg = Message::from_armor(text.as_bytes())?.0;
				if let Ok(mut clear) = msg.decrypt(&pw, sk) {
					if clear.is_compressed() {
						clear = clear.decompress()?;
					}
					let bytes = bounded(clear)?;
					return Ok(json!(std::str::from_utf8(&bytes)?));
				}
			}
			bail!("decrypt")
		}
		"sign" | "encrypt" | "encryptAndSign" => {
			let mut builder = MessageBuilder::from_bytes("", text.as_bytes().to_vec());
			if op != "encrypt" {
				let (cert, sk) = store.get(identity).context("identity")?;
				let sk = sk.as_ref().context("private")?;
				let row = metadata(cert, Some(sk))?;
				let sub = sk.secret_subkeys.iter().find(|k| {
					row["subkeys"].as_array().unwrap().iter().any(|s| {
						s["fingerprint"] == k.key.fingerprint().to_string().to_ascii_uppercase()
							&& usable(s, 's')
					})
				});
				if op == "sign" {
					let signed = if let Some(sub) = sub {
						CleartextSignedMessage::sign(&mut rng, text, &sub.key, &pw)?
					} else {
						ensure!(usable(&row, 's'));
						CleartextSignedMessage::sign(&mut rng, text, &sk.primary_key, &pw)?
					};
					return Ok(json!(signed.to_armored_string(Default::default())?));
				}
				if let Some(sub) = sub {
					builder.sign(&sub.key, pw, HashAlgorithm::Sha512);
				} else {
					ensure!(usable(&row, 's'));
					builder.sign(&sk.primary_key, pw, HashAlgorithm::Sha512);
				}
			}
			let certs = req["recipients"]
				.as_array()
				.context("recipients")?
				.iter()
				.map(|c| public(c.as_str().context("armor")?.as_bytes()))
				.collect::<Result<Vec<_>>>()?;
			ensure!(!certs.is_empty());
			macro_rules! encrypt {
				($builder:expr) => {{
					let mut encrypted = $builder;
					for cert in &certs {
						ensure!(cert.version() == certs[0].version());
						let row = metadata(cert, None)?;
						let sub = cert
							.public_subkeys
							.iter()
							.enumerate()
							.find(|(i, _)| usable(&row["subkeys"][*i], 'e'));
						if let Some((_, k)) = sub {
							encrypted.encrypt_to_key(&mut rng, &k.key)?;
						} else {
							ensure!(usable(&row, 'e'));
							encrypted.encrypt_to_key(&mut rng, &cert.primary_key)?;
						}
					}
					Ok(json!(
						encrypted.to_armored_string(&mut rng, Default::default())?
					))
				}};
			}
			if certs[0].version() == KeyVersion::V6 {
				encrypt!(builder.seipd_v2(
					&mut rng,
					SymmetricKeyAlgorithm::AES256,
					AeadAlgorithm::Ocb,
					ChunkSize::default()
				))
			} else {
				encrypt!(builder.seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256))
			}
		}
		_ => bail!("operation"),
	}
}

fn import_secret() -> Result<()> {
	let key = secret(&bounded(io::stdin())?)?;
	// Re-serialize the checked key, discarding any trailing input.
	let armored = Zeroizing::new(key.to_armored_string(Default::default())?);
	save(
		&home()?,
		key.fingerprint().to_string().to_ascii_uppercase(),
		"secret",
		armored.as_bytes(),
	)
}

fn main() {
	std::panic::set_hook(Box::new(|_| {}));
	if std::env::args().nth(1).as_deref() == Some("--import-key") {
		println!("{}", picker::open());
		return;
	}
	if std::env::args().nth(1).as_deref() == Some("--import-secret") {
		if import_secret().is_err() {
			eprintln!("Import refused. Supply one protected OpenPGP key with a new fingerprint.");
			std::process::exit(1);
		}
		return;
	}
	let request =
		bounded(io::stdin()).and_then(|bytes| Ok(serde_json::from_slice::<Value>(&bytes)?));
	let need_pw = request.as_ref().is_ok_and(|r| {
		matches!(
			r["operation"].as_str(),
			Some("sign" | "encryptAndSign" | "decrypt")
		) && r["password"].is_null()
	});
	let response = match request.and_then(run) {
		Ok(result) => json!({"result":result}),
		Err(_) if need_pw => json!({"error":"PASSPHRASE_REQUIRED"}),
		Err(_) => json!({"error":"OPERATION_FAILED"}),
	};
	println!("{response}");
}

#[cfg(all(unix, test))]
mod permission_tests {
	use super::*;
	use std::os::unix::fs::{symlink, PermissionsExt};

	fn mode(path: &Path) -> u32 {
		path.metadata().unwrap().permissions().mode() & 0o7777
	}

	#[test]
	fn new_and_existing_stores_are_private() -> Result<()> {
		let home = tempfile::tempdir()?;
		let parent = home.path().join(".onion-email");
		let dir = parent.join("rpgp");
		let original = mode(home.path());
		for kind in ["public", "secret"] {
			save(&dir, "fixture".into(), kind, b"test")?;
			assert_eq!(mode(home.path()), original);
			assert_eq!(mode(&parent), 0o700);
			assert_eq!(mode(&dir), 0o700);
			assert_eq!(mode(&dir.join(format!("fixture.{kind}"))), 0o600);
			if kind == "public" {
				fs::set_permissions(&parent, fs::Permissions::from_mode(0o755))?;
				fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
			}
		}
		Ok(())
	}

	#[test]
	fn never_follow_store_symlinks() -> Result<()> {
		for link_parent in [true, false] {
			let home = tempfile::tempdir()?;
			let parent = home.path().join(".onion-email");
			let dir = parent.join("rpgp");
			let other = home.path().join("other");
			fs::create_dir(&other)?;
			fs::set_permissions(&other, fs::Permissions::from_mode(0o755))?;
			if link_parent {
				symlink(&other, &parent)?;
			} else {
				fs::create_dir(&parent)?;
				symlink(&other, &dir)?;
			}
			assert!(save(&dir, "fixture".into(), "secret", b"test").is_err());
			assert_eq!(mode(&other), 0o755);
			assert!(other.read_dir()?.next().is_none());
		}
		Ok(())
	}
}
