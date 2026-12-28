//! Generate a disposable protected key for the connector tests. Never packaged with the host.
use anyhow::{ensure, Result};
use pgp::{
	composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder},
	types::KeyVersion,
};
use std::io::{self, IsTerminal, Read};

fn main() -> Result<()> {
	ensure!(!io::stdin().is_terminal() && !io::stdout().is_terminal());
	let mut password = String::new();
	io::stdin().read_to_string(&mut password)?;
	ensure!(!password.is_empty());
	let encryption = SubkeyParamsBuilder::default()
		.version(KeyVersion::V6)
		.key_type(KeyType::MlKem1024X448)
		.can_encrypt(EncryptionCaps::All)
		.passphrase(Some(password.clone()))
		.build()?;
	let key = SecretKeyParamsBuilder::default()
		.version(KeyVersion::V6)
		.key_type(KeyType::MlDsa87Ed448)
		.can_certify(true)
		.can_sign(true)
		.primary_user_id("Fixture <fixture@example.org>".into())
		.feature_seipd_v2(true)
		.passphrase(Some(password))
		.subkey(encryption)
		.build()?
		.generate(&mut rand::rng())?;
	print!("{}", key.to_armored_string(Default::default())?);
	Ok(())
}
