//! The file, its path and the confirmation dialog never cross the messaging port.
use super::{bounded, home, protected, save, LIMIT};
use pgp::{
	composed::PublicOrSecret,
	types::{KeyDetails, KeyVersion},
};
use rfd::FileDialog;
use serde_json::{json, Value};
use std::{fs, path::Path};
use zeroize::Zeroizing;

const TITLE: &str = "Import into Onion Email · rPGP";

// Keep confirmation in the same foreground application as the macOS picker.
#[cfg(target_os = "macos")]
fn confirm_import(message: &str) -> bool {
	use objc2_app_kit::{NSAlert, NSAlertFirstButtonReturn};
	use objc2_foundation::NSString;
	let alert = NSAlert::new(objc2::MainThreadMarker::new().unwrap());
	alert.setMessageText(&NSString::from_str(TITLE));
	alert.setInformativeText(&NSString::from_str(message));
	alert.addButtonWithTitle(&NSString::from_str("Import key"));
	alert.addButtonWithTitle(&NSString::from_str("Cancel"));
	alert.runModal() == NSAlertFirstButtonReturn
}

#[cfg(not(target_os = "macos"))]
fn confirm_import(message: &str) -> bool {
	use rfd::{MessageButtons, MessageDialog, MessageDialogResult};
	MessageDialog::new()
		.set_title(TITLE)
		.set_description(message)
		.set_buttons(MessageButtons::OkCancel)
		.show()
		== MessageDialogResult::Ok
}

pub fn open() -> Value {
	// This command starts from a background browser host without an AppKit event loop.
	#[cfg(target_os = "macos")]
	{
		use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};
		let app = NSApplication::sharedApplication(objc2::MainThreadMarker::new().unwrap());
		app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
		app.finishLaunching();
		if objc2::available!(macos = 14.0) {
			app.activate();
		} else {
			#[allow(deprecated)]
			app.activateIgnoringOtherApps(true);
		}
	}
	let Some(path) = FileDialog::new()
		.set_title("Import one OpenPGP key into Onion Email")
		.pick_file()
	else {
		return json!({"status":"cancelled"});
	};
	let Ok(dir) = home() else {
		return json!({"error":"store"});
	};
	import_file(&path, &dir, |kind, version, fingerprint| {
		let label = if kind == "secret" {
			"passphrase-protected private key"
		} else {
			"public certificate"
		};
		let groups = fingerprint.as_bytes().chunks(4)
			.map(|s| String::from_utf8_lossy(s)).collect::<Vec<_>>().join(" ");
		confirm_import(&format!(
			"Save a separate local copy of this v{version} {label}?\n\nCheck the full fingerprint before continuing.\n\n{groups}"
		))
	})
	.unwrap_or_else(|error| json!({"error":error}))
}

fn import_file(
	path: &Path,
	dir: &Path,
	confirm: impl FnOnce(&str, u8, &str) -> bool,
) -> Result<Value, &'static str> {
	let meta = path.symlink_metadata().map_err(|_| "read")?;
	if !meta.is_file() || meta.len() > LIMIT {
		return Err("read");
	}
	let raw = bounded(fs::File::open(path).map_err(|_| "read")?).map_err(|_| "read")?;
	let (mut entries, armor) = PublicOrSecret::from_reader_many(&raw[..]).map_err(|_| "invalid")?;
	let key = entries.next().ok_or("invalid")?.map_err(|_| "invalid")?;
	// The armor reader stops at the end of the first block.
	let begin = b"-----BEGIN PGP ";
	if entries.next().is_some()
		|| (armor.is_some() && raw.windows(begin.len()).filter(|w| *w == begin).count() != 1)
	{
		return Err("multiple");
	}
	key.verify_bindings().map_err(|_| "invalid")?;
	let (kind, version, fp) = match &key {
		PublicOrSecret::Secret(k) if !protected(k) => return Err("unprotected"),
		PublicOrSecret::Secret(k) => ("secret", k.version(), k.fingerprint()),
		PublicOrSecret::Public(k) => ("public", k.version(), k.fingerprint()),
	};
	if !matches!(version, KeyVersion::V4 | KeyVersion::V6) {
		return Err("invalid");
	}
	let version = u8::from(version);
	let fingerprint = fp.to_string().to_ascii_uppercase();
	if dir.join(format!("{fingerprint}.secret")).exists()
		|| dir.join(format!("{fingerprint}.{kind}")).exists()
	{
		return Err("duplicate");
	}
	if !confirm(kind, version, &fingerprint) {
		return Ok(json!({"status":"cancelled"}));
	}
	// Save exactly the validated key, without reopening the file after confirmation.
	let data = Zeroizing::new(
		key.to_armored_bytes(Default::default())
			.map_err(|_| "invalid")?,
	);
	if data.len() as u64 > LIMIT {
		return Err("read");
	}
	save(dir, fingerprint.clone(), kind, &data).map_err(|_| "store")?;
	Ok(json!({"status":"imported","fingerprint":fingerprint,"kind":kind,"version":version}))
}

#[cfg(test)]
mod tests {
	use super::*;
	use pgp::{
		composed::{KeyType, SecretKeyParamsBuilder, SignedSecretKey},
		ser::Serialize,
	};

	fn fixture(password: Option<&str>) -> SignedSecretKey {
		SecretKeyParamsBuilder::default()
			.version(KeyVersion::V6)
			.key_type(KeyType::Ed25519)
			.can_certify(true)
			.can_sign(true)
			.primary_user_id("fixture@example.org".into())
			.passphrase(password.map(str::to_owned))
			.build()
			.unwrap()
			.generate(&mut rand::rng())
			.unwrap()
	}

	#[test]
	fn confirm_before_creating_store_and_never_replace_a_key() {
		let tmp = tempfile::tempdir().unwrap();
		let (path, store) = (
			tmp.path().join("backup.asc"),
			tmp.path().join(".onion-email/rpgp"),
		);
		let key = fixture(Some("disposable test key"));
		let fp = key.fingerprint().to_string().to_ascii_uppercase();
		fs::write(&path, key.to_armored_string(Default::default()).unwrap()).unwrap();
		let cancelled = import_file(&path, &store, |kind, v, id| {
			assert_eq!((kind, v, id), ("secret", 6, fp.as_str()));
			false
		})
		.unwrap();
		assert_eq!(cancelled, json!({"status":"cancelled"}));
		assert!(!store.exists());
		let imported = import_file(&path, &store, |_, _, _| true).unwrap();
		assert_eq!(
			imported,
			json!({"status":"imported","version":6,"kind":"secret","fingerprint":fp})
		);
		let file = store.join(format!("{fp}.secret"));
		let before = fs::read(&file).unwrap();
		assert!(crate::keys(&store).unwrap()[&fp].1.is_some());
		assert_eq!(
			import_file(&path, &store, |_, _, _| panic!()),
			Err("duplicate")
		);
		assert_eq!(fs::read(file).unwrap(), before);
	}

	#[test]
	fn reject_invalid_or_unprotected_files_and_accept_binary_certificates() {
		let tmp = tempfile::tempdir().unwrap();
		let (path, store) = (
			tmp.path().join("key.pgp"),
			tmp.path().join(".onion-email/rpgp"),
		);
		let key = fixture(None);
		let cert = key.to_public_key();
		let armor = cert.to_armored_string(Default::default()).unwrap();
		for (bytes, error) in [
			(b"not a key".to_vec(), "invalid"),
			(key.to_bytes().unwrap(), "unprotected"),
			(armor.repeat(2).into_bytes(), "multiple"),
			(cert.to_bytes().unwrap().repeat(2), "multiple"),
			(vec![0; LIMIT as usize + 1], "read"),
		] {
			fs::write(&path, bytes).unwrap();
			assert_eq!(import_file(&path, &store, |_, _, _| panic!()), Err(error));
			assert!(!store.exists());
		}
		fs::write(&path, cert.to_bytes().unwrap()).unwrap();
		let imported = import_file(&path, &store, |_, _, _| true).unwrap();
		assert_eq!(imported["kind"], "public");
		assert!(crate::keys(&store)
			.unwrap()
			.values()
			.next()
			.unwrap()
			.1
			.is_none());
	}
}
