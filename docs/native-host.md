# Onion Email native connector

## What the bridge does

The desktop extension uses the local native messaging host `email.onion.gpg`. It discovers OpenPGP applications and routes each operation to an enabled engine. Installing the connector does not migrate, replace or delete existing OpenPGP keys. Each application retains its private keys. Browser settings and key rotation records are separate for each browser.

## Install a verified release

1. Open **Onion Email → Settings → Connection** in a desktop browser. If your copy still shows a `gh release download 0.1.4` command, update first. [0.1.4](https://github.com/OnionOnline/extension/releases/tag/0.1.4) shipped only the browser archives. Installing the GitHub CLI cannot supply the missing files.
2. In 0.1.5 or later, check **System**, choose **All detected browsers** or one browser and click **Copy script**. For an unpacked Chromium extension, copy the script from that browser so it includes the exact extension ID.
3. Paste the entire script into the shell listed below and run it as your regular user. You do not need a package manager, GitHub account, GitHub CLI, Python, or a separate setup program.
4. Restart the browser and open Settings. **Connected** confirms a successful browser exchange. Choose **Refresh applications** and check your identity's full fingerprint.

| System | Where to paste | Tools used |
| --- | --- | --- |
| macOS | Terminal, using zsh or bash | `curl`, `shasum`, `tar`, `mktemp`, `uname` |
| Linux | Terminal, using sh, bash or zsh | `curl` or `wget`, `sha256sum` or `shasum`, `tar` with gzip support, `mktemp`, `uname` |
| Windows | Windows PowerShell 5.1 or PowerShell 7 | `Invoke-WebRequest`, built-in .NET SHA-256, [Windows tar](https://learn.microsoft.com/en-us/windows/tar/) |

The script detects x64 or ARM64 and downloads the matching connector archive from the exact [release](https://github.com/OnionOnline/extension/releases). It verifies the SHA-256 digest embedded in the installed extension **before extraction**. The archive contains the native messaging host, runtime files, rPGP helper and license notices. The host registers itself for the selected browsers and checks that it starts. The script removes its temporary files, including on failure.

If the checksum fails, stop and check the version. If a minimal Linux installation lacks a required command, the script reports which tool is missing. No system packages are installed or changed.

### Optional attestation check

From a trusted checkout, use Python 3.10+ and an authenticated [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) to verify and install a native archive. Replace `TAG` with a release tag that includes native assets.

```bash
python3 -I scripts/install-release.py TAG
```

```powershell
py -3 -I scripts/install-release.py TAG
```

This verifier checks the attestation on the platform checksum manifest against the GitHub Actions identity for `OnionOnline/extension/.github/workflows/native-release.yml` and the selected tag. It verifies the archive SHA-256 and accepts only the expected files.

## Development setup

The copied script in a development build runs from the project root using the locally built `dist/onion-native-<platform>-<architecture>.tar.gz` and matching `.sha256` file. Only use files from a trusted local build. See [Contributing](../CONTRIBUTING.md#releases) for build instructions.

For source testing without an archive, use `python3 -I scripts/setup-native.py` from a reviewed checkout with Python 3.10 or later. Windows source builds use `py -3 -I scripts/setup-native.py` and require PyInstaller. Build the optional helper with `cargo build --manifest-path native/rpgp/Cargo.toml --release --locked` before running the source script.

These options apply to the source script and to the connector's `--register` command.

| Setup option | Effect |
| --- | --- |
| `--browser auto` | Default. Register detected browser families for this account. |
| `--browser all` | Explicitly write registrations for all supported families, including absent ones. |
| `--browser brave`, `--browser firefox` | Limit registration to the selected family. Use `--help` for names. |
| `--extension-id ID` | Permit that exact unpacked Chromium ID. Copy it from the installed extension. |
| `--backend auto` | Restore automatic routing. Other initial preferences are `gnupg`, `gpg`, `sequoia`, `rnp`, `rpgp`. |
| `--dry-run` | Preview registrations and executable probes without installing files. |
| `--doctor` | Inspect manifests, providers and key store access. |
| `--uninstall` | Remove owned registrations and the runtime after the last registration. Retain provider configuration and key databases. |

The default Chromium origin is `chrome-extension://pbjpjkbpnblpmknhjdejbphnkmfngnfg/`. Firefox uses `extension@onion.email`. Each browser pairs a random credential on first connection. Setup keeps existing credential hashes and permits fresh pairing for selected browsers. Reinstall after losing a browser credential. Uninstall before reinstalling to clear all pairings and authorized development IDs.

## Choose a local application

1. Open **Settings → OpenPGP applications**. Each row shows the executable version, supported key formats, public and private key counts, and PQ capabilities. Expand **Key database** for the database and executable paths.
2. Keep **Automatic** to select a compatible engine. Choose a **Preferred application** to try it first or check **Use only this application** to require it. Clear an application’s checkbox to exclude it from operations in this browser. Discovery and diagnostics can still probe its status.
3. Save settings, then choose the preferred local signing and encryption key under **Your identity**. Confirm its full fingerprint. A detected sender address must match the signing key.
4. Choose **Refresh applications** after installing an engine, connecting a token or changing keys. Discovery is cached briefly on the native port. The connector checks file changes on requests and rereads key availability before new outgoing operations.

Automatic mode considers the operation, selected identity, recipient certificates, formats, algorithms, hardware requirements and local secret keys. It favors the newest compatible GnuPG for a shared keyring. It never silently imports a recipient into a permanent database. Permanent public-key import requires the exact destination, fingerprint and explicit confirmation. Duplicate primary fingerprints of the same version share one inventory entry, even when two installations expose the same keyring. Separate keys with the same email remain distinct.

## Compatibility and test coverage

| Integration | Status | Details |
| --- | --- | --- |
| GnuPG 2.5.24 | Tested on macOS arm64 | v4 RSA and v5 LibrePGP Ed448 with Kyber/ML-KEM hybrid encryption. PQ encryption requires the runtime enforcement flag. |
| GPG Suite / MacGPG 2.2.41 | Tested on macOS arm64 | v4 round trip in a dedicated store. Its shared keyring containing a v5 certificate was unreadable. |
| Gpg4win | Implemented, Windows testing pending | GnuPG CLI discovery via local installation directories and registry. |
| GpgFrontend / GnuPG | Shared database adapter | Uses its GnuPG keyring. A GUI pointing to the same executable and database does not create another copy of each key. |
| GpgFrontend / rPGP | Direct integration unavailable | GpgFrontend 2.3.0 decrypted a v6 hybrid message from the extension. Direct access to its live rPGP store is unavailable. The connector leaves its private SQLite database untouched. See [GpgFrontend key storage](https://gpgfrontend.bktus.com/advanced/key-storage/). |
| Sequoia sq 1.5.1 | Tested on macOS arm64 | v6 Ed25519/X25519, Ed448/X448, ML-DSA-65/Ed25519 + ML-KEM-768/X25519, Modern PQ and SLH-DSA-SHAKE-128s, 128f and 256s round trips. CLI features are probed at runtime. Tested passphrase-protected software keys with the local input pipe. Where that pipe is unavailable, unlock through the native store. |
| RNP 0.18.1 | Experimental, tested on macOS arm64 | v4 RSA with matching `rnpkeys`. Combined signing and encryption requires local recipients. |
| Standalone rPGP 0.23.1 library | Experimental, tested on macOS arm64 | Separate protected store, v6 Modern PQ round trip and rejection of an unprotected secret. No direct smart-card support. |
| GopenPGP, Broadcom PGP Command Line | Unsupported | No supported adapter in this build. |

The round trips cover cleartext signing, verification, encryption with an embedded signature and decryption using disposable keys. Two-recipient v6 ML-DSA-87/Ed448 and ML-KEM-1024/X448 messages were also decrypted across Sequoia and rPGP in both directions. Exact installed builds determine available algorithms. Support for one algorithm does not establish support for all algorithms in a family.

| Browser / platform | Registration and testing |
| --- | --- |
| Chromium and Firefox | Real extension-to-host connections tested in isolated profiles on macOS arm64. Chromium also tested saving, reloading and refreshing a pinned provider and strict policy. |
| Chrome, Edge, Brave, Vivaldi, Opera | Chromium-family manifests. Derivatives may use fallback locations or restrict native messaging. Test in Settings. |
| Firefox ESR, Developer Edition, Nightly, LibreWolf, Waterfox | Shared Mozilla manifest where supported. Sandboxed and derivative builds require local verification. |
| Linux, Windows, Intel macOS | CI targets cover x64 and arm64 for Linux, Windows and macOS. Local testing here covered macOS arm64. |
| Safari, Tor Browser, mobile | No automatic integration. Safari requires separate packaging. Tor Browser protections are left intact. |

## Key formats and outgoing rules

Choose **Legacy v4 only**, **LibrePGP v5 only**, **OpenPGP v6 only** or **Automatic**. v4 fingerprints contain 40 hexadecimal digits. Both v5 and v6 contain 64. The connector checks the actual primary and subkey packets. See [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html) for OpenPGP and [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html) for the post-quantum combinations. A v4 primary with a v5 subkey may need Automatic. A LibrePGP Kyber packet and a standardized OpenPGP ML-KEM packet use different formats.

Set encryption and signature requirements separately. **Allow classical** permits compatible classical keys. **Require PQ** requires post-quantum capability for that operation. **Require hybrid PQ** requires a combined classical and post-quantum algorithm. For Modern PQ select v6 and hybrid for both, then choose **Sign & Encrypt**. A tested suite uses ML-DSA-87/Ed448 and ML-KEM-1024/X448. A hardware rule requires the relevant local private components to be hardware-backed.

A signature requirement blocks unsigned encryption. The connector checks your own copy and every recipient, validates the requested addresses and fingerprints, and checks encrypted recipient packets before returning ciphertext. Mixed primary versions, ambiguous classical/PQ encryption subkeys and mixed classical/PQ recipient groups are conservatively rejected. Ask for compatible keys or explicitly compose separate messages for each group. The connector never automatically splits delivery. Historical decryption still works with enabled keys. Decrypting old mail does not certify its sender or upgrade its protection.

## Use GpgFrontend

Download the desktop build for your platform and [verify it](https://gpgfrontend.bktus.com/appendix/code-binary-verify/). The [GpgFrontend installation guide](https://gpgfrontend.bktus.com/overview/getting-started/) covers the macOS disk image, Windows MSI and Linux AppImage. The Mac App Store Lite edition uses rPGP only.

1. In GpgFrontend, open **Edit → Settings** or **GpgFrontend → Preferences** on macOS. Go to **Keys & Engines → Key Databases**. Keep the existing database for existing keys. Use **In Profile → Add Key Database** to create a separate rPGP database for v6.
2. Select the intended database in the main window. Use **Import → File** for existing keys or **Manage Keys → New Keypair** to create one. Check fingerprints, expiry and the signing and encryption algorithms in key details.
3. For a GnuPG-backed keyring, select the corresponding GnuPG installation in extension Settings. For rPGP, **Export Public Key** gives senders a public certificate. They can select that file in the extension and encrypt without access to the recipient's secret.
4. To decrypt with an rPGP private key held only by GpgFrontend, open **Workspace → New Text Editor**, paste the complete armored message, click **Decrypt** and unlock the key locally. A v6 Ed448 primary key plus ML-KEM-1024/X448 subkey supports hybrid encryption with classical signatures. Choose the signature requirement according to the actual sender's signing key.

The extension's separate rPGP helper does not read GpgFrontend's private database. [GpgFrontend gfpipe](https://gpgfrontend.bktus.com/advanced/gfpipe/) also needs an exported package. There is no need to copy a private key to receive mail in the desktop app.

## Key servers

The default lookup order starts with **pgpkeys.eu (v6)**, **pgp.asia (v6)** and **pgp.id (v6)**, followed by keys.openpgp.org, keyserver.ubuntu.com, **pgp.surfnet.nl (v6)** and pgp.mailbox.org. The v6 markers indicate confirmed server support, independent of individual certificate availability. The four marked services reported Hockeypuck 2.4.1. See the [Hockeypuck release notes](https://github.com/hockeypuck/hockeypuck/releases) for version support.

Settings preserves customized lists. Choose **Put default servers first** and save to add these defaults before custom entries. The extension and GpgFrontend maintain separate server lists. Lookups can disclose the recipient address to the servers queried. Adding a server does not publish your keys.

## Protected rPGP import

**No keys imported yet** is normal on a new installation. Onion Email creates `~/.onion-email/rpgp` when you first save a key. GpgFrontend has a separate database. Changes and revocations do not sync between the two stores.

On macOS and Linux, each save sets both `~/.onion-email` and its `rpgp` folder to `0700` and writes new key files with mode `0600`. The helper refuses symbolic links and directories owned by another user at either level. Windows uses the folder permissions inherited from your user profile.

1. Use Onion Email 0.1.6 or later with the matching native connector. If you see **Open Connection**, run the updated setup script and restart the browser. Linux uses Zenity for confirmation. The terminal option below also works without a desktop dialog.
2. Open **Settings → OpenPGP applications → Onion Email rPGP**. Enable it and save settings. If you have restricted operations to another application, clear **Use only this application** first.
3. Click **Import key**. In the system picker, choose a single exported OpenPGP v4 or v6 public certificate or a private backup protected by a passphrase. Use an armored or binary file up to 4 MiB. All private subkeys must also be protected. Leave the original application's database in place.
4. Compare the full fingerprint in the confirmation window with a trusted copy. Confirm to save a separate local copy, or cancel to leave the store unchanged. Existing files are never replaced.
5. The key counts refresh automatically. For a private key, check the selected fingerprint and capabilities under **Your identity**, then save your preferred identity. A public certificate alone cannot sign or decrypt. The capabilities listed under each application describe the application, while **Your identity** describes the selected key.

The helper opens the file locally. Its path, contents and passphrase stay out of the import request and response. Never paste a private key into webmail, the extension or a command argument.

### Terminal alternative

On macOS, import a protected private backup with the installed helper.

```bash
"$HOME/Library/Application Support/OnionEmail/NativeHost/onion-rpgp" --import-secret < protected-backup.asc
```

Use the equivalent host directory on Linux. For Windows use Command Prompt input redirection with `onion-rpgp.exe`. Click **Refresh applications** and check the fingerprint after a terminal import. Only public-key exports are available through native messaging.

## Local configuration

| System | Per-user runtime directory |
| --- | --- |
| macOS | `~/Library/Application Support/OnionEmail/NativeHost` |
| Linux | `$XDG_DATA_HOME/onion-email-extension/native-host` or `~/.local/share/onion-email-extension/native-host` |
| Windows | `%LOCALAPPDATA%\OnionEmail\NativeHost` |

For nonstandard locations create `providers.json` there and restrict it to your account. Paths must be absolute. Substitute the actual executable and keyring directory. Leave out `home` for the application default.

```json
{
	"backend": "auto",
	"providers": [
		{
			"executable": "/opt/homebrew/bin/gpg",
			"home": "/Users/example/.gnupg"
		}
	]
}
```

Only approved program names are probed. Keep applications and their parent directories protected from untrusted writers. A browser request cannot specify an executable or key store path.

## Troubleshooting

- **Connection unavailable** — Restart the browser after installation. Run `python3 scripts/setup-native.py --doctor`. Check the exact ID, host file and current user. Rerun setup to pair again. Native messaging cannot run in a static preview.
- **No application** — Install GnuPG or Sequoia sq 1.x yourself, or configure a nonstandard path above. Check folder permissions. Flatpak and Snap browsers can require platform-specific native messaging support.
- **Key database unavailable** — Compare the two applications’ key formats. Select the compatible executable and confirm its database. Check agent and pinentry configuration for locked keys and connect any required token.
- **Incompatible recipients** — Check encryption subkeys, expiration, revocation and the outgoing rules for every recipient including yourself. Avoid changing policy without reviewing the resulting protection.
- **Report a problem** — Open **Connection diagnostics** and review **Copy sanitized report**. It excludes paths, identities, fingerprints, content and credentials. Do not send key files or passphrases.
- **Update or rollback** — Reinstall an authenticated version using its exact tag. Each affected runtime file and manifest is replaced atomically. If registration or startup validation fails, setup restores previous files and registry values.

## Protocol and development checks

Version 2 preserves the length-prefixed native messaging framing, origin check, local pairing and prior action names. Use `getCapabilities`, `listProviders`, `refreshProviders`, `listKeyDatabases`, `listKeys`, `listSecretKeys`, `getKeyInfo`, `detectKeyVersion`, `detectMessageAlgorithms`, `checkRecipientCompatibility` and `getDiagnostics` for discovery. The optional `providerId` pins an operation. Older hosts cannot enforce the new policies, so the extension refuses nondefault rules until upgraded.

Run `npm run typecheck`, `npm test`, `npm run test:native`, `npm run build` and `npm run build:firefox -- --mv3`. Conditional tests use temporary stores and skip unavailable tools. For the Rust helper use `cargo clippy --locked --all-targets -- -D warnings` in `native/rpgp`. The pinned rPGP crate is MIT or Apache-2.0. Preserve applicable third-party license notices when packaging helper binaries.

### Required engine tests

To reproduce the native release checks, install Rust, Node.js 24, Python 3.13, `gpg` and `gpgconf`. Run these commands from the repository root before packaging. Use `python` on Windows if that is the Python 3.13 executable. The Python command runs the full native suite and requires the engine checks to pass. It covers the tests in `npm run test:native`.

```sh
cargo build --locked --release --manifest-path native/rpgp/Cargo.toml --bin onion-rpgp --example test_key
cargo test --locked --release --manifest-path native/rpgp/Cargo.toml --bin onion-rpgp
python3 scripts/test-native-engines.py
npm run test:native-setup
```

Each runner must pass GnuPG signing and encryption tests and an rPGP v6 round trip. Windows also requires the LibrePGP v5 test with the pinned GnuPG build. Missing or skipped required tests fail the job. The separate Sequoia interoperability and RNP tests run when the tools are available.

The test generator creates a fresh protected ML-DSA-87/Ed448 and ML-KEM-1024/X448 key for each run. The helper imports it into a temporary profile. The generator stays out of the connector archive. The installation tests compare the installed rPGP executable byte for byte with the tested build.
