# Connect Onion Email to GnuPG

Onion Email uses **GnuPG** (`gpg`) installed on your computer. It encrypts messages with GnuPG's [RFC 4880 compliance option](https://www.gnupg.org/documentation/manuals/gnupg/Compliance-Options.html). This mode is intended for compatibility with OpenPGP clients that support RFC 4880, including Broadcom PGP; it cannot guarantee compatibility with every key type or client version. The extension does not call Broadcom PGP Command Line or Sequoia PGP. The browser extension cannot run local programs directly, so it sends requests through a native messaging host. If Settings shows a bridge error or **Specified native messaging host not found**, register that host for the browser you are testing.

## What the bridge does

The extension sends message text and public-key data to `native/host.py` through the browser's native messaging API. The host runs `gpg` to list identities, parse public keys, encrypt, and decrypt. Its secret keys remain in the GnuPG keyring. GnuPG's local agent gets the first chance to ask for a passphrase. If it cannot, the extension asks and retries with GnuPG's [loopback file-descriptor input](https://gnupg.org/documentation/manuals/gnupg/GPG-Esoteric-Options.html). Recipient public keys are imported into a temporary GnuPG home for encryption. The `--rfc4880` option is applied when creating encrypted messages; decryption accepts formats supported by the installed GnuPG version.

The passphrase form is shown only after GnuPG reports that one is needed. Page decryption opens a small extension owned popup window, with a tab fallback if the popup cannot open. The prompt contains only a passphrase label and password field; press Enter to unlock. It closes after success and returns plaintext to the original page. The encrypted prompt session expires after five minutes. The field uses `autocomplete="current-password"`, so your browser or password manager can offer a saved entry if it supports extension pages. Onion Email cannot read a password manager vault or force autofill. The field is cleared after submission. The passphrase travels only through extension messaging to the local native host and then through a one-time standard-input pipe to GnuPG. It is not saved in extension storage, a temporary file, or a process argument. As with any entered secret, it exists briefly in the browser and host process memory while the request runs.

Onion Email does not cache passphrases or override GnuPG's cache lifetime. The local `gpg-agent` controls that separately. Its [documented defaults](https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html) are 600 seconds since the last access and a 7,200 second maximum; your agent configuration can change them. A browser password manager may retain a passphrase if you choose to save it there.

The installer writes a small native host manifest for the selected browser. It records the absolute path to the host and allows registered extension IDs (or Onion Email's fixed Firefox ID) to connect. The browser passes the caller identity to the host. Setup also marks that caller as ready to pair. The extension automatically generates a random 256-bit credential on first connection and stores it in browser local storage; the host stores only its SHA-256 hash in a user-only file beside the installed host. Every later request must match both the caller and credential. No credential is entered manually. If browser storage is cleared or the host reports an authorization mismatch, rerun setup in that browser to allow automatic pairing again. An older host must be reinstalled to support this check. This extra credential does not protect against a compromised extension or another process running as your user.

You may run setup separately for Chrome, Chromium, Edge, and Firefox; their manifests can all point to the same local host and GnuPG keyring. Open Settings in each browser to get that browser's Extension ID. It does not install GnuPG, import keys into your permanent keyring, or copy private keys. Remote public-key discovery is performed by the extension; see [README.md](../README.md#website-key-discovery) for its lookup sources.

## Before you start

1. Install GnuPG and confirm `gpg --version` and `gpg --list-secret-keys` work in Terminal or PowerShell. Create or import a key pair if needed. If your private key exists only in another client, export and import it into GnuPG using that client's supported key transfer process.
2. Install Python 3. On macOS and Linux, the setup command uses `curl` and `tar`; on Windows, it uses PowerShell's `Invoke-WebRequest` and `Expand-Archive`. It downloads a temporary archive of the [Onion Email extension source](https://github.com/OnionOnline/extension), installs the native host into a stable user directory, and removes the download after setup, including when setup fails. Git is not required.
3. Build and load the extension as described in [README.md](../README.md#build-and-load). Use the extension's actual browser window for the connection check; `preview/options.html` is a visual mockup and cannot call native messaging.

Settings shows the current extension ID and a **Copy ID** button under **Info**. When the bridge is unavailable, choose Chrome, Chromium, Edge, or Firefox in the error panel and use **Copy command**. The command can be pasted from any working directory. The browser manifest points to the installed host under your user data directory, not the temporary download.

## Chrome, Chromium, and Edge

1. Open the browser's extensions page and enable Developer mode. You can copy the ID shown for **Onion Email** from Settings.
2. Paste the command shown in Settings into Terminal, or use this example from any directory after replacing `YOUR_EXTENSION_ID` with that ID:

   ```sh
   ( temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/onion-email.XXXXXX")" || exit 1; trap 'rm -rf "$temp_dir"' EXIT; curl --fail --location --silent --show-error 'https://github.com/OnionOnline/extension/archive/refs/heads/main.tar.gz' -o "$temp_dir/source.tar.gz" && mkdir "$temp_dir/source" && tar -xzf "$temp_dir/source.tar.gz" -C "$temp_dir/source" --strip-components=1 && python3 "$temp_dir/source/scripts/setup-native.py" --browser chrome --extension-id YOUR_EXTENSION_ID )
   ```

   Use `--browser chromium` or `--browser edge` for those browsers. On Windows, copy the PowerShell command from Settings or use the example below.

3. Restart the browser, open **Onion Email Settings**, and click **Refresh keys**. The connection banner should show the GnuPG version and the number of local secret keys.

The Chrome development preview uses a separate browser profile. Use the ID shown in that preview's `chrome://extensions` page, even if you installed another copy of Onion Email in your regular profile. If an unpacked extension's ID changes, repeat step 2 with the new ID.

## Firefox

Paste the command shown in Firefox Settings into Terminal, or run this from any directory:

```sh
( temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/onion-email.XXXXXX")" || exit 1; trap 'rm -rf "$temp_dir"' EXIT; curl --fail --location --silent --show-error 'https://github.com/OnionOnline/extension/archive/refs/heads/main.tar.gz' -o "$temp_dir/source.tar.gz" && mkdir "$temp_dir/source" && tar -xzf "$temp_dir/source.tar.gz" -C "$temp_dir/source" --strip-components=1 && python3 "$temp_dir/source/scripts/setup-native.py" --browser firefox )
```

Firefox uses the extension ID `extension@onion.email`, so no ID argument is needed. Restart Firefox and click **Refresh keys** in Settings.

## Windows PowerShell

Use the PowerShell command shown in Settings. This example works from any directory after replacing `YOUR_EXTENSION_ID` with the ID shown in Settings:

```powershell
& { $tempDir=Join-Path ([System.IO.Path]::GetTempPath()) ('onion-email-' + [guid]::NewGuid().ToString('N')); try { New-Item -ItemType Directory -Path $tempDir -Force | Out-Null; $archive=Join-Path $tempDir 'source.zip'; Invoke-WebRequest -Uri 'https://github.com/OnionOnline/extension/archive/refs/heads/main.zip' -OutFile $archive -ErrorAction Stop; Expand-Archive -LiteralPath $archive -DestinationPath $tempDir -ErrorAction Stop; $setup=Join-Path $tempDir 'extension-main/scripts/setup-native.py'; if (-not (Test-Path -LiteralPath $setup)) { throw 'Onion Email setup file is missing from the downloaded archive.' }; py -3 $setup --browser chrome --extension-id YOUR_EXTENSION_ID; if ($LASTEXITCODE -ne 0) { throw 'Could not install Onion Email native host.' } } finally { Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue } }
```

The setup helper builds `native/host.exe` with PyInstaller when it is missing or older than its Python source, copies it to `%LOCALAPPDATA%\OnionEmail\NativeHost`, then registers the host and its user registry entry. It installs PyInstaller for the current user if needed. Use `--browser chromium`, `--browser edge`, or `--browser firefox` as appropriate; omit `--extension-id` for Firefox. Ensure GnuPG is available to the host on PATH.

## If the connection still fails

- **Specified native messaging host not found:** The manifest is missing for this browser, the extension ID differs, or the browser has not restarted. Run the installer with the exact browser and ID shown in Settings, then restart.
- **Native host is outdated, not paired, or credential does not match:** Rerun the setup command from this browser's Settings. The extension pairs automatically on its next connection; no key entry is needed.
- **Host path is missing:** The installed host file was removed. Rerun the setup command shown in Settings.
- **GnuPG is not installed or is not on PATH:** Check `gpg --version` and make GnuPG available to the browser's native host process. On macOS, the host also checks common Homebrew paths.
- **Connected but no secret keys:** GnuPG sees no key pair. Import or generate a key with the same user account that runs the browser, then click **Refresh keys**.
- **Decryption requests a passphrase:** The extension opens its passphrase form and retries. If GnuPG still rejects it, check that the local key pair matches the encrypted message. A password manager may or may not offer autofill on a browser extension page.

The Settings error shows a ready-to-run install command containing the current Chromium extension ID. The installer prints the manifest path it created, which helps confirm which browser received the registration. The one-line commands depend on the setup files being published in the linked GitHub repository. If you are testing an unpublished local checkout, run its `scripts/setup-native.py` by absolute path instead; it copies the host to the same stable user directory.
