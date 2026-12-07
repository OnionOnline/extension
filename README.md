# Onion Email browser extension

[Privacy policy](docs/PRIVACY.md)

A WXT browser extension that detects ASCII armored OpenPGP messages and helps encrypt webmail drafts. It uses installed **GnuPG** through a native messaging host for encryption, decryption, and public-key parsing. Encryption uses GnuPG's RFC 4880 compatibility mode for interoperable OpenPGP messages. The icons are downloaded from the [Onion Email CDN](https://corecdn.info/mark/128/onion.webp). Browser manifest icons use PNG for Chromium compatibility; the popup and Settings use WebP.

## Features

- Detects armored `PGP MESSAGE` blocks on HTTPS pages, tries to decrypt the first visible message per page view by default, and provides **Show** and **Hide** controls to switch between ciphertext and plaintext. Other messages wait for a manual Show click. Decryption stays on the page unless a passphrase is needed.
- Uses the provider’s Send button and dropdown, adding an extension dropdown beside Send when the provider has no accessible Send options menu and encryption actions are available under the recipient setting. With **Show encryption actions only for @onion.email recipients** on, an `@onion.email` recipient changes the main button to **Encrypt & Send** and keeps **Send** in the dropdown, adding it if absent; without one, the button stays unchanged. With that setting off, the main button remains **Send** for every recipient and **Encrypt & Send** appears in the dropdown. The menu also includes **Encrypt**, **Encrypt with…**, **Sign message**, and **Sign & Encrypt**, while existing options such as **Schedule send** remain. When From is detected, signing requires a matching local private key. If From cannot be read, the signing window preselects the saved private key and lets you choose another; it never selects a recipient key. **Sign message** creates a cleartext OpenPGP signature. **Sign & Encrypt** puts a signature inside the ciphertext and leaves the draft for review. Recipient and body edits update the button during composition. After the entire draft body is encrypted, the native **Send** button becomes primary again and the dropdown remains available, including when encryption starts from the extension popup. Successful manual encryption does not open a confirmation dialog. If a provider has no accessible Send button, use the extension popup.
- Works with ordinary Gmail and Google Workspace Gmail, Outlook and Hotmail, Proton Mail, Yahoo Mail, Yandex Mail, GMX, and iCloud Mail pages through DOM based compose detection. See the [provider support matrix](docs/mail-providers.md) for matched hosts and feature details. These providers change their markup; use the extension popup when a compose field or recipient is not detected.
- Warns before plaintext Send to an `@onion.email` recipient. For mixed recipients, choose **Encrypt & Send** or **Send unencrypted to others**; the latter removes all `@onion.email` recipients and verifies they are gone before sending. With only `@onion.email` recipients, **Send anyway** remains available with a warning.
- Offers Encrypt Email, Decrypt Email, Encrypt Selection, and Decrypt Selection in the popup. The **Sign also** checkbox below these actions is off by default; checking it signs the selected draft text before encrypting. When From is detected, its private key is required; otherwise the signing window asks you to choose the sender’s private key, preselecting your saved key. Signing still needs a detected webmail composer. When an unsigned in-page action is unavailable, the toolkit opens with a detected draft or selection. Enter recipient emails and choose **Primary** or a specific recipient whose public key will encrypt the message. Other recipients cannot decrypt unless they hold that private key. A recipient is required for encryption. Below the message box, the toolkit searches the enabled key sources in Settings and preselects a detected key. The searchable picker also lists matching and other local public keys; a public key URL, website, or local file can be supplied instead. Your local key for the sent copy is chosen automatically. Going back clears the toolkit form; it also clears after five minutes without interaction.
- Uses your local GnuPG client and keyring. Settings lets you choose the default identity; the toolkit shows the identity used for encryption.
- Uses the key detection order in Settings. The default is local GnuPG keyring, `key=` from a compose or `mailto:` link, public keys in accessible mail attachments, WKD/direct domain files/configured key servers, then public key URLs visible in the message body. A source can be moved, removed, or added back. Every candidate must contain the recipient address. The native host parses binary and armored PGP/GPG public keys.
- Detects same-site `<link rel="pgpkey">` and `<a type="application/pgp-keys">` references. An in-page button opens an extension page to review the full fingerprint and email addresses.
- Accepts a `key=` HTTPS URL on a clicked `mailto:` link, a Gmail or Roundcube compose URL, or Microsoft's Outlook on the web compose endpoint at `outlook.office.com`. The matching public key is carried into webmail composition for 15 minutes and used when you encrypt the draft, without permanently assigning it. The Outlook interaction still needs live verification.
- Lets you add, remove, and reorder key sources and key servers, and select a default local identity.
- Checks public keys used for encryption for a changed published fingerprint, shows a toolbar badge and a Settings alert, and pauses encryption until you review the change.
- Optionally adds your selected public key as an attachment when a webmail composer exposes a file input. Check that it appears in the draft before sending.

### Webmail interface support

| Webmail | Send menu actions | Encrypt & Send button | Automatic detection of encrypted email |
| --- | :---: | :---: | :---: |
| Gmail and Google Workspace Gmail | ✓ | ✓ | ✓ |
| Proton Mail | ✓ | ✓ | ✓ |
| Outlook, Hotmail, Live | ✓ | ✓ | ✓ |
| Yahoo Mail | ✓ | ✓ | ✓ |
| Yandex Mail | ✓ | ✓ | ✓ |
| AOL Mail | ✓ | ✓ | ✓ |
| Tuta | ✓ | ✓ | ✓ |
| Zoho Mail | ✓ | ✓ | ✓ |
| VK Mail (Mail.ru) | ✓ | ✓ | ✓ |
| Fastmail | ✓ | ✓ | ✓ |
| iCloud Mail | ✓ | ✓ | ✓ |
| GMX | ◇ | ◇ | ✓ |
| Other hosts in the [full provider table](docs/mail-providers.md) | ◇ | ◇ | ✓ |

### Webmail applications

| Application | Encrypt & Send button | Encrypt draft | In-page PGP decrypt button |
| --- | :---: | :---: | :---: |
| Roundcube on a custom HTTPS domain | ✓ | ✓ | ✓ |
| Freshdesk ticket and New email pages | ✓ | ✓ | ✓ |

Roundcube is detected from its core mail page markers, not a fixed hostname. Direct compose links can carry a `key=` URL through Roundcube's draft redirect. Freshdesk is matched on the supported Freshworks domain suffixes. See the [webmail applications table](docs/mail-providers.md#webmail-applications).

✓ means the feature is supported on the listed HTTPS mail pages. ◇ means the behavior is implemented but has not been verified in that provider interaction. For the named Send-button integrations, signed-in UI and temporary armored-text and plaintext-send fixtures were checked. Freshdesk test sends were marked undelivered by Freshdesk; decryption of a real received message was not completed. The **Encrypt & Send button** appears where a supported Send button is detected, an `@onion.email` recipient is detected, and the recipient-only setting is on; with the setting off, **Send** stays primary and encryption is in the menu. If page controls are unavailable or a provider is not listed, use the popup toolkit. **Decrypt Email** and **Decrypt Selection** act on received page text, outside compose fields. Automatic detection scans visible inline ASCII armored `PGP MESSAGE` text and tries to decrypt only the first visible received message per page view when **Automatically decrypt first message** is enabled. It cannot read PGP/MIME attachments or inaccessible frames. The [full provider table](docs/mail-providers.md) lists every matched host and its limitations.

## Requirements

- Node.js for building the extension, plus Python 3 and GnuPG (`gpg`).
- An existing secret key in the GnuPG keyring. If your key currently lives only in another OpenPGP client, import it into GnuPG before using this extension.
- A browser supporting WebExtensions. Builds target Chromium MV3 and Firefox through WXT.

## Build and load

```sh
npm install --no-package-lock
npm run typecheck
npm run build
npm run build:firefox
```

Load `.output/chrome-mv3` as an unpacked extension in a Chromium browser, or `.output/firefox-mv2` in Firefox using its temporary add-on loader. Firefox 140 or newer is required. No lock files or generated output are tracked.

## Connect a local client

Native messaging requires a separate host registration. The extension cannot silently install or execute local programs. Follow the [local client bridge setup guide](docs/native-host.md) for what the bridge does, browser-specific steps, and troubleshooting. Settings displays the current extension ID and an operating-system-specific copyable setup command. After setup, the extension automatically pairs a random local credential with the host; no key entry is needed. An older host must be reinstalled once for this pairing. After installing your chosen client, paste that command into Terminal or PowerShell. For Chrome on macOS or Linux, the command has this form:

```sh
( temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/onion-email.XXXXXX")" || exit 1; trap 'rm -rf "$temp_dir"' EXIT; curl --fail --location --silent --show-error 'https://github.com/OnionOnline/extension/archive/refs/heads/main.tar.gz' -o "$temp_dir/source.tar.gz" && mkdir "$temp_dir/source" && tar -xzf "$temp_dir/source.tar.gz" -C "$temp_dir/source" --strip-components=1 && python3 "$temp_dir/source/scripts/setup-native.py" --browser chrome --extension-id YOUR_EXTENSION_ID )
```

Replace `YOUR_EXTENSION_ID` with the ID shown in Settings. Choose Chromium, Edge, or Firefox in Settings to get the matching command. The [setup guide](docs/native-host.md) also gives the Windows PowerShell and Firefox commands.

Firefox uses the stable add-on ID `extension@onion.email`. Restart the browser after registration. You can install Onion Email in several desktop browsers on the same computer. Open Settings in each browser and run its setup command using that browser's Extension ID. Each registration writes a separate browser manifest pointing to the same installed GnuPG host and keyring; extension settings and key rotation history remain separate in each browser. If an unpacked Chromium ID changes, rerun the installer with the new ID.

Installing GnuPG alone does not connect it to the browser. If Settings says the bridge is unavailable, load the actual extension build, run the installer command shown in Settings, and restart the browser. A visual preview file cannot call extension APIs. On macOS, the host also searches the usual Homebrew GnuPG paths when Chrome's GUI PATH does not include `gpg`.

On Windows, `scripts/setup-native.py` builds the host executable with PyInstaller when needed. The native host uses GnuPG on PATH. On macOS and Linux the installer registers the executable Python script directly. Generated operating system binaries stay out of the repository.

The setup command downloads a source archive into a temporary directory and removes it when setup finishes or fails. Git is not required. The helper first copies the native host into a stable user directory; the browser manifest points there, so the temporary download is not needed afterward.

## Set up keys

1. Open **Settings** from the popup. GnuPG uses its configured `default-key` unless you choose another identity there. Encryption emits RFC 4880 compatible messages. The extension does not run Broadcom PGP Command Line or Sequoia PGP; recipients using compatible OpenPGP keys can decrypt with their own client.
2. Set the key detection order and order your key servers. The default source order is **Local lookup → `key=` attribute → Key in attachment → Key servers → Key URL in message body**. Removing a source disables it for automatic lookup; the Add control restores it. The initial server list is `https://keys.openpgp.org`, `hkps://keyserver.ubuntu.com`, `hkps://pgp.surfnet.nl`, and `hkps://pgp.mailbox.org`. Existing settings containing the former Mailvelope server are updated automatically. Custom servers must expose VKS or HKP lookup over TLS; `hkps://` addresses are fetched through their HTTPS HKP endpoint.
3. Verify a recipient's full public-key fingerprint with them through another channel. Automatic lookup uses the enabled sources in order. Some VKS directories do not return a key by email until the owner verifies that address.
4. Compose a message to an `@onion.email` recipient. **Encrypt & Send** uses the primary recipient's public key and activates the provider's Send button when encryption succeeds. With multiple recipients, it first warns that the others may not be able to read the message unless they share that private key. Choose **Send encrypted to all**, **Remove other recipients**, or **Cancel**. **Encrypt draft** and the popup's **Encrypt Email** and **Encrypt Selection** actions use the same automatic key lookup. With one recipient, encryption starts immediately. With multiple recipients, choose which recipient's key to use. If no key is found, **Encrypt with…** opens for a local public key, URL, or file. A matching local key is selected automatically; the searchable list also shows every other local public key. The URL field has an icon button to paste and checks for a public key matching the recipient after you enter or paste a location. The sender identity is chosen automatically and is not shown in these dialogs.
5. Check the provider's Sent folder after **Encrypt & Send**, since a provider may reject an automated Send click. Only the message body is encrypted. Subject, addresses, attachments, and provider metadata remain outside the PGP message. If **Attach my public key** is enabled in Settings, confirm the `.asc` file appears as a draft attachment.
6. To authenticate a confidential message, choose **Sign & Encrypt** from the Send menu. GnuPG signs with the private key matching **From**, or the key you explicitly choose when From cannot be detected, then encrypts the signed result for the chosen recipient public key and your own copy. Review the encrypted draft and send it manually. With multiple recipients, choose whose public key to use; if lookup fails, choose a matching local key, URL, or file. A protected From key prompts for its passphrase; the prompt preselects your default key when it matches From and lets you choose another private key for the same From email. If From cannot be detected, the signing window preselects your saved key and lists all local private keys so you can choose the actual sender. If a detected From has no matching private key, signing stops.

## Website key discovery

Publish a public OpenPGP key on an HTTPS site with `<link rel="pgpkey" type="application/pgp-keys" href="/pgp.asc">` or `<a href="/pgp.asc" type="application/pgp-keys">Download OpenPGP public key</a>`. The extension shows an **Inspect OpenPGP key** control. Selecting it opens an extension page with the key's full fingerprint and its email addresses. Linked keys must be hosted on the same HTTPS origin as the page.

For email discovery without a page link, publish WKD in the advanced or direct `.well-known/openpgpkey/` layout. WKD serves binary OpenPGP public keys and a `policy` file. The extension also checks `https://recipient-domain/pgp.asc`, `/key.txt`, and `/.well-known/pgp-key.asc` for armored public keys. Every discovered key must contain the exact recipient address in a User ID.

To provide a key while opening a composer, add an encoded HTTPS URL in a `key` parameter:

```text
mailto:contact@example.com?key=https%3A%2F%2Fexample.com%2Fpgp.asc
https://mail.google.com/mail/?view=cm&fs=1&to=contact%40example.com&key=https%3A%2F%2Fexample.com%2Fpgp.asc
https://webmail.example.com/?_task=mail&_action=compose&_to=contact%40example.com&_subject=Hello&_body=Hello%20World&key=https%3A%2F%2Fexample.com%2Fpgp.asc
```

The extension loads the key before handing a clicked `mailto:` link to the browser's configured handler, and captures Gmail's `key` parameter at document start. Roundcube and the documented `outlook.office.com/mail/deeplink/compose?to=…` endpoint can carry the query through redirects; the key is loaded only when a visible composer contains the matching recipient. When you encrypt a matching recipient in supported browser webmail, the linked key is used according to the configured source order. A fingerprint that differs from the key previously used for that recipient pauses encryption for review. Linked keys expire after 15 minutes. If `mailto:` opens a desktop mail client, the browser extension cannot control that client's composer.

## Key rotation alerts

Public keys used for encryption are checked against published keys in the background. A changed primary fingerprint creates an alert on the extension icon and in **Settings → Key rotation alerts**. Encryption to that address pauses until you compare both full fingerprints with the recipient and choose **Use new key** or **Keep current key**. Keeping the current key suppresses that same candidate; a different candidate alerts again. **Check used keys now** runs a manual scan. Missing keys or an unreachable server do not count as a rotation, and keys are monitored after they are used for encryption.

WKD, direct domain, and key server lookups reveal the searched recipient address to each host contacted. Firefox declares this required transfer as personally identifying information. Preferences and public keys used for encryption live in browser local storage for rotation checks. The extension checks that a discovered key contains the recipient's address; the native host also checks its fingerprint.

## Scope and limitations

The extension handles ASCII armored message bodies. It does not parse PGP/MIME attachments, encrypt attachments, or add provider API integrations. Signing covers the message body only; it does not sign the subject, recipients, or attachments. **Sign & Encrypt** embeds the signature inside the ciphertext; the recipient’s OpenPGP client must verify it after decryption. Provider compose markup and keyboard send shortcuts can bypass DOM controls; the `@onion.email` warning is an aid, not a transport policy. Use the extension popup when page detection fails. Website key links are accepted only from the current HTTPS origin, and their fingerprints should be verified with the owner. Rotation checks compare primary fingerprints from available remote sources; they cannot prove key ownership or detect a new subkey under the same primary fingerprint. Automatic in-page decryption displays plaintext in the webmail page, where page scripts may read it; disable that setting if you prefer manual decryption in the extension popup. When a local client needs a passphrase, the extension asks in its own popup window (with a tab fallback) and passes it through a one-time pipe; it is not stored or placed in process arguments. The password field allows browser password-manager suggestions where supported. See the [bridge guide](docs/native-host.md#what-the-bridge-does).

Older development builds could store browser PGP keys. This version no longer reads or changes that storage. Import any needed private keys into your GnuPG keyring from your existing backups before relying on this version for decryption. An earlier Broadcom client preference is removed automatically; previous recipient key assignments are removed when settings load.

## Development

```sh
npm run dev
npm run dev:firefox
npm run test:native
```

To build the latest code and open it in a dedicated Chrome test window, run:

```sh
npm run preview:chrome
```

Every invocation builds the extension and copies it to the dedicated Chrome profile at `.wxt/chrome-preview`. The preview runner then reloads the unpacked extension so its background worker and page scripts use the same build. You can run the command again while the preview is open; it will rebuild and reload the existing preview. Save any open webmail draft and reload that tab after each build, because its previous content script no longer has a valid extension connection. To use a local OpenPGP client in this profile, register the native host with the extension ID shown in Settings.

For a visual preview that opens directly from disk, run `npm run preview:static` and open `preview/popup.html` or `preview/options.html`. The preview reads labels from your real local GnuPG keyring and lets you open and close Toolkit. Generated preview files are ignored by Git because they contain personal key identifiers; encryption and decryption require the installed extension.

See the [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md). Licensed under the [CORE License](LICENSE).
