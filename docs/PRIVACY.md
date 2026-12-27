# Onion Email extension privacy policy

Last updated: December 4, 2026

Onion Email helps users encrypt, sign, and decrypt OpenPGP message bodies in browser-based email. It uses a separately installed local native messaging host and the user's OpenPGP key store. This policy applies to the Onion Email browser extension and its native host.

## Data handled

- **Messages and website content:** The extension reads visible ASCII-armored PGP messages and supported webmail drafts or selections so it can decrypt, encrypt, or sign the message body. It may read recipient and sender email addresses needed to select keys and show the correct controls. The message body is sent to the local native host for OpenPGP processing. The extension does not send message bodies to an Onion Email server. When the user sends an email, the selected webmail provider handles the resulting draft under that provider's own practices.
- **Local keys and passphrases:** Private keys remain in the user's local OpenPGP key store. When a passphrase is needed, the extension sends it to the local native host, which passes it to the selected application through a temporary input pipe. The extension does not store passphrases or place them in process arguments. The native host stores a hash of the local pairing credential to authorize browser requests.
- **Public-key discovery:** To find or verify a recipient's public key, the extension can contact a configured key server, the recipient domain's Web Key Directory or public-key files, or a public-key URL selected by the user or found on a page. These requests may reveal the searched recipient email address, the requested URL, and the user's IP address to the contacted server. Users can change the lookup sources and servers in Settings.
- **Browser storage:** The extension stores preferences, the selected local identity, public keys previously used for encryption, fingerprint rotation alerts, and a local native-host pairing credential. Temporary browser session storage holds short-lived compose-link data and signing or decryption session data. The extension does not use browser sync storage for these records.
- **Clipboard:** The extension reads clipboard text only after the user activates a Paste control. The text is used for the requested message or public-key URL action.

## Sharing and use

The extension uses data only to provide and maintain its OpenPGP features. It does not sell user data, use it for advertising, or send analytics to the publisher. Message contents and passphrases are processed locally by the browser extension, native host, and the selected OpenPGP application. Public-key lookup requests go to the selected or configured third-party key sources described above. If the user chooses in-page decryption, plaintext is displayed on the current webmail page and may be accessible to that page's scripts; users can disable automatic in-page decryption in Settings.

The use of information received from Google APIs will adhere to the Chrome Web Store User Data Policy, including the Limited Use requirements.

## Retention and controls

Preferences and key rotation records remain in browser local storage until the user clears extension data or removes the extension. Temporary sessions expire or are cleared after use. The user's OpenPGP key store and local native host installation are separate from the browser extension and are not removed automatically when the extension is uninstalled. Users can change key lookup sources, key servers, and automatic decryption in Settings.

For privacy questions, contact [contact@onion.email](mailto:contact@onion.email).

The connector discovers local OpenPGP applications and key databases. The application choice, disabled applications and outgoing security rules stay in this browser. The optional rPGP helper accepts a passphrase-protected secret backup only through an explicit local command and keeps the separate copy on this computer. Removing the extension or the host preserves the key stores. The diagnostics copy button excludes key identities, paths, credentials and message bodies.
