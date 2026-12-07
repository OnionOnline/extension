# Supported webmail providers

The extension uses shared page controls to find recipients, a message body, a Send button, and an attachment input. These additional webmail hosts are enabled on a best-effort basis; their signed-in layouts have not all been tested. Provider updates, embedded editors, or inaccessible frames can prevent detection. Use the popup toolkit when the Send button is unavailable or the provider is not listed.

| Provider | Webmail hosts matched | Send menu actions | Encrypt & Send button | Automatic encrypted-email detection | Encrypt detected draft | In-page PGP decrypt button | `@onion.email` send warning | Direct compose URL `key=` | Notes |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Gmail | `mail.google.com` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Supports `https://mail.google.com/mail/?view=cm&…&key=…`. |
| Google Workspace Gmail | `mail.google.com` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Same Gmail web interface; the Workspace address does not change the matched host. |
| Outlook / Hotmail / Live | `outlook.live.com` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | Native Send menu; local page fixtures confirmed the in-page decrypt control and plaintext send warning without sending mail. |
| Outlook work or school | `outlook.office.com`, `outlook.office365.com`, `outlook.cloud.microsoft` | ◇ | ◇ | ✓ | ✓ | ✓ | ✓ | ◇ | [Microsoft documents](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/registeredprotocolhandlers) `outlook.office.com/mail/deeplink/compose?to=…`; the extension accepts `key=` on that endpoint. Other listed hosts are unverified. |
| Proton Mail | `mail.proton.me`, `mail.protonmail.com` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | Verified in Proton Mail 5.0.143.7: the native Send dropdown keeps Schedule send, the compose editor accepts PGP ciphertext, and a temporary armored fixture in the received-message frame gets a Show control and passphrase prompt. Delivery and passphrase entry were not tested. Local GnuPG is separate from Proton Mail's encryption. |
| Yahoo Mail | `mail.yahoo.com` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | Native schedule menu; local page checks confirmed PGP detection and the plaintext warning. |
| Yandex Mail | `mail.yandex.com`, `mail.yandex.ru` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | Added Send dropdown; local page checks confirmed PGP detection and the plaintext warning. |
| GMX Mail | `mail.gmx.com`, `mail.gmx.net`, `mail.gmx.de` | ◇ | ◇ | ✓ | ✓ | ✓ | ✓ | ✗ | Uses generic page controls. |
| iCloud Mail | `www.icloud.com/mail`, `icloud.com/mail` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | Compose, Reply, Forward, warning, encryption, and Show/Hide checked. Encrypt & Send reached iCloud's native confirmation; delivery was not tested. Sign message and Sign & Encrypt use the local signing prompt. Key attachments are unavailable. |
| Yahoo! Japan | `mail.yahoo.co.jp` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | Separate webmail UI. |
| AOL Mail | `mail.aol.com` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | Adds a Send dropdown; local page checks confirmed the plaintext warning. |
| Tuta | `app.tuta.com` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | Adds a Send dropdown; local OpenPGP is separate from Tuta encryption. |
| Fastmail | `app.fastmail.com` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | Send dropdown includes encryption and scheduling. |
| Zoho Mail | `mail.zoho.com`, `mail.zoho.eu` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | Shared integration; EU UI tested. |
| WEB.DE | `web.de`, `www.web.de` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | Public portal shares the host; warning still requires a detected draft. |
| Mail.com | `mail.com`, `www.mail.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | Public portal shares the host. |
| mailbox.org | `app.mailbox.org` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| Posteo | `posteo.de/webmail`, `www.posteo.de/webmail` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | Scoped to webmail path. |
| Infomaniak Mail | `mail.infomaniak.com`, `ksuite.infomaniak.com/mail` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | kSuite path scoped to Mail. |
| StartMail | `mail.startmail.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| VK Mail (Mail.ru) | `vk.mail.ru` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | Adds a Send dropdown; local page checks confirmed the plaintext warning. |
| Rambler Mail | `mail.rambler.ru` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| Timeweb Mail | `mail.timeweb.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| Beget Mail | `web.beget.email` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| Naver Mail | `mail.naver.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | Korean Send label recognized. |
| Daum Mail | `mail.daum.net` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | Korean Send label recognized. |
| T-Online | `email.t-online.de` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| Orange Mail (France) | `messagerie.orange.fr` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| SFR Mail | `webmail.sfr.fr` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| freenet Mail | `mail.freenet.de` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| Libero Mail | `mail.libero.it`, `mail1.libero.it` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| WP Poczta | `poczta.wp.pl` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | Polish Send label recognized. |
| QQ Mail | `mail.qq.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| Tencent Exmail | `exmail.qq.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| NetEase Mail (163 / 126 / Yeah.net) | `mail.163.com`, `email.163.com`, `hw.mail.163.com`, `mail.126.com`, `mail.yeah.net`, `mail.netease.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| NetEase 188 Mail | `vip.188.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| NetEase Enterprise Mail | `qiye.163.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| Sina Mail | `mail.sina.cn`, `mail.sina.com.cn` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| Sohu Mail | `mail.sohu.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| Alibaba Mail (Aliyun) | `mail.aliyun.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| 139 Mail (China Mobile) | `mail.10086.cn` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| 189 Mail (China Telecom) | `mail.189.cn` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| 21CN Mail | `mail.21cn.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| TOM Mail | `mail.tom.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| 263 Mail | `mail.263.net` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| 2980 Mail | `mail.2980.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| 2925 Mail | `mail.2925.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| UKR.NET | `mail.ukr.net` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| I.UA | `mbox.i.ua` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| META Mail | `mail.meta.ua` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | |
| Rediffmail | `mail.rediff.com`, `f[digits]mail.rediff.com` | ◇ | ◇ | ✓ | ◇ | ✓ | ◇ | ✗ | Inbox hosts may be numbered; enterprise users may have custom domains. |

## Webmail applications

Roundcube may be installed on a custom domain and is recognized by page markers. Freshdesk is matched by its supported Freshworks domain suffixes and ticket paths.

| Application | Matched pages | Send menu actions | Encrypt & Send button | Automatic encrypted-email detection | Encrypt detected draft | In-page PGP decrypt button | `@onion.email` send warning | Direct compose URL `key=` | Notes |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Roundcube | HTTPS mail pages with Roundcube's core app script and `task-mail` marker | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | `?_task=mail&_action=compose&_to=…&key=…` carries a recipient key. |
| Freshdesk | HTTPS ticket pages on tenant subdomains of `myfreshworks.com`, `freshworks.com`, `freshdesk.com`, `freshchat.com`, `freshcaller.com`, and `freshservice.com` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | New email, inline Reply, Forward, and the Freshdesk send status menu were checked in Chrome. The in-page Show control was verified; completing decryption requires the local private-key passphrase. |

**Legend:** ✓ = supported on the listed HTTPS mail pages; ◇ = implemented but not verified in that provider interaction; ✗ = no provider-specific support. For the named Send-button integrations, the decrypt button and warning were checked with temporary page fixtures. Freshdesk test sends were marked undelivered by Freshdesk. **Encrypt & Send button** describes the conditional main action: with **Show encryption actions only for @onion.email recipients** on, an `@onion.email` recipient changes the main button to **Encrypt & Send** and keeps plain **Send** in the existing or extension-added menu. Without one, the button and menu remain original. With the setting off, the main action remains **Send** and **Encrypt & Send** is added to the dropdown for any recipient. Recipient and body edits update the button during composition. Once the full draft body is encrypted, the native **Send** button becomes primary again while the dropdown keeps its existing and added actions, including after encryption from the popup. When no native Send menu is available, the extension adds a dropdown beside Send only when encryption actions are enabled for the current recipients. If the Send button itself is inaccessible, use the popup toolkit. Automatic detection scans visible inline ASCII armored `PGP MESSAGE` text on any HTTPS page when enabled. PGP/MIME attachments and inaccessible frames are outside that scan.

For Outlook work or school, Microsoft's documented `outlook.office.com/mail/deeplink/compose?to=…` endpoint can carry `key=`. The extension checks the visible recipient before loading the key and preserves it through redirects or single-page navigation. The ◇ marks the unverified live Outlook interaction; other Outlook hosts are not enabled for this handoff. Gmail and Roundcube have the tested link formats shown above. A clicked `mailto:` link with `key=` still works independently of these provider-specific direct URLs.

## Features shared across providers

- **Encrypt detected draft:** In the default recipient-only mode, an `@onion.email` recipient makes the provider’s main action **Encrypt & Send**; **Send** remains in the native menu or is added if absent, alongside **Encrypt**, **Encrypt with…**, **Sign message**, and **Sign & Encrypt**. Plain **Send** retains the unencrypted-mail warning. In all-recipient mode, the main action remains **Send** and **Encrypt & Send** is added to the dropdown even for `@onion.email` recipients. Existing options such as **Schedule send** remain. The sender identity is selected automatically from the compose From address, or the saved default. It is not shown in the manual encryption dialogs. **Encrypt & Send** uses one public key, for the primary recipient, and activates the native Send button when encryption succeeds. With multiple recipients, a dialog warns that others may not be able to read the message unless they share the private key, then offers **Send encrypted to all**, **Remove other recipients**, or **Cancel**. Removal is verified before sending. **Encrypt draft**, popup **Encrypt Email**, and **Encrypt Selection** try automatic lookup directly for one recipient; with several, the user chooses whose key to use. A failed lookup opens **Encrypt with…**, which lists matching local public keys before other keys and accepts a URL or file. Check the Sent folder because a provider may reject an automated Send click. Providers without an accessible Send dropdown receive one when encryption actions are enabled for the current recipients; if the Send button is inaccessible, use the popup actions.
- **Automatic decryption:** Enabled by default in Settings. The extension tries the first visible armored received message in each page view once; other messages wait for a **Show** click. Compose editors are excluded. It adds **Show** and **Hide** controls with eye icons to switch between ciphertext and plaintext. **Hide** appears below the decrypted text. Each message keeps its own state. Popup **Decrypt Email** follows the selected or last pointed-to encrypted received message; **Decrypt Selection** requires selected PGP text outside the composer. If several received messages are present and none is identified, it asks you to select one. Decryption without a passphrase stays on the page. If a protected key needs a passphrase, **Show** opens a small extension owned popup window for entry, with a tab fallback. The prompt closes after decrypting and returns plaintext to that message on the original page. Disable the setting to decrypt only on click. Displaying plaintext in webmail exposes it to that page's scripts.
- **Attach public key:** Optional and off by default. When a detected compose window exposes a file input, the extension supplies the selected identity's `.asc` public key and triggers the page's file change event. This is a shared DOM technique, not a provider API. Check the draft attachment before sending; if the input is inaccessible, the extension tells you to attach it manually. No provider in the table has a verified attachment integration yet.
- **Sign message / Sign & Encrypt:** The Send dropdown offers both actions even without an `@onion.email` recipient. The extension popup also has a **Sign also** checkbox below its actions, off by default, for Encrypt Email and Encrypt Selection. When From is detected, signing requires a matching local private key. When From is unavailable, the signing window preselects your saved key and lets you choose another local private key for the actual sender. It never chooses a recipient key automatically. **Sign message** creates a cleartext signature. **Sign & Encrypt** signs inside the message and then encrypts for the selected recipient public key and your own copy. A protected From key prompts for its passphrase. These actions leave the draft for review without sending it.

[Gmail](https://support.google.com/mail/answer/9261412), [Outlook on the web](https://support.microsoft.com/en-us/outlook/mail/add-pictures-or-attach-files-to-emails-in-outlook), and [Yahoo Mail](https://help.yahoo.com/kb/new-mail-for-desktop/attach-insert-files-emojis-yahoo-mail-sln36719.html) document attaching a file manually; this does not establish that their current composer DOM accepts a synthetic file change event.
- **`@onion.email` warning:** When the added plain **Send** menu item or Ctrl/⌘+Enter is used with an unencrypted draft addressed to `@onion.email`, the warning offers **Encrypt & Send**. With only `@onion.email` recipients the dialog also offers **Send anyway**. With mixed recipients, it instead offers **Send unencrypted to others**, which removes every `@onion.email` recipient before sending and stops if removal cannot be verified. Multiple encrypted recipients trigger the shared-key readability warning before sending. Send labels in English, German, French, Spanish, Italian, Dutch, Czech, Slovak, Polish, Russian, Ukrainian, Chinese, Japanese, and Korean are recognized. It relies on detecting the recipient, body, and send action in the page; it is not a server-side sending rule.
- **Clicked `mailto:` link with `key=`:** On any HTTPS page, the extension can load a public key from a `mailto:` link's HTTPS `key` URL before opening the browser's configured mail handler. If that handler opens a supported browser webmail composer, the key is available for encryption for 15 minutes. A desktop mail client is outside the extension's control.
- **Recipient key lookup:** Settings controls the source order. By default, the extension checks local GnuPG keys, a `key=` link, public keys in accessible mail attachments, WKD/direct domain files/configured key servers, and finally key URLs visible in the message body. It stops at the first key whose User ID matches the recipient. Sources can be reordered, removed, and restored. An inaccessible attachment is skipped. Key rotation alerts apply across providers.
- **Popup toolkit fallback:** Encrypt Email, Decrypt Email, Encrypt Selection, and Decrypt Selection use the popup toolkit on unlisted webmail sites or when a listed provider's page action cannot run. It fills a readable draft or selection where possible. For encryption, enter recipient emails and choose **Primary** or a specific address for key lookup. Below the message box, the toolkit preselects a key found through the enabled sources in Settings, including an available `key=` link and accessible page keys. Its searchable picker also lists local public keys; a public key URL, website, or local file can be supplied instead. One public key is selected for the message, so other recipients cannot decrypt unless they hold that private key. The result can be copied into the webmail composer.
- **Site key links:** On any HTTPS page, same-origin `<link rel="pgpkey">` and `<a type="application/pgp-keys">` links can open a key review page. This is not tied to a mail provider.

## Current limits

The integration uses the web page DOM, not provider APIs. It encrypts an ordinary text message body; it does not handle PGP/MIME, encrypt attachments, sign subject lines or attachments, encrypt subject lines, or encrypt provider metadata. **Sign message** creates a cleartext OpenPGP signature; **Sign & Encrypt** puts the signature inside the ciphertext. A detected From requires a matching local key; when From cannot be read, the user must choose the sender’s private key in the signing window. Both leave sending to the user. The optional attachment setting adds only your public key as a separate file. Send shortcuts and provider controls that the extension does not recognize may bypass the warning. See the [README](../README.md#scope-and-limitations) for the overall scope and the [local client bridge guide](native-host.md) for setup.

## Provider selection

Services without a verified browser webmail UI, discontinued products, and platforms without one shared webmail host were omitted. Examples include JioMail, India.com Mail, QIP Mail, Wo Mail, 35.com Mail, and Coremail. This is a host selection decision, not a claim that every omitted email service has closed.

Representative provider documentation: [Apple iCloud Mail](https://support.apple.com/guide/icloud/mail-on-icloudcom-overview-mm6b1a17e3/1.0/icloud/1.0), [NetEase webmail entry points](https://help.mail.126.com/faqDetail.do?code=d7a5dc8471cd0c0e8b4b8f4f8e49998b374173cfe9171305fa1ce630d7f67ac2d9633665365b62ac), [WEB.DE inbox](https://hilfe.web.de/startseite/ueberblick/startseite-einrichten.html), [mail.com inbox](https://www.mail.com/blog/posts/ways-to-access-your-inbox/315/), [Naver Mail](https://help.naver.com/service/30029/contents/25697?lang=ko&osType=PC), [Timeweb webmail](https://timeweb.com/ru/docs/pochta/web-interface-timeweb-mail/).
