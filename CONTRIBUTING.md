# Contributing

Contributions are welcome under the [CORE License](LICENSE). All distributed source changes must remain publicly available.

1. Open a bug or feature issue, unless the change is small and self-contained. Use the issue forms; blank issues are disabled.
2. Install Node.js, Python 3, and GnuPG. Run `npm install --no-package-lock`, `npm run typecheck`, `npm test`, `npm run test:native`, `npm run build`, and `npm run build:firefox -- --mv3`.
3. Test browser behavior with a disposable GnuPG keyring and test mail accounts. Never commit keys, passphrases, private messages, or generated build output.
4. Submit a pull request describing the change, how you tested it, and any provider specific limitations.

Use tabs for indentation in source files. Keep provider selectors narrow, and use text nodes for untrusted email and key data.

## GitHub Actions checks

On pull requests and pushes to `main`, CI runs `npm run check:extension` once for TypeScript and the shared tests. The native workflow checks Rust formatting once and runs the connector and engine tests on macOS, Linux and Windows for x64 and ARM64. Each runner handles its own setup cases and tests its packaged connector. Windows exercises both Windows PowerShell and PowerShell 7.

Locally, `npm test` runs the shared and setup tests together. Use `npm run test:native-setup` to exercise only the shell scripts with simulated downloads.

## Releases

Set `package.json` to the release version, then publish a GitHub Release tagged `vX.Y.Z` (or `X.Y.Z`). The release reuses successful checks and connector archives from pushes to this repository's `main` branch at the exact tagged commit. It waits up to 22 minutes for pending checks. Failed checks or an Actions lookup error stop the release. If a run is missing or cancelled, the release performs the corresponding checks. Missing or expired connector archives require rebuilding and testing only the affected targets.

The release verifies all six archives, attests them and their checksums, uploads the native assets and compares each public archive with the verified bytes before packaging either extension. The release builds include the tag and verified connector digests. The workflow checks that the tag, package version and Chrome and Firefox manifest versions match. It attaches `chrome-mv3` and `firefox-mv3` ZIPs to the release. A non-prerelease also submits both builds to their extension stores. Prereleases only attach archives.

Configure these repository variables and secrets before publishing a full release:

- Chrome variables: `CHROME_PUBLISHER_ID`, `CHROME_EXTENSION_ID`.
- Chrome secrets: `CHROME_CLIENT_ID`, `CHROME_CLIENT_SECRET`, `CHROME_REFRESH_TOKEN`.
- Mozilla secrets: `AMO_API_KEY`, `AMO_API_SECRET`.
- Optional Mozilla variable: `AMO_METADATA_JSON`, a JSON object passed to `web-ext sign`.

The Firefox add-on ID is `extension@onion.email`. The workflow uploads the tagged source archive for Mozilla review. Its `.env.production` includes the release tag (`WXT_NATIVE_RELEASE`) and the JSON object of six connector archive SHA-256 digests (`WXT_NATIVE_SHA256`). Use the same values to reproduce a store build. Published connector archives must stay byte-for-byte identical for that tag. Use a new patch version to change them.

To test the copied scripts locally, run the [required GnuPG and rPGP checks](docs/native-host.md#required-engine-tests), install PyInstaller 6.22.3 in a Python 3.13 environment, then run `python scripts/package-native.py` and `python scripts/test-connector.py` from the project root. Use a disposable Windows account for the registration test.
