# Contributing

Contributions are welcome under the [CORE License](LICENSE). All distributed source changes must remain publicly available.

1. Open a bug or feature issue, unless the change is small and self-contained. Use the issue forms; blank issues are disabled.
2. Install Node.js, Python 3, and GnuPG. Run `npm install --no-package-lock`, `npm run typecheck`, `npm test`, `npm run test:native`, `npm run build`, and `npm run build:firefox -- --mv3`.
3. Test browser behavior with a disposable GnuPG keyring and test mail accounts. Never commit keys, passphrases, private messages, or generated build output.
4. Submit a pull request describing the change, how you tested it, and any provider specific limitations.

Use tabs for indentation in source files. Keep provider selectors narrow, and use text nodes for untrusted email and key data.

## Releases

Set `package.json` to the release version, then publish a GitHub Release tagged `vX.Y.Z` (or `X.Y.Z`). The release calls `native-release.yml` to test and package the native host and helper on macOS, Linux and Windows for x64 and ARM64. It attests the connector archives and their checksums, uploads the native assets and compares each public archive with the build output before packaging either extension. The release workflow checks that the tag, package version, and Chrome and Firefox manifest versions match. It attaches `chrome-mv3` and `firefox-mv3` ZIPs to the release. A non-prerelease also submits both builds to their extension stores. Prereleases only attach archives.

Configure these repository variables and secrets before publishing a full release:

- Chrome variables: `CHROME_PUBLISHER_ID`, `CHROME_EXTENSION_ID`.
- Chrome secrets: `CHROME_CLIENT_ID`, `CHROME_CLIENT_SECRET`, `CHROME_REFRESH_TOKEN`.
- Mozilla secrets: `AMO_API_KEY`, `AMO_API_SECRET`.
- Optional Mozilla variable: `AMO_METADATA_JSON`, a JSON object passed to `web-ext sign`.

The Firefox add-on ID is `extension@onion.email`. The workflow uploads the tagged source archive for Mozilla review. Its `.env.production` includes the release tag (`WXT_NATIVE_RELEASE`) and the JSON object of six connector archive SHA-256 digests (`WXT_NATIVE_SHA256`). Use the same values to reproduce a store build. Published connector archives must stay byte-for-byte identical for that tag. Use a new patch version to change them.

To test the copied scripts locally, run the [required GnuPG and rPGP checks](docs/native-host.md#required-engine-tests), install PyInstaller 6.22.3 in a Python 3.13 environment, then run `python scripts/package-native.py` and `python scripts/test-connector.py` from the project root. Use a disposable Windows account for the registration test.
