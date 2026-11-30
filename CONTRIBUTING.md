# Contributing

Contributions are welcome under the [CORE License](LICENSE). All distributed source changes must remain publicly available.

1. Open a bug or feature issue, unless the change is small and self-contained. Use the issue forms; blank issues are disabled.
2. Install Node.js, Python 3, and GnuPG. Run `npm install --no-package-lock`, `npm run typecheck`, `npm run build`, `npm run build:firefox`, and `npm run test:native`.
3. Test browser behavior with a disposable GnuPG keyring and test mail accounts. Never commit keys, passphrases, private messages, or generated build output.
4. Submit a pull request describing the change, how you tested it, and any provider specific limitations.

Use tabs for indentation in source files. Keep provider selectors narrow, and use text nodes for untrusted email and key data.
