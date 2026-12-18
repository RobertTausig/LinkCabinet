<p align="center">
  <img src="extension/icon.svg" alt="Link Cabinet icon" width="96" height="96">
</p>

# Link Cabinet

A private, passphrase-locked collection of saved links for Firefox.

Link Cabinet keeps chosen links separate from Firefox's native bookmarks and history search. The collection is encrypted locally and, when Firefox Sync is enabled, only ciphertext is synchronized through Firefox's extension-storage API.

## Features

- Choose your own passphrase on first setup and change it later from the extension.
- Organize links into folders and search the unlocked collection.
- Add, edit, move, and delete links.
- Export encrypted backups.
- Open links in a private window on desktop.
- Copy links on Firefox for Android for opening in a private tab.
- Lock automatically after 15 minutes of inactivity or when the page closes.
- No telemetry, analytics, or developer-operated servers.
- No access to Firefox's native bookmarks or browsing history.

## Install

Firefox Add-ons listing:

https://addons.mozilla.org/en-US/firefox/addon/link-cabinet/

The extension is available for Firefox desktop and Firefox for Android.

## Privacy and security

- Titles, URLs, and folder names are encrypted with AES-256-GCM.
- Encryption keys are derived from the user's passphrase with PBKDF2-SHA-256 (600,000 iterations) and a random per-vault salt.
- Each encrypted record uses a fresh random 96-bit initialization vector.
- The passphrase is never stored or transmitted.
- Synced storage contains encrypted records, the key-derivation salt, and an encrypted verification value.
- The extension requests only `storage` and `clipboardWrite` permissions.

See [PRIVACY.md](PRIVACY.md) for the privacy policy.

## Development

The extension source is in [`extension/`](extension/).

To try it without packaging, open `about:debugging#/runtime/this-firefox` in Firefox, choose **Load Temporary Add-on**, and select `extension/manifest.json`.

Lint and package with [`web-ext`](https://extensionworkshop.com/documentation/develop/web-ext-command-reference/):

```sh
npx web-ext lint --source-dir extension
npx web-ext build --source-dir extension --artifacts-dir web-ext-artifacts
```

## License

MIT. See [LICENSE](LICENSE).

## Changelog

See [CHANGELOG.md](CHANGELOG.md).
