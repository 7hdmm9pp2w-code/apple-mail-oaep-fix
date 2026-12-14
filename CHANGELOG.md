# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-14

### Added

- Disclaimer wrappers: some mail servers (for example Microsoft Exchange
  disclaimer rules with the fallback action "Wrap") cannot add their
  disclaimer to an encrypted message. They put it into a new, unencrypted
  message with the disclaimer as text, and Apple Mail shows only the
  disclaimer. smime-rewrap now replaces such a wrapper with the embedded
  original. The encrypted content is not touched, or it is re-wrapped if it
  uses OAEP only. The wrapper goes to the archive folder. A message counts
  as a wrapper only if it contains nothing but disclaimer text and exactly
  one S/MIME encrypted message to one of your certificates, with the same
  sender and Message-ID inside and outside.
- Candidates are found via the server's `BODYSTRUCTURE`, without
  downloading messages. A small state file (`state_file`, default
  `~/Library/Caches/smime-rewrap.state.json`) remembers per folder which
  messages have been looked at.
- Options `unwrap` (default `yes`) and `state_file` in `[general]`.

### Changed

- Log and dry-run messages say "unwrapped" or "unwrapped and rewrapped"
  where that applies. The dry-run summary now reads "N message(s) would be
  changed".
- `--retry-failed` also makes the next run look at the whole look-back
  period for disclaimer wrappers again.

## [0.2.0] - 2026-12-11

### Added

- `--init`: interactive setup assistant. It asks for the IMAP account and
  the S/MIME identities and imports `.p12`/`.pfx` exports from Keychain
  Access, including legacy exports. The extracted key is always stored
  AES-256 encrypted with a new passphrase. The assistant writes the
  configuration file (mode 0600), lets `/usr/bin/security` store the IMAP
  app password and key passphrases in the keychain, and runs the self-test.
  Passwords are passed to OpenSSL through a pipe, never on the command line.

### Changed

- README (English and German): `--init` is now the recommended setup; the
  manual steps remain as an alternative.

## [0.1.0] - 2026-12-11

First public release.

### Added

- `smime-rewrap`: finds S/MIME messages in an IMAP mailbox whose key is
  transported only with RSAES-OAEP, which Apple Mail cannot decrypt. It
  re-encrypts them to your own certificate with RSA PKCS#1 v1.5 key
  transport and stores the copy with the original headers, flags and date.
  The original goes to an archive folder.
- Cross-check before anything changes: the new object must carry PKCS#1
  v1.5 and decrypt byte-for-byte to the same content.
- Built-in DER/BER parser for recipient infos (including BER with
  indefinite length), matching by serial number or Subject Key Identifier.
- Modes `--run`, `--dry-run`, `--selftest`, `--file` (offline),
  `--retry-failed`, `--install`/`--uninstall` (LaunchAgent), one-off
  `--days`/`--folder`.
- INI configuration file (`~/.config/smime-rewrap/config.ini`) with
  multiple identities, and secrets read from the macOS keychain.
- `legacy_rewrap_headers` to recognise marker headers of an earlier setup.
- Check that the server allows custom IMAP keywords before processing a
  folder.
- `pyproject.toml` for installation with pipx (`smime-rewrap` command).
- Test suite (offline and IMAP against Dovecot) and CI on Ubuntu and macOS.

[Unreleased]: https://github.com/7hdmm9pp2w-code/apple-mail-oaep-fix/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/7hdmm9pp2w-code/apple-mail-oaep-fix/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/7hdmm9pp2w-code/apple-mail-oaep-fix/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/7hdmm9pp2w-code/apple-mail-oaep-fix/releases/tag/v0.1.0
