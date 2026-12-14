# apple-mail-oaep-fix

[![CI](https://github.com/7hdmm9pp2w-code/apple-mail-oaep-fix/actions/workflows/ci.yml/badge.svg)](https://github.com/7hdmm9pp2w-code/apple-mail-oaep-fix/actions/workflows/ci.yml)

**English** · [Deutsch](README.de.md)

`smime-rewrap` makes S/MIME messages that Apple Mail cannot decrypt
readable again: messages whose key is transported with **RSAES-OAEP**, as
sent for example by **SEPPmail** gateways. It re-wraps them directly in your
IMAP mailbox, so they become readable on every Mac, iPhone and iPad that
uses the mailbox. The messages stay encrypted on the server, and the
sender's signature stays valid.

It also unwraps encrypted messages that the sender's mail server packed
into a new message together with its legal disclaimer, so that Apple Mail
shows only the disclaimer.

A single Python file (standard library only) plus OpenSSL 3. macOS.

## In plain words

Think of an encrypted email as a locked box with the letter inside. The
key to the box travels with it, in a small sealed envelope that only you
can open. The sender's software can seal that envelope in two ways: an
older way that every mail program understands, and a newer, somewhat more
robust way. Apple Mail only understands the older way.

Some senders, mostly companies with a central mail encryption gateway, use
only the newer way. Apple Mail then cannot get at the key, and the message
stays closed. This happens even though it was meant for you and your key
would fit.

`smime-rewrap` opens such messages once, on your own Mac. It puts the
unchanged letter into a new locked box and seals the key the way Apple Mail
understands. The new copy goes back into your mailbox, still encrypted. The
original is kept in a separate folder. From then on you can read the
message on your Mac, iPhone and iPad as usual.

A second, related case: some companies' mail servers attach a legal
disclaimer to every outgoing email. An encrypted email cannot be changed,
so the server puts the whole locked box into a new, unlocked envelope and
writes the disclaimer on it. Apple Mail shows you only that envelope.
`smime-rewrap` takes the box out and puts it back into your mailbox as it
was sent. The envelope with the disclaimer goes to the separate folder.

## Contents

- [In plain words](#in-plain-words)
- [The problem](#the-problem)
- [How it works](#how-it-works)
- [Installation](#installation)
- [Uninstalling](#uninstalling)
- [Configuration](#configuration)
- [Security](#security)
- [Troubleshooting and FAQ](#troubleshooting-and-faq)
- [Known limitations](#known-limitations)
- [Development](#development)

## The problem

An S/MIME encrypted message contains the message content encrypted with a
random session key (usually AES). That session key is in turn encrypted to
each recipient's certificate (this is the "key transport"). There are two
RSA variants for this:

- **RSA PKCS#1 v1.5**: the classic one, understood by every client.
- **RSAES-OAEP** (RFC 3560): the newer, more robust one.

Apple Mail on macOS and iOS cannot decrypt messages whose session key is
transported **only** with RSAES-OAEP, even though the content itself is
ordinary AES. The matching private key can be in your keychain; Mail still
cannot open the message.

The most common source in practice is the **SEPPmail** mail encryption
gateway. In seppmail.cloud the option is called *"Avoid RSA-OAEP for S/MIME
encryption"*. It is off by default, so OAEP is used
([SEPPmail documentation](https://docs.seppmail.com/en/09_ht_encryption_applemail-smime-rsaes-oaep.html)).
Outlook can also send OAEP.

**The real fix is on the sender's side:** they enable the SEPPmail option
above, or the equivalent setting in their software. If you can get the
sender to do that, you do not need this tool. In practice, senders often do
not change it, even when asked. `smime-rewrap` is for that case.

### Is this your problem?

In Apple Mail, select the message and choose *File › Save As…* with the
format *Raw Message Source*. Then, with OpenSSL 3 from Homebrew:

```bash
"$(brew --prefix openssl@3)/bin/openssl" cms -cmsout -print -inform SMIME -in message.eml | grep -A1 keyEncryptionAlgorithm
```

If you see `rsaesOaep (1.2.840.113549.1.1.7)` (typically with
SHA-256/MGF1-SHA-256 parameters), and no `rsaEncryption` entry for your own
certificate, this is your problem.

### Encrypted message hidden behind a disclaimer

Some organisations add a legal disclaimer to every outgoing message with a
server rule, for example a Microsoft Exchange disclaimer rule. An encrypted
message cannot be changed. With the fallback action "Wrap", the server then
creates a new, unencrypted message with the same sender, subject and
Message-ID, the disclaimer as its text and the untouched encrypted original
as an attached message (`message/rfc822`). Apple Mail shows only the
disclaimer, and the encrypted content seems to be missing.

`smime-rewrap` recognises such wrappers and replaces them with the embedded
original (see [How it works](#how-it-works)). Here, too, the real fix is
on the sender's side: their disclaimer rule should leave encrypted
messages alone.

## How it works

`smime-rewrap` runs as a LaunchAgent every 5 minutes and works directly in
the mailbox over IMAP:

1. **Search:** In the configured folders it looks for S/MIME encrypted
   messages from the last 30 days that it has not looked at yet (IMAP
   keywords `$SmimeChecked` and `$SmimeFailed`).
2. **Inspect:** A small built-in DER/BER parser reads the recipient list of
   each message and matches it against your certificates, by serial number
   or Subject Key Identifier.
3. **Decide:** If the message is not encrypted to you, or if there is a
   PKCS#1 v1.5 recipient entry for you that Apple Mail can read, it is only
   marked as checked.
4. **Decrypt:** If your entries are OAEP only, the message is decrypted
   locally with OpenSSL 3, in a private temporary directory. The key
   passphrase comes from the macOS keychain.
5. **Re-encrypt:** The identical inner message is encrypted again to your
   current certificate, with PKCS#1 v1.5 key transport and AES-256-CBC.
6. **Cross-check:** The new object must contain a PKCS#1 v1.5 entry for your
   certificate and must decrypt byte-for-byte to the same content.
   Otherwise nothing is changed.
7. **Store the copy:** The re-wrapped copy goes into the same folder with
   the original headers, flags and received date, plus an `X-Smime-Rewrap`
   header and the keywords `$SmimeRewrapped $SmimeChecked`.
8. **Archive the original:** The original is moved to the archive folder
   `SMIME-Originals`. Nothing is deleted. If a step fails, the message gets
   `$SmimeFailed` and a macOS notification is shown. It is not tried again
   until you clear the keyword with `--retry-failed`.

Because the inner message is preserved byte-for-byte, Apple Mail keeps
showing the sender's S/MIME signature as valid.

**Disclaimer wrappers** are handled in the same run. A message counts as a
wrapper only if all of this holds:

- It is `multipart/mixed`.
- Apart from exactly one attached message, it contains nothing but text
  (the disclaimer).
- The attached message is S/MIME encrypted to one of your certificates.
- Sender and Message-ID are the same inside and outside.

A message that someone forwards as an attachment has its own Message-ID and
is left alone.

The embedded original then takes the wrapper's place, with the wrapper's
flags and received date. Its encrypted content is not touched. If it uses
OAEP only, it is re-wrapped as described above. Otherwise smime-rewrap only
checks that your key opens it. The wrapper, including the disclaimer, goes
to the archive folder.

To find wrappers without downloading every message with an attachment,
smime-rewrap first asks the server only for the message structure
(`BODYSTRUCTURE`). It remembers in a small state file per folder up to
which message it has looked. Set `unwrap = no` to switch this off.

## Installation

### Requirements

- macOS (keychain, launchd and notifications are used)
- Python 3.9 or newer; the `python3` from the Xcode Command Line Tools is fine
- OpenSSL 3 from Homebrew. The LibreSSL that ships with macOS cannot do
  OAEP.
- An app password for your mail account with IMAP access
- Your S/MIME private key and certificate as PEM files on the Mac that runs
  the tool

### 1. Install OpenSSL 3 and smime-rewrap

```bash
brew install openssl@3
```

Then either install with pipx, which provides an `smime-rewrap` command:

```bash
pipx install git+https://github.com/7hdmm9pp2w-code/apple-mail-oaep-fix
```

or just download the single file and run it with `python3 smime_rewrap.py …`:

```bash
mkdir -p ~/bin && curl -fsSL -o ~/bin/smime_rewrap.py https://raw.githubusercontent.com/7hdmm9pp2w-code/apple-mail-oaep-fix/v0.3.0/smime_rewrap.py
```

The examples below use `smime-rewrap`; with the single file, use
`python3 ~/bin/smime_rewrap.py` instead.

### 2. Export your S/MIME identity

In *Keychain Access*, open *My Certificates* and select your S/MIME
identity, that is, the certificate with its private key. Choose
*File › Export Items…*, pick the format *Personal Information Exchange
(.p12)* and set an export password. If you still receive mail encrypted to
an older identity (for example an expired certificate), export it as well,
each to its own `.p12` file.

Have the app password of your mail account at hand. Create it with IMAP
access in your provider's settings.

### 3. Run the setup assistant

```bash
smime-rewrap --init
```

The assistant asks for your IMAP server, login name and folders. For each
identity, it asks for the `.p12` file, or for an existing PEM key and
certificate. Then it:

- extracts key and certificate from the `.p12` into
  `~/.config/smime-rewrap/keys/<name>/`. The key is stored AES-256
  encrypted with a new passphrase that you choose. The export password and
  the new passphrase are passed to OpenSSL through a pipe, never on the
  command line or to disk.
- writes `~/.config/smime-rewrap/config.ini` (mode 0600).
- has the macOS tool `security` store the IMAP app password and the key
  passphrases in the keychain. You type them into `security` directly, so
  you enter the new key passphrase once more there.
- runs the self-test.

Afterwards you can delete the exported `.p12` files; your identities stay
in the keychain. To set things up by hand instead, see
[Manual setup](#manual-setup-without---init).

### 4. Test, try, run, install

```bash
smime-rewrap --selftest
```

This checks OpenSSL, every identity (key readable, key matches certificate,
expiry), the IMAP login, the folders and whether the server allows custom
keywords. `--init` already ran it once; run it again after every change.
Fix every `FAIL` line first (see
[Troubleshooting](#troubleshooting-and-faq)).

```bash
smime-rewrap --dry-run
```

This shows which messages would be re-wrapped and changes nothing. To look
further back once, or into other folders:

```bash
smime-rewrap --dry-run --days 365 --folder INBOX --folder Archive
```

Then run it once for real, and finally install the LaunchAgent (every 5
minutes):

```bash
smime-rewrap --run
```

```bash
smime-rewrap --install
```

The log is written to `~/Library/Logs/smime-rewrap.log`.

To re-wrap a single saved message offline, without IMAP:

```bash
smime-rewrap --file message.eml -o message-rewrapped.eml
```

### Manual setup (without `--init`)

Instead of step 3 you can also do everything by hand.

#### a) Export key and certificate as PEM

Export your identity as a `.p12` file (step 2), then:

```bash
mkdir -p ~/.config/smime-rewrap/keys/current
chmod -R go= ~/.config/smime-rewrap
cd ~/.config/smime-rewrap/keys/current
OPENSSL="$(brew --prefix openssl@3)/bin/openssl"
"$OPENSSL" pkcs12 -in ~/Desktop/identity.p12 -clcerts -nokeys -out cert.pem
"$OPENSSL" pkcs12 -in ~/Desktop/identity.p12 -nocerts -out privatekey.pem
chmod 600 privatekey.pem
rm ~/Desktop/identity.p12
```

The second `pkcs12` command asks for a new passphrase for `privatekey.pem`.
Keep it; it goes into the keychain in step c). If OpenSSL reports an
unsupported algorithm, add `-legacy` to both `pkcs12` commands.

Keep older identities (for example an expired certificate) as additional
`[identity:…]` sections as long as you receive mail encrypted to them.

#### b) Create the configuration

```bash
curl -fsSL -o ~/.config/smime-rewrap/config.ini https://raw.githubusercontent.com/7hdmm9pp2w-code/apple-mail-oaep-fix/v0.3.0/examples/config.example.ini
open -e ~/.config/smime-rewrap/config.ini
```

At least set `[imap] host`, `user` and `folders`, and the paths in
`[identity:current]`. See [Configuration](#configuration).

**Never put passwords or passphrases into the configuration file.**

#### c) Store the secrets in the keychain

Create an app password with IMAP access in your mail provider's settings.
Then store it in the keychain. The account (`-a`) must be exactly the
`[imap] user` from the configuration:

```bash
security add-generic-password -U -a 'you@example.com' -s smime-rewrap-imap -T /usr/bin/security -w
```

If your private key has a passphrase, store it with the identity's
`keychain_account`:

```bash
security add-generic-password -U -a smime-current -s smime-rewrap-key -T /usr/bin/security -w
```

`-w` at the end makes `security` prompt for the secret, so it does not end
up in your shell history. `-T /usr/bin/security` allows the `security`
command to read the item without a dialog, which the background job needs.

## Uninstalling

```bash
smime-rewrap --uninstall
```

```bash
security delete-generic-password -s smime-rewrap-imap -a 'you@example.com'
```

```bash
security delete-generic-password -s smime-rewrap-key -a smime-current
```

```bash
pipx uninstall smime-rewrap
```

Finally, delete `~/.config/smime-rewrap` (it contains your private keys)
and, if you like, the log file. The re-wrapped copies stay readable in your
mailbox, and the originals stay in the archive folder. The IMAP keywords are
harmless and invisible in Apple Mail.

To undo a single re-wrap, move the original back from the archive folder
and delete the copy.

## Configuration

The configuration is an INI file, by default
`~/.config/smime-rewrap/config.ini`, written by `smime-rewrap --init` or by
hand. You can choose another file with
`--config FILE` or the environment variable `SMIME_REWRAP_CONFIG`. Relative
paths are resolved against the directory of the configuration file. A
commented example is in
[`examples/config.example.ini`](examples/config.example.ini).

| Section | Option | Default | Meaning |
|---|---|---|---|
| `[imap]` | `host` | (required) | IMAP server |
| | `port` | `993` | |
| | `ssl` | `yes` | implicit TLS |
| | `user` | (required) | login name; also the keychain account of the IMAP password |
| | `folders` | `INBOX` | comma-separated folders to search |
| | `archive_folder` | `SMIME-Originals` | where originals are moved to |
| | `lookback_days` | `30` | only messages from the last N days |
| | `keychain_service` | `smime-rewrap-imap` | keychain service of the IMAP password |
| `[general]` | `rewrap_identity` | first identity | identity that copies are re-encrypted to |
| | `key_keychain_service` | `smime-rewrap-key` | keychain service of key passphrases |
| | `legacy_rewrap_headers` | (empty) | additional marker headers of an earlier setup |
| | `unwrap` | `yes` | unwrap encrypted messages from disclaimer wrappers |
| | `openssl` | auto | path to OpenSSL 3 |
| | `log_file` | `~/Library/Logs/smime-rewrap.log` | |
| | `lock_file` | `~/Library/Caches/smime-rewrap.lock` | |
| | `state_file` | `~/Library/Caches/smime-rewrap.state.json` | which messages were checked for wrappers; safe to delete |
| | `notify` | `yes` | macOS notifications |
| `[launchd]` | `label` | `io.github.7hdmm9pp2w-code.smime-rewrap` | LaunchAgent label |
| | `interval` | `300` | seconds between runs |
| `[identity:NAME]` | `key` | (required) | private key, PEM |
| | `cert` | (required) | certificate, PEM |
| | `keychain_account` | (empty) | keychain account of the key passphrase; empty if the key has none |

If you migrate from an earlier, differently named setup, you can keep using
it as it is: point `keychain_service`, `key_keychain_service`,
`keychain_account`, `archive_folder` and the LaunchAgent `label` to the
existing names. List the old marker header in `legacy_rewrap_headers`.

## Security

Please read this before you use the tool.

- **Plaintext stays local.** Decryption happens only on your Mac, in a
  temporary directory with mode 0700 that is deleted right afterwards.
  Nothing leaves the computer except the newly encrypted object, which is
  stored back into your mailbox.
- **The copy uses weaker key transport.** The re-wrapped copy uses RSA
  PKCS#1 v1.5 for the key transport, which is weaker than OAEP. Attacks of
  the Bleichenbacher class need a decryption oracle, that is, a service
  that decrypts attacker-supplied messages and reveals whether the padding
  was valid. For a stored copy that only your own mail client decrypts, the
  practical risk is low. It remains a deliberate downgrade in favour of
  readability.
- **Content encryption** of the copy is AES-256-CBC, chosen for maximum
  compatibility. The original may have used AES-GCM or another mode.
- **The original is kept** unchanged in the archive folder.
- **DKIM:** The DKIM signature of the copy is no longer valid, because the
  body changed. The provider's `Authentication-Results` header from the
  time of delivery is kept. The sender's S/MIME signature inside the
  message stays valid.
- **Keys and secrets:** The private key must be on the Mac that runs the
  tool. Key passphrases and the IMAP app password are stored in the macOS
  keychain. Because the items allow `/usr/bin/security` to read them without
  a dialog, any program that runs as your user can read them too. Use a
  dedicated app password that you can revoke at any time.
- **Log and notifications** contain sender names and subjects (never
  message content). The subject of an S/MIME message is not encrypted
  anyway.

## Troubleshooting and FAQ

Start with `smime-rewrap --selftest`. The typical `FAIL` lines:

#### `OpenSSL 3 not found; the LibreSSL shipped with macOS cannot handle RSA-OAEP`

Run `brew install openssl@3`. The tool looks in the Homebrew and MacPorts
locations first. A different path can be set with `[general] openssl`.

#### `IMAP login as … failed`

- **Wrong user name:** Many providers expect the account's login name
  (often the primary address), not an alias.
- **App password without IMAP access:** Some providers let you restrict app
  passwords to certain protocols.
- Your normal account password usually does not work when two-factor
  authentication is enabled.

#### `IMAP password not found in the keychain (service …, account …)`

The keychain item is missing, or its account does not match `[imap] user`
exactly. Check with:

```bash
security find-generic-password -s smime-rewrap-imap -a 'you@example.com'
```

#### `private key not readable: no keychain item for service …, account …`

The key has a passphrase, but there is no keychain item for it. Create it
with the `security` command from the manual setup, step c).

#### `private key not readable: key has a passphrase, but keychain_account is not set`

Add `keychain_account = …` to the `[identity:…]` section and create the
keychain item.

#### `private key not readable: wrong passphrase in keychain …?`

Store the passphrase again; `-U` overwrites the item.

#### `private key does not match the certificate`

Key and certificate belong to different identities. Export them again from
the same `.p12`.

#### `folder … not found`

Use the folder name exactly as the server shows it; subfolders often need
`/` or `.` as separator. Folder names with non-ASCII characters are not
supported yet.

#### `server does not allow custom keywords`

`smime-rewrap` needs IMAP keywords to remember what it has done. Without
them it would process the same messages again on every run, so such folders
are skipped.

#### A message was marked `$SmimeFailed`

The reason is in the log. After fixing it, run `smime-rewrap
--retry-failed`. The next run then tries those messages again.

#### I see the message twice in one thread

The copy and the archived original have the same Message-ID. Some clients
show both in the same thread.

#### Where did the disclaimer go?

When smime-rewrap unwraps a disclaimer wrapper, the disclaimer stays with
the wrapper in the archive folder. The message in your inbox is the one
the sender wrote.

#### Does the copy work in Outlook, Thunderbird and others?

Yes, it is a standard S/MIME message that any S/MIME client can read. The
tool is only needed for Apple Mail, though.

## Known limitations

- Only S/MIME on the top MIME level or inside a disclaimer wrapper. A
  `.p7m` that someone forwards as an attachment is not handled.
- Folder names with non-ASCII characters (IMAP modified UTF-7) are not
  supported.
- AuthEnvelopedData (AES-GCM, RFC 5083) and KeyAgreeRecipientInfo (ECDH)
  are not handled.
- Recipients are matched by serial number or Subject Key Identifier only.
  Issuer names are not compared, which is unique in practice but could be
  added.
- The mailbox is polled every 5 minutes (IMAP IDLE would be possible), and
  only while the Mac is awake.
- The copy and the archived original share the same Message-ID (see FAQ).
- macOS only (keychain, launchd, notifications). Linux with `secret-tool`
  and a systemd timer would be a possible extension.

## Development

```bash
python3 tests/test_smime_rewrap.py -v
```

The tests generate their own CA, keys, certificates and messages for every
run; no real data is used or needed. With Dovecot installed
(`apt-get install dovecot-imapd`) they also run the full IMAP flow against
a temporary Dovecot instance; otherwise those tests are skipped. CI runs on
Ubuntu (Python 3.9 and 3.12, with Dovecot) and macOS (offline tests).

For tests only, the environment variable `SMIME_REWRAP_TEST_SECRETS`
(a JSON object `{"service|account": "secret"}`) replaces the keychain. Do
not use it for real secrets.

## License

[MIT](LICENSE)
