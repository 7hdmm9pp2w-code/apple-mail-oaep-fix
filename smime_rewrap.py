#!/usr/bin/env python3
"""
smime-rewrap: make RSA-OAEP encrypted S/MIME mail readable in Apple Mail.

Apple Mail (macOS and iOS) cannot decrypt S/MIME messages whose content
encryption key is transported with RSAES-OAEP (RFC 3560) instead of RSA
PKCS#1 v1.5. smime-rewrap finds such messages in your IMAP mailbox, decrypts
them locally with OpenSSL 3, re-encrypts the identical inner message to your
own certificate with PKCS#1 v1.5 key transport and stores the copy in the
same folder with the original headers, flags and date. The original is moved
to an archive folder; nothing is deleted.

The inner message (including the sender's S/MIME signature) is kept
byte-for-byte, so Apple Mail still shows the signature as valid. The message
stays encrypted on the server.

Some mail servers cannot add their disclaimer to an encrypted message and
wrap it instead: a new, unencrypted message with the disclaimer text and the
encrypted original as an attached message. Apple Mail then shows only the
disclaimer. smime-rewrap unwraps such messages (and re-wraps the embedded
one if it uses RSAES-OAEP). The wrapper goes to the archive folder.

Requirements: Python 3.9+ (standard library only) and OpenSSL 3
(brew install openssl@3; the LibreSSL shipped with macOS cannot do OAEP).

Configuration: ~/.config/smime-rewrap/config.ini, created by
`smime-rewrap --init` (or by hand, see examples/config.example.ini).
Passwords and passphrases live in the macOS keychain, never in the
configuration file.

IMAP keywords used for bookkeeping (invisible in Apple Mail):
  $SmimeChecked    checked, nothing (more) to do
  $SmimeRewrapped  copy created by smime-rewrap
  $SmimeFailed     decryption failed; not retried until the keyword is
                   removed (see --retry-failed)
"""

from __future__ import annotations

import argparse
import base64
import configparser
import datetime
import email
import email.policy
import email.utils
import fcntl
import getpass
import imaplib
import json
import logging
import os
import plistlib
import quopri
import re
import shutil
import ssl
import subprocess
import sys
import tempfile

__version__ = "0.3.0"

DEFAULT_LAUNCHD_LABEL = "io.github.7hdmm9pp2w-code.smime-rewrap"
CONFIG_ENV = "SMIME_REWRAP_CONFIG"
# For the test suite only: JSON object {"service|account": "secret"} that
# replaces the keychain completely. Never use it for real secrets.
TEST_SECRETS_ENV = "SMIME_REWRAP_TEST_SECRETS"

KW_CHECKED = "$SmimeChecked"
KW_REWRAPPED = "$SmimeRewrapped"
KW_FAILED = "$SmimeFailed"
REWRAP_HEADER = "X-Smime-Rewrap"

OID_ENVELOPED = bytes.fromhex("2a864886f70d010703")
OID_RSA = bytes.fromhex("2a864886f70d010101")
OID_OAEP = bytes.fromhex("2a864886f70d010107")
OID_SKI = bytes.fromhex("551d0e")

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

log = logging.getLogger("smime-rewrap")


class RewrapError(Exception):
    pass


# ----------------------------------------------------------------------------
#  Configuration
# ----------------------------------------------------------------------------
# section -> option -> (internal key, type, default)
SCHEMA = {
    "imap": {
        "host": ("imap_host", "str", ""),
        "port": ("imap_port", "int", 993),
        "ssl": ("imap_ssl", "bool", True),
        "user": ("imap_user", "str", ""),
        "folders": ("folders", "list", ["INBOX"]),
        "archive_folder": ("archive_folder", "str", "SMIME-Originals"),
        "lookback_days": ("lookback_days", "int", 30),
        "keychain_service": ("imap_keychain_service", "str",
                             "smime-rewrap-imap"),
    },
    "general": {
        "rewrap_identity": ("rewrap_identity", "str", ""),
        "key_keychain_service": ("key_keychain_service", "str",
                                 "smime-rewrap-key"),
        "legacy_rewrap_headers": ("legacy_rewrap_headers", "list", []),
        "unwrap": ("unwrap", "bool", True),
        "openssl": ("openssl", "path", ""),
        "log_file": ("log_file", "path", "~/Library/Logs/smime-rewrap.log"),
        "lock_file": ("lock_file", "path",
                      "~/Library/Caches/smime-rewrap.lock"),
        "state_file": ("state_file", "path",
                       "~/Library/Caches/smime-rewrap.state.json"),
        "notify": ("notify", "bool", True),
    },
    "launchd": {
        "label": ("launchd_label", "str", DEFAULT_LAUNCHD_LABEL),
        "interval": ("interval_seconds", "int", 300),
    },
}
IDENTITY_OPTIONS = ("key", "cert", "keychain_account")
POSITIVE_INTS = ("imap_port", "lookback_days", "interval_seconds")

CONFIG: dict = {}


def default_config_path() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or \
        os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "smime-rewrap", "config.ini")


def _path(value: str, base: str) -> str:
    """Expand ~ and resolve relative paths against the config directory."""
    if not value:
        return ""
    p = os.path.expanduser(value.strip())
    if not os.path.isabs(p):
        p = os.path.join(base, p)
    return os.path.normpath(p)


def _list(value: str) -> list:
    return [x.strip() for x in re.split(r"[,\n]", value) if x.strip()]


def load_config(path: str, must_exist: bool = True) -> dict:
    """Read the INI file at path into the global CONFIG and return it."""
    path = os.path.abspath(os.path.expanduser(path))
    base = os.path.dirname(path)
    cp = configparser.ConfigParser(interpolation=None,
                                   inline_comment_prefixes=("#", ";"))
    exists = os.path.exists(path)
    if exists:
        try:
            with open(path, encoding="utf-8") as f:
                cp.read_file(f)
        except (configparser.Error, UnicodeDecodeError) as e:
            raise RewrapError("cannot parse %s: %s" % (path, e))
    elif must_exist:
        raise RewrapError(
            "config file not found: %s (start from "
            "examples/config.example.ini, or pass --config)" % path)

    cfg = {"config_path": path}
    for section, options in SCHEMA.items():
        for opt, (key, kind, default) in options.items():
            if not cp.has_option(section, opt):
                cfg[key] = _path(default, base) if kind == "path" else default
                continue
            raw = cp.get(section, opt)
            try:
                if kind == "int":
                    cfg[key] = int(raw)
                elif kind == "bool":
                    cfg[key] = cp.getboolean(section, opt)
                elif kind == "list":
                    cfg[key] = _list(raw)
                elif kind == "path":
                    cfg[key] = _path(raw, base)
                else:
                    cfg[key] = raw.strip()
            except ValueError:
                raise RewrapError("%s: [%s] %s = %r is not a valid %s" % (
                    path, section, opt, raw, kind))
    for key in POSITIVE_INTS:
        if cfg[key] <= 0:
            raise RewrapError("%s: %s must be greater than 0" % (path, key))

    identities = []
    for section in cp.sections():
        if section in SCHEMA:
            unknown = sorted(set(cp[section]) - set(SCHEMA[section]))
        elif section.startswith("identity:"):
            name = section.split(":", 1)[1].strip()
            if not name:
                raise RewrapError("%s: [identity:] needs a name" % path)
            unknown = sorted(set(cp[section]) - set(IDENTITY_OPTIONS))
            missing = [o for o in ("key", "cert") if not cp[section].get(o)]
            if missing:
                raise RewrapError("%s: [%s] is missing %s" % (
                    path, section, " and ".join(missing)))
            identities.append((
                name, _path(cp[section]["key"], base),
                _path(cp[section]["cert"], base),
                cp[section].get("keychain_account", "").strip()))
        else:
            raise RewrapError("%s: unknown section [%s]" % (path, section))
        if unknown:
            raise RewrapError("%s: unknown option(s) in [%s]: %s" % (
                path, section, ", ".join(unknown)))
    if exists and not identities:
        raise RewrapError("%s: no [identity:NAME] section" % path)
    cfg["identities"] = identities

    names = [i[0] for i in identities]
    if cfg["rewrap_identity"]:
        if cfg["rewrap_identity"] not in names:
            raise RewrapError(
                "%s: rewrap_identity = %s, but there is no [identity:%s]" % (
                    path, cfg["rewrap_identity"], cfg["rewrap_identity"]))
    elif names:
        cfg["rewrap_identity"] = names[0]

    CONFIG.clear()
    CONFIG.update(cfg)
    return CONFIG


# ----------------------------------------------------------------------------
#  Helpers: OpenSSL, keychain, notifications
# ----------------------------------------------------------------------------
_openssl_path = None


def _openssl_major(path: str) -> int:
    try:
        out = subprocess.run([path, "version"], capture_output=True,
                             text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return 0
    m = re.match(r"OpenSSL (\d+)\.", out)
    return int(m.group(1)) if m else 0


def find_openssl() -> str:
    global _openssl_path
    if _openssl_path:
        return _openssl_path
    configured = CONFIG.get("openssl")
    if configured:
        if _openssl_major(configured) < 3:
            raise RewrapError("[general] openssl = %s is not OpenSSL 3 or "
                              "newer" % configured)
        _openssl_path = configured
        return configured
    for cand in ("/opt/homebrew/opt/openssl@3/bin/openssl",
                 "/usr/local/opt/openssl@3/bin/openssl",
                 "/opt/homebrew/bin/openssl",
                 "/usr/local/bin/openssl",
                 "/opt/local/bin/openssl",
                 shutil.which("openssl") or ""):
        if cand and os.access(cand, os.X_OK) and _openssl_major(cand) >= 3:
            _openssl_path = cand
            return cand
    raise RewrapError("OpenSSL 3 not found; the LibreSSL shipped with macOS "
                      "cannot handle RSA-OAEP (brew install openssl@3)")


def secret(service: str, account: str) -> str | None:
    test_secrets = os.environ.get(TEST_SECRETS_ENV)
    if test_secrets:
        try:
            table = json.loads(test_secrets)
        except ValueError:
            raise RewrapError("%s is not valid JSON" % TEST_SECRETS_ENV)
        return table.get(service + "|" + account)
    if sys.platform != "darwin" or not account:
        return None
    r = subprocess.run(["/usr/bin/security", "find-generic-password",
                        "-a", account, "-s", service, "-w"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return None
    return r.stdout.rstrip("\n")


def notify(title: str, text: str) -> None:
    if not CONFIG.get("notify") or sys.platform != "darwin":
        return

    def esc(s: str) -> str:
        return s.replace("\\", "\\\\").replace('"', '\\"')

    script = 'display notification "%s" with title "%s"' % (esc(text[:200]),
                                                           esc(title))
    subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True)


# ----------------------------------------------------------------------------
#  Minimal DER/BER reader (enough for ContentInfo, RecipientInfos, certs)
# ----------------------------------------------------------------------------
def tlv(buf: bytes, pos: int):
    """Return (tag, content_start, content_end, next_pos)."""
    tag = buf[pos]
    pos += 1
    if tag & 0x1F == 0x1F:
        while buf[pos] & 0x80:
            pos += 1
        pos += 1
    ln = buf[pos]
    pos += 1
    if ln == 0x80:                       # BER, indefinite length
        start = pos
        while buf[pos:pos + 2] != b"\x00\x00":
            pos = tlv(buf, pos)[3]
        return tag, start, pos, pos + 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + ln > len(buf):
        raise ValueError("DER length beyond end of buffer")
    return tag, pos, pos + ln, pos + ln


def children(buf: bytes, start: int, end: int):
    out = []
    pos = start
    while pos < end:
        if buf[pos:pos + 2] == b"\x00\x00":
            break
        t, cs, ce, nxt = tlv(buf, pos)
        out.append((t, cs, ce, buf[pos:nxt]))
        pos = nxt
    return out


def cms_recipients(der: bytes):
    """Read content type and RecipientInfos of a CMS structure.

    Returns (is_enveloped, [ {kind, serial, issuer, ski, alg} ... ]).
    """
    _, cs, ce, _ = tlv(der, 0)
    top = children(der, cs, ce)
    if len(top) < 2 or top[0][0] != 0x06:
        raise ValueError("not a CMS ContentInfo")
    oid = der[top[0][1]:top[0][2]]
    if oid != OID_ENVELOPED:
        return False, []
    env = children(der, top[1][1], top[1][2])[0]          # [0] EXPLICIT
    fields = children(der, env[1], env[2])
    idx = 1                                                # skip version
    if fields[idx][0] == 0xA0:                             # originatorInfo
        idx += 1
    ris = fields[idx]
    out = []
    for ri in children(der, ris[1], ris[2]):
        if ri[0] != 0x30:
            out.append({"kind": "other-%02x" % ri[0]})
            continue
        k = children(der, ri[1], ri[2])
        rid, alg = k[1], k[2]
        entry = {"kind": "ktri", "serial": None, "issuer": None, "ski": None}
        if rid[0] == 0x30:
            iss = children(der, rid[1], rid[2])
            entry["issuer"] = iss[0][3]
            entry["serial"] = int.from_bytes(der[iss[1][1]:iss[1][2]], "big",
                                             signed=True)
        elif rid[0] == 0x80:
            entry["ski"] = der[rid[1]:rid[2]]
        a = children(der, alg[1], alg[2])
        entry["alg"] = der[a[0][1]:a[0][2]]
        out.append(entry)
    return True, out


def cert_ident(pem_path: str):
    """Serial number, issuer (DER) and SKI of the first certificate."""
    with open(pem_path, "rb") as f:
        data = f.read()
    m = re.search(rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----",
                  data, re.DOTALL)
    der = base64.b64decode(m.group(1)) if m else data
    _, cs, ce, _ = tlv(der, 0)
    tbs = children(der, cs, ce)[0]
    f = children(der, tbs[1], tbs[2])
    i = 1 if f[0][0] == 0xA0 else 0
    serial = int.from_bytes(der[f[i][1]:f[i][2]], "big", signed=True)
    issuer = f[i + 2][3]
    ski = None
    for fld in f:
        if fld[0] == 0xA3:
            exts = children(der, fld[1], fld[2])[0]
            for ext in children(der, exts[1], exts[2]):
                e = children(der, ext[1], ext[2])
                if der[e[0][1]:e[0][2]] == OID_SKI:
                    val = e[-1]
                    inner = children(der, val[1], val[2])[0]
                    ski = der[inner[1]:inner[2]]
    return {"serial": serial, "issuer": issuer, "ski": ski}


# ----------------------------------------------------------------------------
#  Identities
# ----------------------------------------------------------------------------
class Identity:
    def __init__(self, name: str, key: str, cert: str, account: str):
        self.name, self.key, self.cert, self.account = name, key, cert, account
        try:
            self.info = cert_ident(cert)
        except (ValueError, IndexError, TypeError) as e:
            raise RewrapError("cannot read certificate %s: %s" % (cert, e))

    def matches(self, ri: dict) -> bool:
        if ri.get("kind") != "ktri":
            return False
        if ri.get("ski") is not None:
            return ri["ski"] == self.info["ski"]
        # Serial number only: issuer bytes may differ slightly between
        # clients, and random 16-byte serial numbers are unique in practice
        return ri.get("serial") == self.info["serial"]

    def passphrase(self) -> str:
        return secret(CONFIG["key_keychain_service"], self.account) or ""


def load_identities() -> list:
    ids = []
    for name, key, cert, account in CONFIG["identities"]:
        if os.path.exists(key) and os.path.exists(cert):
            ids.append(Identity(name, key, cert, account))
        else:
            log.debug("identity %s: key or certificate missing, skipped", name)
    if not ids:
        raise RewrapError("no usable identity (check key and cert in the "
                          "[identity:...] sections)")
    return ids


# ----------------------------------------------------------------------------
#  Core: re-wrap one raw message
# ----------------------------------------------------------------------------
STRIP_HEADERS = {b"content-type", b"content-transfer-encoding",
                 b"content-disposition", b"content-description"}


def marker_headers() -> set:
    """Header names that mark a message as already re-wrapped."""
    names = [REWRAP_HEADER] + list(CONFIG.get("legacy_rewrap_headers", []))
    return {n.strip().lower().encode() for n in names}


def split_message(raw: bytes):
    m = re.search(rb"\r?\n\r?\n", raw)
    if not m:
        raise RewrapError("message has no header/body separator")
    head, body = raw[:m.start()], raw[m.end():]
    fields = []
    for line in re.split(rb"\r?\n", head):
        if line[:1] in (b" ", b"\t") and fields:
            fields[-1].append(line)
        else:
            fields.append([line])
    return fields, body


def field_name(field) -> bytes:
    return field[0].split(b":", 1)[0].strip().lower()


def header_value(fields, name: bytes) -> str:
    for f in fields:
        if field_name(f) == name:
            return b" ".join(x.strip() for x in f).split(b":", 1)[1] \
                .decode("ascii", "replace").strip()
    return ""


def is_smime_encrypted(fields) -> bool:
    ct = header_value(fields, b"content-type").lower()
    return ct.startswith(("application/pkcs7-mime",
                          "application/x-pkcs7-mime"))


# ----------------------------------------------------------------------------
#  Disclaimer wrappers
# ----------------------------------------------------------------------------
def mime_param(value: str, name: str) -> str:
    m = re.search(r';\s*%s\s*=\s*(?:"([^"]*)"|([^\s;]+))' % re.escape(name),
                  value, re.I)
    if not m:
        return ""
    return m.group(1) if m.group(1) is not None else m.group(2)


def split_multipart(body: bytes, boundary: str):
    """[(fields, body), ...] of a multipart body, or None if malformed."""
    delim = re.escape(b"--" + boundary.encode("ascii", "replace"))
    marks = list(re.finditer(rb"(?m)^" + delim + rb"(--)?[ \t]*\r?$", body))
    if not any(mk.group(1) for mk in marks):
        return None                                 # no closing delimiter
    parts = []
    for a, z in zip(marks, marks[1:]):
        if a.group(1):
            break
        chunk = re.sub(rb"\A\r?\n", b"", body[a.end():z.start()])
        chunk = re.sub(rb"\r?\n\Z", b"", chunk)
        if re.match(rb"\r?\n", chunk):              # part without headers
            parts.append(([], re.sub(rb"\A\r?\n", b"", chunk)))
            continue
        try:
            parts.append(split_message(chunk))
        except RewrapError:
            return None
    return parts


def _is_disclaimer(fields, body) -> bool:
    """Plain or HTML text (also as multipart/alternative), no attachment."""
    ct = header_value(fields, b"content-type") or "text/plain"
    if ct.lower().startswith(("text/plain", "text/html")):
        disp = header_value(fields, b"content-disposition").lower()
        return not disp.startswith("attachment") and not mime_param(ct, "name")
    if ct.lower().startswith("multipart/alternative") and \
            mime_param(ct, "boundary"):
        parts = split_multipart(body, mime_param(ct, "boundary"))
        return bool(parts) and all(_is_disclaimer(f, b) for f, b in parts)
    return False


def _address(value: str) -> str:
    return email.utils.parseaddr(value)[1].lower()


def unwrap_wrapper(fields, body):
    """(fields, body) of the embedded original if this is a disclaimer
    wrapper, else None.

    Some mail servers (for example Microsoft Exchange disclaimer rules with
    the fallback action "Wrap") cannot add their disclaimer to an encrypted
    message. They wrap it instead: a new multipart/mixed message with the
    disclaimer text and the untouched original as message/rfc822. Recognised
    strictly: apart from the embedded message only disclaimer text, the
    embedded message is S/MIME encrypted, and sender and Message-ID are the
    same inside and outside. A message forwarded as an attachment has a
    Message-ID of its own and is left alone.
    """
    ct = header_value(fields, b"content-type")
    boundary = mime_param(ct, "boundary")
    if not ct.lower().startswith("multipart/mixed") or not boundary:
        return None
    parts = split_multipart(body, boundary)
    if not parts:
        return None
    inner = None
    for pf, pb in parts:
        pct = (header_value(pf, b"content-type") or "text/plain").lower()
        if pct.startswith("message/rfc822"):
            if inner is not None:
                return None                         # more than one message
            cte = header_value(pf, b"content-transfer-encoding").lower()
            try:
                if cte == "base64":
                    pb = base64.b64decode(re.sub(rb"\s+", b"", pb))
                elif cte == "quoted-printable":
                    pb = quopri.decodestring(pb)
            except ValueError:
                return None
            inner = pb
        elif not _is_disclaimer(pf, pb):
            return None                             # other attachments
    if inner is None:
        return None
    try:
        inner_fields, inner_body = split_message(inner)
    except RewrapError:
        return None
    if not is_smime_encrypted(inner_fields):
        return None
    sender = _address(header_value(fields, b"from"))
    if not sender or sender != _address(header_value(inner_fields, b"from")):
        return None
    mid = header_value(fields, b"message-id")
    if not mid or mid != header_value(inner_fields, b"message-id"):
        return None
    return inner_fields, inner_body


def run_openssl(args, stdin: bytes = b"") -> subprocess.CompletedProcess:
    return subprocess.run([find_openssl()] + args, input=stdin,
                          capture_output=True)


def decrypt(der: bytes, ident: Identity, tmp: str) -> bytes:
    src, out = os.path.join(tmp, "in.der"), os.path.join(tmp, "plain.mime")
    with open(src, "wb") as f:
        f.write(der)
    r = run_openssl(["cms", "-decrypt", "-binary", "-inform", "DER",
                     "-in", src, "-inkey", ident.key, "-recip", ident.cert,
                     "-passin", "stdin", "-out", out],
                    stdin=(ident.passphrase() + "\n").encode())
    if r.returncode != 0:
        raise RewrapError("decryption with %s failed: %s" % (
            ident.name, r.stderr.decode("utf-8", "replace").strip()[:300]))
    with open(out, "rb") as f:
        return f.read()


def encrypt_pkcs1(plain: bytes, cert: str, tmp: str) -> bytes:
    src, out = os.path.join(tmp, "plain2.mime"), os.path.join(tmp, "out.der")
    with open(src, "wb") as f:
        f.write(plain)
    r = run_openssl(["cms", "-encrypt", "-binary", "-aes-256-cbc",
                     "-outform", "DER", "-in", src, "-out", out,
                     "-recip", cert, "-keyopt", "rsa_padding_mode:pkcs1"])
    if r.returncode != 0:
        raise RewrapError("re-encryption failed: %s" %
                          r.stderr.decode("utf-8", "replace").strip()[:300])
    with open(out, "rb") as f:
        return f.read()


def first_decrypting(der: bytes, idents: list, tmp: str):
    """(plaintext, identity) for the first identity that decrypts der."""
    errors = []
    for idt in idents:
        try:
            return decrypt(der, idt, tmp), idt
        except RewrapError as e:
            errors.append(str(e))
    raise RewrapError("; ".join(errors))


ACTIONS = {"rewrap": "rewrapped", "unwrap": "unwrapped",
           "unwrap and rewrap": "unwrapped and rewrapped"}


def process_raw(raw: bytes, identities: list):
    """Return ("skip", reason) or ("rewrap", new_message, info).

    info["action"] is "rewrap", "unwrap" or "unwrap and rewrap".
    """
    fields, body = split_message(raw)
    markers = marker_headers()
    if any(field_name(f) in markers for f in fields):
        return "skip", "already rewrapped"
    wrapped = False
    if not is_smime_encrypted(fields):
        inner = unwrap_wrapper(fields, body) if CONFIG.get("unwrap", True) \
            else None
        if inner is None:
            return "skip", "not an encrypted S/MIME message"
        fields, body = inner
        wrapped = True

    cte = header_value(fields, b"content-transfer-encoding").lower()
    if cte == "base64":
        der = base64.b64decode(re.sub(rb"\s+", b"", body))
    else:
        der = body
    try:
        enveloped, ris = cms_recipients(der)
    except (ValueError, IndexError) as e:
        return "skip", "CMS not readable (%s)" % e
    if not enveloped:
        return "skip", "not EnvelopedData (e.g. signed only)"

    mine = [(ri, idt) for ri in ris for idt in identities if idt.matches(ri)]
    if not mine:
        return "skip", "not encrypted to any of my certificates"
    pkcs1 = [idt for ri, idt in mine if ri["alg"] == OID_RSA]
    if pkcs1 and not wrapped:
        return "skip", "PKCS#1 v1.5 recipient present, Apple Mail can read it"
    oaep = [idt for ri, idt in mine if ri["alg"] == OID_OAEP]
    if not pkcs1 and not oaep:
        return "skip", "unknown key transport algorithm"

    with tempfile.TemporaryDirectory(prefix="smime-rewrap-") as tmp:
        os.chmod(tmp, 0o700)
        if pkcs1:
            # Unwrap only: Apple Mail can read the embedded message as it is.
            # Cross-check that one of our keys really opens it.
            _, used = first_decrypting(der, pkcs1, tmp)
            new_der, action, what = der, "unwrap", "unwrapped"
        else:
            rewrap_ident = next((i for i in identities
                                 if i.name == CONFIG["rewrap_identity"]), None)
            if rewrap_ident is None:
                raise RewrapError(
                    "rewrap identity %s is not usable (key or certificate "
                    "missing)" % CONFIG["rewrap_identity"])
            plain, used = first_decrypting(der, oaep, tmp)
            new_der = encrypt_pkcs1(plain, rewrap_ident.cert, tmp)

            # Cross-check: the new structure must carry PKCS#1 v1.5 for our
            # own certificate and decrypt to exactly the same plaintext
            _, new_ris = cms_recipients(new_der)
            if not any(rewrap_ident.matches(r) and r["alg"] == OID_RSA
                       for r in new_ris):
                raise RewrapError("cross-check: no PKCS#1 v1.5 recipient")
            if decrypt(new_der, rewrap_ident, tmp) != plain:
                raise RewrapError("cross-check: plaintext differs")
            action, what = "rewrap", "rsaes-oaep -> rsa-pkcs1v15"
            if wrapped:
                action, what = "unwrap and rewrap", "unwrapped, " + what

    strip = STRIP_HEADERS | markers
    kept = [f for f in fields if field_name(f) not in strip]
    if not any(field_name(f) == b"mime-version" for f in kept):
        kept.append([b"MIME-Version: 1.0"])
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    kept += [
        [b"Content-Type: application/pkcs7-mime; smime-type=enveloped-data;",
         b'\tname="smime.p7m"'],
        [b"Content-Transfer-Encoding: base64"],
        [b'Content-Disposition: attachment; filename="smime.p7m"'],
        [("%s: %s (%s); %s" % (
            REWRAP_HEADER, what, used.name, stamp)).encode()],
    ]
    b64 = base64.encodebytes(new_der).replace(b"\n", b"\r\n")
    new_raw = b"\r\n".join(b"\r\n".join(f) for f in kept) + b"\r\n\r\n" + b64
    return "rewrap", new_raw, {"decrypted_with": used.name, "action": action}


def describe(raw: bytes) -> str:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    try:
        frm = str(msg.get("From", "?"))
        subj = str(msg.get("Subject", "?"))
    except Exception:                     # broken headers
        frm, subj = "?", "?"
    name = re.sub(r"\s*<[^>]+>", "", frm).strip('" ') or frm
    return "%s: %s" % (name, subj)


# ----------------------------------------------------------------------------
#  IMAP
# ----------------------------------------------------------------------------
if "MOVE" not in imaplib.Commands:
    imaplib.Commands["MOVE"] = ("SELECTED",)


def q(name: str) -> str:
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def imap_connect():
    host, user = CONFIG["imap_host"], CONFIG["imap_user"]
    if not host:
        raise RewrapError("[imap] host is not set in %s" %
                          CONFIG["config_path"])
    if not user:
        raise RewrapError("[imap] user is not set in %s" %
                          CONFIG["config_path"])
    pw = secret(CONFIG["imap_keychain_service"], user)
    if not pw:
        raise RewrapError(
            "IMAP password not found in the keychain (service %s, "
            "account %s)" % (CONFIG["imap_keychain_service"], user))
    if CONFIG["imap_ssl"]:
        m = imaplib.IMAP4_SSL(host, CONFIG["imap_port"],
                              ssl_context=ssl.create_default_context())
    else:
        m = imaplib.IMAP4(host, CONFIG["imap_port"])
    try:
        m.login(user, pw)
    except imaplib.IMAP4.error as e:
        try:
            m.shutdown()
        except Exception:
            pass
        raise RewrapError(
            "IMAP login as %s failed: %s (use the account's login name, not "
            "an alias, and an app password with IMAP access)" % (user, e))
    return m


def imap_date(days_back: int) -> str:
    d = datetime.date.today() - datetime.timedelta(days=days_back)
    return "%d-%s-%d" % (d.day, MONTHS[d.month - 1], d.year)


def keywords_allowed(m) -> bool:
    """Can custom keywords be stored in the folder that was just selected?

    Without them smime-rewrap could not remember what it has done and would
    re-process the same messages on every run.
    """
    _, data = m.response("PERMANENTFLAGS")
    if not data or data[-1] is None:
        return True       # not announced: all flags are permanent (RFC 3501)
    flags = data[-1]
    if isinstance(flags, bytes):
        flags = flags.decode("ascii", "replace")
    return "\\*" in flags or all(k in flags
                                 for k in (KW_CHECKED, KW_REWRAPPED, KW_FAILED))


def fetch(m, uid: bytes):
    typ, data = m.uid("FETCH", uid, "(FLAGS INTERNALDATE BODY.PEEK[])")
    if typ != "OK":
        raise RewrapError("FETCH failed")
    raw, meta = None, b""
    for part in data:
        if isinstance(part, tuple):
            meta += part[0]
            raw = part[1]
        elif isinstance(part, bytes):
            meta += part
    fm = re.search(rb"FLAGS \(([^)]*)\)", meta)
    dm = re.search(rb'INTERNALDATE ("[^"]+")', meta)
    flags = fm.group(1).decode().split() if fm else []
    return raw, flags, (dm.group(1).decode() if dm else None)


def add_keywords(m, uid: bytes, *kws: str) -> None:
    m.uid("STORE", uid, "+FLAGS.SILENT", "(%s)" % " ".join(kws))


# Disclaimer wrappers are found in two steps. The server's BODYSTRUCTURE
# shows, without downloading anything, whether a multipart/mixed message
# contains an embedded message with an S/MIME part; only those are fetched
# and checked exactly. The state file remembers per folder up to which UID
# this was done, so each message is looked at once. Losing the state file
# costs one more look at the look-back period, nothing else.
WRAP_STRUCTURE = re.compile(
    rb'"MESSAGE"\s+"RFC822".*?"APPLICATION"\s+"(?:X-)?PKCS7-MIME"',
    re.I | re.S)


def parse_wrap_fetch(data) -> list:
    """UIDs from a UID FETCH (UID BODYSTRUCTURE) response that may be
    disclaimer wrappers."""
    records = []
    for item in data or []:
        if isinstance(item, tuple):
            head, literal = item[0], item[1]
        elif isinstance(item, bytes):
            head, literal = item, b""
        else:
            continue
        if head[:1].isdigit():                  # "<seq> (UID ..." starts one
            records.append([head, literal])
        elif records:                           # continuation after a literal
            records[-1] += [head, literal]
    found = []
    for parts in records:
        uid = re.search(rb"\bUID (\d+)", b" ".join(parts[0::2]))
        if uid and WRAP_STRUCTURE.search(b" ".join(parts)):
            found.append(uid.group(1))
    return found


def load_state() -> dict:
    try:
        with open(CONFIG["state_file"], encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_state(state: dict) -> None:
    path = CONFIG["state_file"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


def state_key(folder: str) -> str:
    return "%s@%s:%d/%s" % (CONFIG["imap_user"], CONFIG["imap_host"],
                            CONFIG["imap_port"], folder)


def uidvalidity(m) -> str:
    _, data = m.response("UIDVALIDITY")
    value = data[-1] if data else None
    return value.decode() if isinstance(value, bytes) else str(value or "")


def wrap_candidates(m, folder: str, state: dict):
    """(UIDs that may be disclaimer wrappers, new state entry)."""
    typ, data = m.uid("SEARCH", "UNKEYWORD", KW_CHECKED,
                      "UNKEYWORD", KW_FAILED,
                      "SINCE", imap_date(CONFIG["lookback_days"]),
                      "HEADER", "Content-Type", "multipart/mixed")
    uids = data[0].split() if typ == "OK" and data and data[0] else []
    validity = uidvalidity(m)
    entry = state.get(state_key(folder))
    last = 0
    if isinstance(entry, dict) and entry.get("uidvalidity") == validity \
            and isinstance(entry.get("last_uid"), int) \
            and not CONFIG.get("rescan"):
        last = entry["last_uid"]
    new = [u for u in uids if int(u) > last]
    found = []
    for i in range(0, len(new), 200):
        typ, resp = m.uid("FETCH", b",".join(new[i:i + 200]).decode(),
                          "(UID BODYSTRUCTURE)")
        if typ != "OK":
            raise RewrapError("[%s] FETCH BODYSTRUCTURE failed" % folder)
        found += parse_wrap_fetch(resp)
    top = max([last] + [int(u) for u in uids])
    return found, {"uidvalidity": validity, "last_uid": top}


def run_mailbox(dry_run: bool) -> int:
    identities = load_identities()
    m = imap_connect()
    has_move = "MOVE" in m.capabilities
    archive = CONFIG["archive_folder"]
    state = load_state()
    done = []
    try:
        if not dry_run:
            m.create(q(archive))            # NO if it exists: fine
        for folder in CONFIG["folders"]:
            typ, _ = m.select(q(folder), readonly=dry_run)
            if typ != "OK":
                log.warning("folder %s cannot be selected", folder)
                continue
            if not dry_run and not keywords_allowed(m):
                log.error("[%s] server does not allow custom keywords in this "
                          "folder; skipped", folder)
                continue
            typ, data = m.uid("SEARCH", "UNKEYWORD", KW_CHECKED,
                              "UNKEYWORD", KW_FAILED,
                              "SINCE", imap_date(CONFIG["lookback_days"]),
                              "HEADER", "Content-Type", "pkcs7-mime")
            uids = data[0].split() if typ == "OK" and data and data[0] else []
            new_entry, pending = None, []      # pending: try again next run
            if CONFIG["unwrap"]:
                wraps, new_entry = wrap_candidates(m, folder, state)
                uids = sorted(set(uids) | set(wraps), key=int)
            for uid in uids:
                raw, flags, idate = fetch(m, uid)
                if raw is None:
                    pending.append(uid)
                    continue
                label = describe(raw)
                if KW_REWRAPPED in flags:
                    if not dry_run:
                        add_keywords(m, uid, KW_CHECKED)
                    continue
                try:
                    res = process_raw(raw, identities)
                except RewrapError as e:
                    log.error("[%s] %s: %s", folder, label, e)
                    if not dry_run:
                        add_keywords(m, uid, KW_FAILED)
                        notify("S/MIME: decryption failed", label)
                    continue
                if res[0] == "skip":
                    log.info("[%s] skipped (%s): %s", folder, res[1], label)
                    if not dry_run:
                        add_keywords(m, uid, KW_CHECKED)
                    continue

                new_raw, info = res[1], res[2]
                if dry_run:
                    log.info("[%s] WOULD %s (%s): %s", folder, info["action"],
                             info["decrypted_with"], label)
                    done.append(label)
                    continue
                keep = [f for f in flags if f.lower() != "\\recent"
                        and f not in (KW_CHECKED, KW_FAILED)]
                newflags = "(%s)" % " ".join(keep + [KW_REWRAPPED, KW_CHECKED])
                typ, _ = m.append(q(folder), newflags, idate, new_raw)
                if typ != "OK":
                    log.error("[%s] APPEND failed, original kept: %s",
                              folder, label)
                    pending.append(uid)
                    continue
                add_keywords(m, uid, KW_CHECKED)
                if has_move:
                    typ, _ = m.uid("MOVE", uid, q(archive))
                else:
                    typ, _ = m.uid("COPY", uid, q(archive))
                    log.warning("server has no MOVE: original only copied, it "
                                "stays in the folder as well")
                if typ != "OK":
                    log.warning("original could not be moved: %s", label)
                log.info("[%s] %s (%s): %s", folder, ACTIONS[info["action"]],
                         info["decrypted_with"], label)
                done.append(label)
            if new_entry is not None and not dry_run:
                if pending:     # keep unfinished messages ahead of last_uid
                    new_entry["last_uid"] = min(
                        [new_entry["last_uid"]] + [int(u) - 1 for u in pending])
                state[state_key(folder)] = new_entry
                save_state(state)
    finally:
        try:
            m.logout()
        except Exception:
            pass
    if done and not dry_run:
        notify("S/MIME: %d message(s) made readable" % len(done),
               "; ".join(done))
    return len(done)


def retry_failed() -> int:
    """Remove $SmimeFailed so that the next run tries those messages again."""
    m = imap_connect()
    state = load_state()
    total = 0
    try:
        for folder in CONFIG["folders"]:
            typ, _ = m.select(q(folder))
            if typ != "OK":
                log.warning("folder %s cannot be selected", folder)
                continue
            typ, data = m.uid("SEARCH", "KEYWORD", KW_FAILED, "SINCE",
                              imap_date(CONFIG["lookback_days"]))
            uids = data[0].split() if typ == "OK" and data and data[0] else []
            if uids:
                m.uid("STORE", b",".join(uids).decode(), "-FLAGS.SILENT",
                      "(%s)" % KW_FAILED)
                # Failed disclaimer wrappers lie below the remembered UID:
                # look at the whole look-back period again
                if state.pop(state_key(folder), None) is not None:
                    save_state(state)
            log.info("[%s] %d message(s) will be retried on the next run",
                     folder, len(uids))
            total += len(uids)
    finally:
        try:
            m.logout()
        except Exception:
            pass
    return total


# ----------------------------------------------------------------------------
#  Self-test, installation
# ----------------------------------------------------------------------------
def key_is_encrypted(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return b"ENCRYPTED" in f.read()
    except OSError:
        return False


def selftest() -> bool:
    ok = True

    def line(flag: bool, text: str):
        nonlocal ok
        ok = ok and flag
        print(("  OK    " if flag else "  FAIL  ") + text)

    def info(text: str):
        print("  INFO  " + text)

    print("Configuration")
    line(True, CONFIG["config_path"])
    info("disclaimer wrappers are %s" % (
        "unwrapped" if CONFIG["unwrap"] else "left alone (unwrap = no)"))

    print("OpenSSL")
    try:
        path = find_openssl()
        line(True, "%s (%s)" % (
            path, run_openssl(["version"]).stdout.decode().strip()))
    except RewrapError as e:
        line(False, str(e))
        return False

    print("Identities")
    svc = CONFIG["key_keychain_service"]
    usable = []
    if not CONFIG["identities"]:
        line(False, "no [identity:NAME] section")
    for name, key, cert, account in CONFIG["identities"]:
        if not (os.path.exists(key) and os.path.exists(cert)):
            line(False, "%s: key or certificate not found (%s, %s)" % (
                name, key, cert))
            continue
        try:
            idt = Identity(name, key, cert, account)
        except RewrapError as e:
            line(False, "%s: %s" % (name, e))
            continue
        end = run_openssl(["x509", "-in", cert, "-noout", "-enddate"]) \
            .stdout.decode().strip().replace("notAfter=", "")
        expired = run_openssl(["x509", "-in", cert, "-noout",
                               "-checkend", "0"]).returncode != 0
        pub_c = run_openssl(["x509", "-in", cert, "-noout", "-pubkey"]).stdout
        r = run_openssl(["pkey", "-in", key, "-pubout", "-passin", "stdin"],
                        stdin=(idt.passphrase() + "\n").encode())
        if r.returncode != 0:
            if key_is_encrypted(key) and not account:
                hint = "key has a passphrase, but keychain_account is not set"
            elif account and secret(svc, account) is None:
                hint = "no keychain item for service %s, account %s" % (
                    svc, account)
            else:
                hint = "wrong passphrase in keychain (service %s, account " \
                       "%s)?" % (svc, account)
            line(False, "%s: private key not readable: %s" % (name, hint))
        elif r.stdout != pub_c:
            line(False, "%s: private key does not match the certificate"
                 % name)
        else:
            usable.append(name)
            line(True, "%s: key matches certificate, %s %s" % (
                name, "expired" if expired else "valid until", end))
    rw = CONFIG["rewrap_identity"]
    line(rw in usable, "re-encrypting to identity: %s" % (rw or "(none)"))

    print("IMAP")
    try:
        m = imap_connect()
    except Exception as e:
        line(False, "IMAP login: %s" % e)
        return ok
    try:
        line(True, "logged in as %s on %s:%d" % (
            CONFIG["imap_user"], CONFIG["imap_host"], CONFIG["imap_port"]))
        if "MOVE" not in m.capabilities:
            info("server has no MOVE; originals are copied to the archive "
                 "folder and also stay where they are")
        for folder in CONFIG["folders"]:
            typ, _ = m.select(q(folder))
            if typ != "OK":
                line(False, "folder %s not found" % folder)
            elif keywords_allowed(m):
                line(True, "folder %s (custom keywords allowed)" % folder)
            else:
                line(False, "folder %s: server does not allow custom "
                     "keywords" % folder)
        typ, _ = m.select(q(CONFIG["archive_folder"]), readonly=True)
        if typ == "OK":
            line(True, "archive folder %s exists" % CONFIG["archive_folder"])
        else:
            info("archive folder %s will be created on the first run"
                 % CONFIG["archive_folder"])
    finally:
        try:
            m.logout()
        except Exception:
            pass
    return ok


def plist_path() -> str:
    return os.path.join(os.path.expanduser("~"), "Library", "LaunchAgents",
                        CONFIG["launchd_label"] + ".plist")


def install() -> None:
    if sys.platform != "darwin":
        raise RewrapError("--install is only supported on macOS")
    script = os.path.realpath(__file__)
    plist = {
        "Label": CONFIG["launchd_label"],
        "ProgramArguments": [sys.executable, script,
                             "--config", CONFIG["config_path"], "--run"],
        "StartInterval": CONFIG["interval_seconds"],
        "RunAtLoad": True,
        "ProcessType": "Background",
        "StandardOutPath": CONFIG["log_file"],
        "StandardErrorPath": CONFIG["log_file"],
        "EnvironmentVariables": {
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"},
    }
    path = plist_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    os.makedirs(os.path.dirname(CONFIG["log_file"]), exist_ok=True)
    with open(path, "wb") as f:
        plistlib.dump(plist, f)
    dom = "gui/%d" % os.getuid()
    subprocess.run(["/bin/launchctl", "bootout", dom, path],
                   capture_output=True)
    r = subprocess.run(["/bin/launchctl", "bootstrap", dom, path],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RewrapError("launchctl bootstrap: " + r.stderr.strip())
    print("Installed: %s (every %d s). Log: %s" % (
        path, CONFIG["interval_seconds"], CONFIG["log_file"]))


def uninstall() -> None:
    path = plist_path()
    subprocess.run(["/bin/launchctl", "bootout", "gui/%d" % os.getuid(), path],
                   capture_output=True)
    if os.path.exists(path):
        os.remove(path)
    print("Removed: " + path)


# ----------------------------------------------------------------------------
#  Setup assistant (--init)
# ----------------------------------------------------------------------------
NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$")


def tilde(path: str) -> str:
    home = os.path.expanduser("~")
    if path == home or path.startswith(home + os.sep):
        return "~" + path[len(home):]
    return path


def clean_path(value: str) -> str:
    """Path as typed or dropped into Terminal (quotes, escaped spaces, ~)."""
    s = value.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        s = s[1:-1]
    else:
        s = re.sub(r"\\(.)", r"\1", s)
    return os.path.abspath(os.path.expanduser(s))


def ask(prompt: str, default: str = "", check=None) -> str:
    """Ask for a required value; check(value) returns an error text or None."""
    while True:
        suffix = " [%s]" % default if default else ""
        value = input("  %s%s: " % (prompt, suffix)).strip() or default
        if not value:
            print("    Please enter a value.")
            continue
        error = check(value) if check else None
        if error:
            print("    " + error)
            continue
        return value


def ask_yes(prompt: str, default: bool) -> bool:
    while True:
        answer = input("  %s [%s]: " % (prompt, "Y/n" if default else "y/N"))
        answer = answer.strip().lower()
        if not answer:
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("    Please answer y or n.")


def ask_secret(prompt: str, confirm: bool = False) -> str:
    while True:
        value = getpass.getpass("  %s: " % prompt)
        if not value:
            print("    Please enter a value.")
            continue
        if confirm and getpass.getpass("  Repeat: ") != value:
            print("    The entries do not match.")
            continue
        return value


def _no_ini_specials(value: str):
    if "#" in value or ";" in value:
        return "Please avoid '#' and ';' here."
    return None


def write_file(path: str, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def import_p12(p12: str, dest: str, import_password: str,
               key_passphrase: str):
    """Extract certificate and private key from a .p12/.pfx file into dest.

    The key is written AES-256 encrypted with key_passphrase. Passwords are
    passed to OpenSSL through stdin, never on the command line. Returns
    (key_path, cert_path).
    """
    stdin = ("%s\n%s\n" % (import_password, key_passphrase)).encode()
    with tempfile.TemporaryDirectory(prefix="smime-rewrap-") as tmp:
        os.chmod(tmp, 0o700)
        out = os.path.join(tmp, "identity.pem")
        args = ["-in", p12, "-clcerts", "-aes256", "-passin", "stdin",
                "-passout", "stdin", "-out", out]
        r = run_openssl(["pkcs12"] + args, stdin=stdin)
        if r.returncode != 0:
            # Exports from Keychain Access often use legacy algorithms
            legacy = run_openssl(["pkcs12", "-legacy"] + args, stdin=stdin)
            if legacy.returncode == 0:
                r = legacy
        if r.returncode != 0:
            lines = r.stderr.decode("utf-8", "replace").strip().splitlines()
            raise RewrapError("OpenSSL cannot read %s (wrong password?)%s" % (
                tilde(p12), ": " + lines[0] if lines else ""))
        with open(out, "rb") as f:
            data = f.read()
    cert = re.search(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----",
                     data, re.DOTALL)
    key = re.search(rb"-----BEGIN ENCRYPTED PRIVATE KEY-----.+?"
                    rb"-----END ENCRYPTED PRIVATE KEY-----", data, re.DOTALL)
    if not cert or not key:
        raise RewrapError("%s contains no certificate with private key"
                          % tilde(p12))
    os.makedirs(dest, mode=0o700, exist_ok=True)
    key_path = os.path.join(dest, "privatekey.pem")
    cert_path = os.path.join(dest, "cert.pem")
    write_file(key_path, key.group(0) + b"\n", 0o600)
    write_file(cert_path, cert.group(0) + b"\n", 0o644)
    return key_path, cert_path


def keychain_store(service: str, account: str, what: str) -> None:
    """Let /usr/bin/security prompt for a secret and store it."""
    if os.environ.get(TEST_SECRETS_ENV):
        print("    Test mode: keychain not changed (%s)." % what)
        return
    if sys.platform != "darwin":
        print("    The keychain is only available on macOS; please store "
              "%s yourself." % what)
        return
    exists = subprocess.run(["/usr/bin/security", "find-generic-password",
                             "-a", account, "-s", service],
                            capture_output=True).returncode == 0
    if exists and not ask_yes("%s is already in the keychain. Replace it?"
                              % (what[0].upper() + what[1:]), False):
        return
    if not exists and not ask_yes("Store %s in the keychain now?" % what,
                                  True):
        print("    Skipped. Later: security add-generic-password -U -a '%s' "
              "-s %s -T /usr/bin/security -w" % (account, service))
        return
    print("    The macOS tool `security` now asks for %s:" % what)
    r = subprocess.run(["/usr/bin/security", "add-generic-password", "-U",
                        "-a", account, "-s", service,
                        "-T", "/usr/bin/security", "-w"])
    print("    Stored." if r.returncode == 0 else
          "    Not stored (security exit code %d)." % r.returncode)


def build_config(host: str, port: int, user: str, folders: list,
                 archive: str, rewrap: str, identities: list) -> str:
    lines = [
        "# smime-rewrap configuration, created by smime-rewrap --init.",
        "# All options: examples/config.example.ini in the repository.",
        "# Never put passwords or passphrases in this file; they belong in",
        "# the macOS keychain.",
        "",
        "[imap]",
        "host = " + host,
        "port = %d" % port,
        "ssl = " + ("no" if port == 143 else "yes"),
        "user = " + user,
        "folders = " + ", ".join(folders),
        "archive_folder = " + archive,
        "",
        "[general]",
        "rewrap_identity = " + rewrap,
    ]
    for name, key, cert, account in identities:
        lines += ["", "[identity:%s]" % name, "key = " + tilde(key),
                  "cert = " + tilde(cert)]
        if account:
            lines.append("keychain_account = " + account)
    return "\n".join(lines) + "\n"


def _ask_identity(number: int, taken: list, keys_dir: str):
    """Ask for one identity; returns (name, key, cert, account) or None."""
    print("\nS/MIME identity %d" % number)
    default = {1: "current", 2: "previous"}.get(number, "")
    name = ask("Name", default, check=lambda v: (
        "Letters, digits, '.', '_' and '-' only." if not NAME_RE.match(v)
        else "This name is already used." if v in taken else None))
    src = clean_path(ask(
        "Private key: a .p12/.pfx export or a PEM key file",
        check=lambda v: None if os.path.isfile(clean_path(v))
        else "File not found."))
    if src.lower().endswith((".p12", ".pfx")):
        dest = os.path.join(keys_dir, name)
        if os.path.exists(os.path.join(dest, "privatekey.pem")) and \
                not ask_yes("%s already contains a key. Replace it?"
                            % tilde(dest), False):
            return None
        print("    Key and certificate will be extracted into %s."
              % tilde(dest))
        print("    The key is stored there AES-256 encrypted with a new "
              "passphrase.")
        print("    Remember it: it goes into the keychain at the end.")
        while True:
            import_password = ask_secret("Export password of the .p12 file")
            key_passphrase = ask_secret("New passphrase for the key",
                                        confirm=True)
            try:
                key, cert = import_p12(src, dest, import_password,
                                       key_passphrase)
                break
            except RewrapError as e:
                print("    " + str(e))
                if not ask_yes("Try again?", True):
                    return None
        print("    Extracted.")
    else:
        key = src
        guess = os.path.join(os.path.dirname(src), "cert.pem")
        cert = clean_path(ask(
            "Certificate (PEM file)",
            tilde(guess) if os.path.isfile(guess) else "",
            check=lambda v: None if os.path.isfile(clean_path(v))
            else "File not found."))
    try:
        Identity(name, key, cert, "")
    except RewrapError as e:
        print("    " + str(e))
        return None
    account = ""
    if key_is_encrypted(key):
        account = ask("Keychain account for the key passphrase",
                      "smime-" + name,
                      check=lambda v: "No spaces, please." if " " in v
                      else None)
    else:
        print("    This key has no passphrase; keep the file private "
              "(chmod 600).")
    return name, key, cert, account


def _init(path: str) -> int:
    if os.path.exists(path) and not ask_yes(
            "%s already exists. Overwrite it?" % tilde(path), False):
        print("Nothing changed.")
        return 1

    print("OpenSSL")
    try:
        print("  OK    " + find_openssl())
    except RewrapError as e:
        print("  FAIL  " + str(e))
        return 1

    print("\nIMAP account")
    host = ask("IMAP server (e.g. imap.example.com)", check=lambda v: (
        None if HOST_RE.match(v) else
        "The host name only, without imap:// or a port."))
    port = int(ask("Port", "993", check=lambda v: (
        None if v.isdigit() and 0 < int(v) < 65536 else
        "Please enter a port number.")))
    if port == 143:
        print("    Port 143 means unencrypted IMAP here (no STARTTLS); only "
              "use it for a server on this computer.")
    user = ask("Login name (usually your primary address, not an alias)",
               check=lambda v: "No spaces, please." if " " in v
               else _no_ini_specials(v))
    folders = _list(ask("Folders to search, comma-separated", "INBOX",
                        check=_no_ini_specials))
    archive = ask("Folder for the originals", "SMIME-Originals",
                  check=_no_ini_specials)

    keys_dir = os.path.join(os.path.dirname(path), "keys")
    identities = []
    while True:
        ident = _ask_identity(len(identities) + 1,
                              [i[0] for i in identities], keys_dir)
        if ident:
            identities.append(ident)
        elif not identities:
            print("    At least one identity is needed.")
            continue
        if not ask_yes("Add another identity (e.g. an older certificate you "
                       "still receive mail for)?", False):
            break
    names = [i[0] for i in identities]
    rewrap = names[0]
    if len(names) > 1:
        rewrap = ask("Identity that copies are re-encrypted to (your current "
                     "one)", names[0], check=lambda v: None if v in names
                     else "One of: " + ", ".join(names))

    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    write_file(path, build_config(host, port, user, folders, archive, rewrap,
                                  identities).encode("utf-8"), 0o600)
    load_config(path)
    print("\nWritten: " + tilde(path))

    print("\nKeychain")
    keychain_store(CONFIG["imap_keychain_service"], user,
                   "the IMAP app password")
    for name, _, _, account in identities:
        if account:
            keychain_store(CONFIG["key_keychain_service"], account,
                           "the passphrase of key '%s'" % name)

    print()
    if ask_yes("Run the self-test now?", True):
        print()
        if not selftest():
            print("\nPlease fix the FAIL lines above (README, section "
                  "'Troubleshooting') and run --selftest again.")
    option = "" if path == os.path.abspath(default_config_path()) else \
        " --config '%s'" % path
    print("\nNext steps:")
    for mode in ("--selftest", "--dry-run", "--run", "--install"):
        print("  smime-rewrap%s %s" % (option, mode))
    return 0


def init_wizard(path: str) -> int:
    path = os.path.abspath(os.path.expanduser(path))
    print("smime-rewrap setup\n")
    print("This assistant writes %s." % tilde(path))
    print("Passwords and passphrases never go into that file or onto the")
    print("command line: .p12 passwords are passed to OpenSSL through a pipe,")
    print("and secrets for the keychain are typed into the macOS tool")
    print("`security` directly.\n")
    try:
        return _init(path)
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.")
        return 1


# ----------------------------------------------------------------------------
#  Entry point
# ----------------------------------------------------------------------------
def setup_logging(interactive: bool) -> None:
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s",
                            "%Y-%m-%d %H:%M:%S")
    if interactive:
        h = logging.StreamHandler(sys.stderr)
        h.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
        log.addHandler(h)
    os.makedirs(os.path.dirname(CONFIG["log_file"]), exist_ok=True)
    fh = logging.FileHandler(CONFIG["log_file"], encoding="utf-8")
    fh.setFormatter(fmt)
    log.addHandler(fh)


EPILOG = """\
typical first use:
  smime-rewrap --init
  smime-rewrap --selftest
  smime-rewrap --dry-run
  smime-rewrap --dry-run --days 365 --folder INBOX --folder Archive
  smime-rewrap --run
  smime-rewrap --install

configuration: $SMIME_REWRAP_CONFIG or ~/.config/smime-rewrap/config.ini
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="smime-rewrap",
        description=__doc__.strip().split("\n")[0],
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--init", action="store_true",
                   help="interactive setup: write the configuration and "
                        "store secrets in the keychain")
    g.add_argument("--run", action="store_true",
                   help="process the mailbox once")
    g.add_argument("--dry-run", action="store_true",
                   help="show what would be done, change nothing")
    g.add_argument("--file", metavar="EML",
                   help="re-wrap a saved message offline")
    g.add_argument("--selftest", action="store_true",
                   help="check OpenSSL, keys, keychain and IMAP")
    g.add_argument("--retry-failed", action="store_true",
                   help="remove $SmimeFailed so the next run tries again")
    g.add_argument("--install", action="store_true",
                   help="install the LaunchAgent (macOS)")
    g.add_argument("--uninstall", action="store_true",
                   help="remove the LaunchAgent")
    ap.add_argument("-o", "--output", metavar="EML",
                    help="output file for --file (default: *-rewrapped.eml)")
    ap.add_argument("--config", metavar="INI",
                    help="configuration file (default: %(default)s)",
                    default=os.environ.get(CONFIG_ENV) or
                    default_config_path())
    ap.add_argument("--days", type=int, metavar="N",
                    help="one-off: look further back (default from config)")
    ap.add_argument("--folder", action="append", metavar="FOLDER",
                    help="one-off: search these folders instead "
                         "(repeatable)")
    ap.add_argument("--version", action="version",
                    version="%(prog)s " + __version__)
    a = ap.parse_args(argv)

    if a.init:
        return init_wizard(a.config)
    try:
        load_config(a.config, must_exist=not a.uninstall)
    except RewrapError as e:
        print("smime-rewrap: %s" % e, file=sys.stderr)
        return 1
    if a.days:
        CONFIG["lookback_days"] = a.days
        CONFIG["rescan"] = True       # look at the whole period once more
    if a.folder:
        CONFIG["folders"] = a.folder

    if a.selftest:
        return 0 if selftest() else 1
    if a.install or a.uninstall:
        try:
            if a.install:
                install()
            else:
                uninstall()
        except RewrapError as e:
            print("smime-rewrap: %s" % e, file=sys.stderr)
            return 1
        return 0

    interactive = sys.stderr.isatty() or bool(a.file) or a.dry_run or \
        a.retry_failed
    setup_logging(interactive)

    if a.file:
        with open(a.file, "rb") as f:
            raw = f.read()
        try:
            res = process_raw(raw, load_identities())
        except RewrapError as e:
            log.error("%s", e)
            return 1
        if res[0] == "skip":
            log.info("nothing to do: %s", res[1])
            return 0
        out = a.output or re.sub(r"(\.eml)?$", "-rewrapped.eml", a.file,
                                 count=1)
        with open(out, "wb") as f:
            f.write(res[1])
        log.info("written: %s (%s, decrypted with %s)", out,
                 ACTIONS[res[2]["action"]], res[2]["decrypted_with"])
        return 0

    os.makedirs(os.path.dirname(CONFIG["lock_file"]), exist_ok=True)
    lock = open(CONFIG["lock_file"], "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log.info("already running")
        return 0
    try:
        if a.retry_failed:
            retry_failed()
            return 0
        n = run_mailbox(dry_run=a.dry_run)
        if a.dry_run:
            log.info("dry run: %d message(s) would be changed", n)
    except (RewrapError, imaplib.IMAP4.error, OSError) as e:
        log.error("%s", e)
        return 0 if a.run and not interactive else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
