#!/usr/bin/env python3
"""
Regression tests for smime_rewrap.py (standard library only).

Requirements: OpenSSL 3 in PATH. The IMAP tests also need Dovecot
(Debian/Ubuntu: apt-get install dovecot-imapd); without it they are skipped.

Run:     python3 tests/test_smime_rewrap.py -v
Script:  ../smime_rewrap.py (or environment variable SMIME_REWRAP)

All keys, certificates and messages are generated fresh for every run.
No real data is used.
"""

import base64
import configparser
import contextlib
import email
import grp
import imaplib
import importlib.util
import io
import json
import os
import plistlib
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.abspath(os.environ.get(
    "SMIME_REWRAP", os.path.join(HERE, "..", "smime_rewrap.py")))
OPENSSL = shutil.which("openssl") or "openssl"
DOVECOT = shutil.which("dovecot") or (
    "/usr/sbin/dovecot" if os.path.exists("/usr/sbin/dovecot") else None)
OAEP = ["-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256",
        "-keyopt", "rsa_mgf1_md:sha256"]
PASS_B = "secret123"


def ossl(*args, inp=None, check=True):
    r = subprocess.run([OPENSSL] + list(args),
                       input=inp if inp is not None else b"",
                       capture_output=True)
    if check and r.returncode != 0:
        raise RuntimeError("openssl %s: %s" % (args[:2], r.stderr.decode()))
    return r


def load_module():
    spec = importlib.util.spec_from_file_location("rw", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def outer_message(der, subject, mid, disp=True):
    hdr = (
        "Received: from mail.example.org (mail.example.org [203.0.113.5])\r\n"
        "\tby mx.example.net with ESMTPS; Fri, 11 Dec 2026 13:37:20 +0100\r\n"
        "DKIM-Signature: v=1; a=rsa-sha256; d=example.org;\r\n"
        "\ts=sel1; h=From:Date:Subject; bh=abc=; b=def=\r\n"
        "From: Sender Example <sender@example.org>\r\n"
        "To: Recipient Example <me@example.net>\r\n"
        "Subject: =?utf-8?Q?Re:_Test_=E2=80=93_" + subject + "?=\r\n"
        "Date: Fri, 11 Dec 2026 12:37:13 +0000\r\n"
        "Message-ID: <" + mid + "@example.org>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: application/pkcs7-mime; smime-type=enveloped-data;\r\n"
        "\tname=\"smime.p7m\"\r\n"
        + ("Content-Disposition: attachment; filename=\"smime.p7m\"\r\n"
           if disp else "") +
        "Content-Transfer-Encoding: base64\r\n\r\n")
    return hdr.encode() + base64.encodebytes(der).replace(b"\n", b"\r\n")


DISCLAIMER = (b"This message and any attachment are confidential. (Example "
              b"disclaimer for the tests.)\r\n")
PDF_PART = (b'Content-Type: application/pdf; name="note.pdf"\r\n'
            b"Content-Transfer-Encoding: base64\r\n"
            b'Content-Disposition: attachment; filename="note.pdf"\r\n\r\n'
            b"JVBERi0xLjQKJcfsj6IK\r\n")


def wrap_message(inner, mid=None, sender=None, html=False, extra=None, b64=False):
    """A disclaimer wrapper as some mail servers build it around an encrypted
    message: same headers, disclaimer text, original as message/rfc822."""
    msg = email.message_from_bytes(inner)
    head = ("Received: from relay.example.org by mx.example.net;\r\n"
            "\tFri, 11 Dec 2026 13:40:00 +0100\r\n"
            "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: %s\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: multipart/mixed;\r\n\tboundary=\"_WRAP_b1_\"\r\n\r\n" % (
                sender or msg["From"], msg["To"], msg["Subject"], msg["Date"],
                mid or msg["Message-ID"])).encode()
    if html:
        text = (b'--_WRAP_b1_\r\nContent-Type: multipart/alternative;\r\n'
                b'\tboundary="_ALT_b2_"\r\n\r\n'
                b'--_ALT_b2_\r\nContent-Type: text/plain; charset="us-ascii"\r\n\r\n'
                + DISCLAIMER +
                b'\r\n--_ALT_b2_\r\nContent-Type: text/html; charset="us-ascii"\r\n\r\n'
                b"<p>" + DISCLAIMER.strip() + b"</p>\r\n\r\n--_ALT_b2_--\r\n\r\n")
    else:
        text = (b'--_WRAP_b1_\r\nContent-Type: text/plain; charset="us-ascii"\r\n\r\n'
                + DISCLAIMER + b"\r\n")
    if extra:
        text += b"--_WRAP_b1_\r\n" + extra + b"\r\n"
    if b64:
        part = (b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64"
                b"\r\n\r\n" + base64.encodebytes(inner).replace(b"\n", b"\r\n"))
    else:
        part = b"Content-Type: message/rfc822\r\n\r\n" + inner
    return head + text + b"--_WRAP_b1_\r\n" + part + b"\r\n--_WRAP_b1_--\r\n"


def header_block(raw):
    return raw.split(b"\r\n\r\n", 1)[0]


def header_names(raw):
    out = []
    for line in header_block(raw).split(b"\r\n"):
        if line[:1] not in (b" ", b"\t"):
            out.append(line.split(b":", 1)[0].lower())
    return out


class Fixture:
    """Test PKI, test messages and configuration in a temp directory."""

    def __init__(self):
        v = ossl("version").stdout.decode()
        if not re.match(r"OpenSSL [3-9]\.", v):
            raise RuntimeError("the tests need OpenSSL 3 in PATH, found: " + v)
        self.dir = tempfile.mkdtemp(prefix="rewrap-test-")
        os.chmod(self.dir, 0o755)
        d = self.dir
        self.n_configs = 0
        self.pki = os.path.join(d, "pki")
        self.msgs = os.path.join(d, "msgs")
        for p in (self.pki, self.msgs, d + "/keys/a", d + "/keys/b"):
            os.makedirs(p)
        self.log_file = d + "/rewrap.log"
        self.lock_file = d + "/rewrap.lock"
        self.state_file = d + "/rewrap.state.json"
        self.ca_key, self.ca = self.pki + "/ca.key", self.pki + "/ca.pem"
        ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", self.ca_key, "-out", self.ca, "-days", "30",
             "-subj", "/CN=Test SMIME CA",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        # A: current identity without passphrase; B: old one with passphrase
        self.a_key, self.a_cert = d + "/keys/a/privatekey.pem", d + "/keys/a/cert.pem"
        self.b_key, self.b_cert = d + "/keys/b/privatekey.pem", d + "/keys/b/cert.pem"
        self.mk("a", "me@example.net", self.a_key, self.a_cert)
        self.mk("b", "me@example.net", self.b_key, self.b_cert, PASS_B)
        self.mk("sender", "sender@example.org", self.pki + "/sender.key",
                self.pki + "/sender.pem")
        self.mk("other", "other@example.com", self.pki + "/other.key",
                self.pki + "/other.pem")
        self.identities = [("a", self.a_key, self.a_cert, "id-a"),
                           ("b", self.b_key, self.b_cert, "id-b")]
        self.secrets = {"test-keys|id-b": PASS_B}
        # Inner message (CRLF), signed by the sender
        self.inner = self.msgs + "/inner.mime"
        with open(self.inner, "wb") as f:
            f.write(b'Content-Type: multipart/alternative;\r\n\tboundary="ALT"\r\n'
                    b"MIME-version: 1.0\r\n\r\n--ALT\r\n"
                    b'Content-Type: text/plain; charset="utf-8"\r\n'
                    b"Content-Transfer-Encoding: 8bit\r\n\r\n"
                    b"Test content with umlauts \xc3\xa4\xc3\xb6\xc3\xbc\xc3\x9f.\r\n"
                    b"\r\n--ALT\r\nContent-Type: text/html; charset=\"utf-8\"\r\n\r\n"
                    b"<p>Test</p>\r\n\r\n--ALT--\r\n")
        self.signed = self.msgs + "/signed.mime"
        ossl("cms", "-sign", "-binary", "-in", self.inner,
             "-signer", self.pki + "/sender.pem", "-inkey", self.pki + "/sender.key",
             "-certfile", self.ca, "-md", "sha256", "-out", self.signed)
        self.ders = {}
        self.enc("oaep", ["-recip", self.b_cert] + OAEP + ["-recip", self.a_cert] + OAEP)
        self.enc("oaep_ber", ["-stream", "-recip", self.a_cert] + OAEP)
        self.enc("oaep_b_only", ["-recip", self.b_cert] + OAEP)
        self.enc("oaep_ski", ["-keyid", "-recip", self.a_cert] + OAEP)
        self.enc("pkcs1", ["-recip", self.a_cert])
        self.enc("mixed", ["-recip", self.a_cert] + OAEP + ["-recip", self.b_cert])
        self.enc("other", ["-recip", self.pki + "/other.pem"] + OAEP)
        self.emls = {}
        for name, der in self.ders.items():
            self.emls[name] = outer_message(der, name, "MID-" + name)
        self.emls["plain"] = (b"From: a@example.com\r\nTo: me@example.net\r\n"
                              b"Subject: normal\r\nMessage-ID: <plain@x>\r\n\r\nHello\r\n")
        self.emls["broken"] = (b"From: b@example.com\r\nTo: me@example.net\r\n"
                               b"Subject: broken\r\nMessage-ID: <broken@x>\r\n"
                               b"MIME-Version: 1.0\r\nContent-Type: application/pkcs7-mime;"
                               b" smime-type=enveloped-data\r\n"
                               b"Content-Transfer-Encoding: base64\r\n\r\nMIIBAAAA\r\n")
        # Disclaimer wrappers around encrypted messages, and look-alikes that
        # must stay untouched
        self.inners = {}
        for name, der, kw in [
                ("wrapped_pkcs1", "pkcs1", {}),
                ("wrapped_oaep", "oaep", {"html": True}),
                ("wrapped_b64", "pkcs1", {"b64": True}),
                ("wrapped_mixed", "mixed", {}),
                ("wrapped_other", "other", {}),
                ("wrapped_extra", "pkcs1", {"extra": PDF_PART}),
                ("forwarded", "pkcs1", {"mid": "<MID-forwarded@example.net>"}),
                ("wrong_sender", "pkcs1", {"sender": "Someone <x@example.com>"})]:
            self.inners[name] = outer_message(self.ders[der], name, "MID-" + name)
            self.emls[name] = wrap_message(self.inners[name], **kw)
        self.emls["attachment"] = (
            b"From: c@example.com\r\nTo: me@example.net\r\nSubject: with PDF\r\n"
            b"Message-ID: <attachment@x>\r\nMIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="ATT"\r\n\r\n'
            b"--ATT\r\nContent-Type: text/plain\r\n\r\nSee attachment.\r\n"
            b"--ATT\r\n" + PDF_PART + b"\r\n--ATT--\r\n")
        for name, raw in self.emls.items():
            with open("%s/%s.eml" % (self.msgs, name), "wb") as f:
                f.write(raw)

    def mk(self, name, mail, key, cert, passphrase=None):
        if passphrase:
            ossl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                 "-aes-256-cbc", "-pass", "pass:" + passphrase, "-out", key)
            pin = ["-passin", "pass:" + passphrase]
        else:
            ossl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                 "-out", key)
            pin = []
        csr, ext = "%s/%s.csr" % (self.pki, name), "%s/%s.ext" % (self.pki, name)
        ossl("req", "-new", "-key", key, *pin, "-subj", "/CN=" + name, "-out", csr)
        with open(ext, "w") as f:
            f.write("subjectAltName=email:%s\nkeyUsage=critical,digitalSignature,"
                    "keyEncipherment\nextendedKeyUsage=emailProtection\n"
                    "subjectKeyIdentifier=hash\n" % mail)
        ossl("x509", "-req", "-in", csr, "-CA", self.ca, "-CAkey", self.ca_key,
             "-CAcreateserial", "-days", "30", "-extfile", ext, "-out", cert)

    def enc(self, name, recips):
        out = "%s/%s.der" % (self.msgs, name)
        ossl("cms", "-encrypt", "-binary", "-aes-256-cbc", "-in", self.signed,
             "-outform", "DER", "-out", out, *recips)
        with open(out, "rb") as f:
            self.ders[name] = f.read()

    def config(self, imap=None, general=None, launchd=None, identities=None):
        """Write an INI configuration and return its path."""
        cp = configparser.ConfigParser(interpolation=None)
        cp["imap"] = dict({"host": "127.0.0.1", "port": "1", "ssl": "no",
                           "user": "me", "keychain_service": "imap"},
                          **(imap or {}))
        cp["general"] = dict({"rewrap_identity": "a",
                              "key_keychain_service": "test-keys",
                              "log_file": self.log_file,
                              "lock_file": self.lock_file,
                              "state_file": self.state_file,
                              "notify": "no"}, **(general or {}))
        if launchd:
            cp["launchd"] = launchd
        for name, key, cert, account in identities or self.identities:
            cp["identity:" + name] = {"key": key, "cert": cert,
                                      "keychain_account": account}
        self.n_configs += 1
        path = os.path.join(self.dir, "config-%d.ini" % self.n_configs)
        with open(path, "w") as f:
            cp.write(f)
        return path

    def run(self, *args, config=None, secrets=None, stdin_text=None):
        env = dict(os.environ)
        env.pop("SMIME_REWRAP_CONFIG", None)
        env["XDG_CONFIG_HOME"] = self.dir
        env["SMIME_REWRAP_TEST_SECRETS"] = json.dumps(
            self.secrets if secrets is None else secrets)
        cmd = [sys.executable, SCRIPT, "--config", config or self.config()] + list(args)
        if stdin_text is None:
            return subprocess.run(cmd, capture_output=True, text=True, env=env,
                                  stdin=subprocess.DEVNULL, timeout=120)
        return subprocess.run(cmd, capture_output=True, text=True, env=env,
                              input=stdin_text, timeout=120)

    def verify_rewrapped(self, tc, raw_out, raw_in):
        """Common checks for a re-wrapped message."""
        msg = email.message_from_bytes(raw_out)
        tc.assertEqual(msg.get_content_type(), "application/pkcs7-mime")
        tc.assertEqual(msg.get_param("smime-type"), "enveloped-data")
        der = msg.get_payload(decode=True)
        p = ossl("cms", "-cmsout", "-print", "-inform", "DER", "-in", "/dev/stdin",
                 inp=der).stdout.decode()
        tc.assertIn("rsaEncryption", p)
        tc.assertNotIn("rsaesOaep", p)
        tc.assertIn("aes-256-cbc", p)
        plain = ossl("cms", "-decrypt", "-binary", "-inform", "DER",
                     "-in", "/dev/stdin", "-inkey", self.a_key, inp=der).stdout
        with open(self.signed, "rb") as f:
            tc.assertEqual(plain, f.read(), "inner message not byte-identical")
        v = ossl("cms", "-verify", "-CAfile", self.ca, "-purpose", "any",
                 "-out", "/dev/null", inp=plain, check=False)
        tc.assertEqual(v.returncode, 0, "sender signature invalid: " + v.stderr.decode())
        # Headers: everything except Content-* is kept, the marker is added
        strip = {b"content-type", b"content-transfer-encoding",
                 b"content-disposition", b"content-description"}
        before = [h for h in header_names(raw_in) if h not in strip]
        after = [h for h in header_names(raw_out) if h not in strip]
        tc.assertEqual(after[:len(before)], before)
        tc.assertIn(b"x-smime-rewrap", after)
        tc.assertNotIn(b"\n", raw_out.replace(b"\r\n", b""),
                       "bare LF instead of CRLF")

    def verify_unwrapped(self, tc, raw_out, name):
        """Checks for an unwrapped message: the embedded original with its
        encrypted content unchanged and the marker header added."""
        inner = self.inners[name]
        msg = email.message_from_bytes(raw_out)
        tc.assertEqual(msg.get_content_type(), "application/pkcs7-mime")
        tc.assertEqual(msg.get_payload(decode=True),
                       email.message_from_bytes(inner).get_payload(decode=True),
                       "encrypted content changed")
        strip = {b"content-type", b"content-transfer-encoding",
                 b"content-disposition", b"content-description"}
        before = [h for h in header_names(inner) if h not in strip]
        after = [h for h in header_names(raw_out) if h not in strip]
        tc.assertEqual(after[:len(before)], before)
        tc.assertNotIn(b"Example disclaimer", raw_out)
        tc.assertTrue(msg["X-Smime-Rewrap"].startswith("unwrapped (a); "))
        tc.assertNotIn(b"\n", raw_out.replace(b"\r\n", b""),
                       "bare LF instead of CRLF")

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class OfflineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fx = Fixture()
        cls.rw = load_module()

    @classmethod
    def tearDownClass(cls):
        cls.fx.cleanup()

    def file_run(self, name, config=None, secrets=None):
        out = os.path.join(self.fx.msgs, name + "-out.eml")
        if os.path.exists(out):
            os.remove(out)
        r = self.fx.run("--file", os.path.join(self.fx.msgs, name + ".eml"),
                        "-o", out, config=config, secrets=secrets)
        data = None
        if os.path.exists(out):
            with open(out, "rb") as f:
                data = f.read()
        return r, data

    def test_oaep_two_recipients(self):
        r, out = self.file_run("oaep")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIsNotNone(out)
        self.fx.verify_rewrapped(self, out, self.fx.emls["oaep"])

    def test_oaep_ber_indefinite_length(self):
        # -stream produces BER with indefinite length (as some clients do)
        self.assertEqual(self.fx.ders["oaep_ber"][1], 0x80)
        r, out = self.file_run("oaep_ber")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.fx.verify_rewrapped(self, out, self.fx.emls["oaep_ber"])

    def test_oaep_subject_key_identifier(self):
        r, out = self.file_run("oaep_ski")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.fx.verify_rewrapped(self, out, self.fx.emls["oaep_ski"])

    def test_old_identity_with_passphrase(self):
        r, out = self.file_run("oaep_b_only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("decrypted with b", r.stderr)
        self.fx.verify_rewrapped(self, out, self.fx.emls["oaep_b_only"])

    def test_skip_cases(self):
        for name, reason in [("pkcs1", "PKCS#1 v1.5 recipient present"),
                             ("mixed", "PKCS#1 v1.5 recipient present"),
                             ("other", "not encrypted to any of my"),
                             ("plain", "not an encrypted S/MIME"),
                             ("broken", "CMS not readable")]:
            with self.subTest(name=name):
                r, out = self.file_run(name)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIsNone(out)
                self.assertIn(reason, r.stderr)

    def test_already_rewrapped_is_skipped(self):
        _, out = self.file_run("oaep")
        path = os.path.join(self.fx.msgs, "again.eml")
        with open(path, "wb") as f:
            f.write(out)
        r2 = self.fx.run("--file", path, "-o", path + ".out")
        self.assertIn("already rewrapped", r2.stderr)
        self.assertFalse(os.path.exists(path + ".out"))

    def test_legacy_marker_header(self):
        # A marker header written by an earlier version counts as "already
        # rewrapped" once it is listed in legacy_rewrap_headers
        path = os.path.join(self.fx.msgs, "legacy.eml")
        out = path + ".out"
        with open(path, "wb") as f:
            f.write(b"X-Legacy-Smime-Rewrap: rsaes-oaep -> rsa-pkcs1v15 (old);"
                    b" 2026-01-01T00:00:00Z\r\n" + self.fx.emls["oaep"])
        r = self.fx.run("--file", path, "-o", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(out), "without legacy config: rewrap")
        os.remove(out)
        cfg = self.fx.config(general={
            "legacy_rewrap_headers": "X-Other-Marker, x-legacy-smime-rewrap"})
        r = self.fx.run("--file", path, "-o", out, config=cfg)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("already rewrapped", r.stderr)
        self.assertFalse(os.path.exists(out))

    def test_unwrap_disclaimer_wrapper(self):
        for name in ("wrapped_pkcs1", "wrapped_b64"):
            with self.subTest(name=name):
                r, out = self.file_run(name)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("unwrapped, decrypted with a", r.stderr)
                self.fx.verify_unwrapped(self, out, name)

    def test_unwrap_and_rewrap(self):
        # Wrapper with a multipart/alternative disclaimer around an OAEP message
        r, out = self.file_run("wrapped_oaep")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("unwrapped and rewrapped", r.stderr)
        self.fx.verify_rewrapped(self, out, self.fx.inners["wrapped_oaep"])
        self.assertIn(b"X-Smime-Rewrap: unwrapped, rsaes-oaep -> rsa-pkcs1v15", out)
        self.assertNotIn(b"Example disclaimer", out)

    def test_unwrap_skip_cases(self):
        for name, reason in [
                ("wrapped_other", "not encrypted to any of my"),
                ("wrapped_extra", "not an encrypted S/MIME"),   # PDF as well
                ("forwarded", "not an encrypted S/MIME"),       # own Message-ID
                ("wrong_sender", "not an encrypted S/MIME"),
                ("attachment", "not an encrypted S/MIME")]:
            with self.subTest(name=name):
                r, out = self.file_run(name)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIsNone(out)
                self.assertIn(reason, r.stderr)
        r, out = self.file_run("wrapped_pkcs1",
                               config=self.fx.config(general={"unwrap": "no"}))
        self.assertIsNone(out)
        self.assertIn("not an encrypted S/MIME", r.stderr)

    def test_unwrapped_is_not_unwrapped_again(self):
        _, out = self.file_run("wrapped_pkcs1")
        path = os.path.join(self.fx.msgs, "unwrapped-again.eml")
        with open(path, "wb") as f:
            f.write(out)
        r = self.fx.run("--file", path, "-o", path + ".out")
        self.assertIn("already rewrapped", r.stderr)
        self.assertFalse(os.path.exists(path + ".out"))

    def test_unwrap_wrapper_parser(self):
        rw = self.rw
        rw.load_config(self.fx.config())
        fields, body = rw.split_message(self.fx.emls["wrapped_pkcs1"])
        inner_fields, inner_body = rw.unwrap_wrapper(fields, body)
        want = rw.split_message(self.fx.inners["wrapped_pkcs1"])
        self.assertEqual(inner_fields, want[0])
        self.assertEqual(inner_body, want[1])
        # LF line endings (as in mbox exports) work as well
        lf = self.fx.emls["wrapped_pkcs1"].replace(b"\r\n", b"\n")
        self.assertIsNotNone(rw.unwrap_wrapper(*rw.split_message(lf)))
        # A part without headers counts as text/plain
        noheader = self.fx.emls["wrapped_pkcs1"].replace(
            b'--_WRAP_b1_\r\nContent-Type: text/plain; charset="us-ascii"\r\n',
            b"--_WRAP_b1_\r\n")
        self.assertIsNotNone(rw.unwrap_wrapper(*rw.split_message(noheader)))
        # No closing delimiter: not a wrapper
        cut = self.fx.emls["wrapped_pkcs1"].replace(b"--_WRAP_b1_--", b"")
        self.assertIsNone(rw.unwrap_wrapper(*rw.split_message(cut)))

    def test_wrong_passphrase_fails_cleanly(self):
        r, out = self.file_run("oaep_b_only", secrets={"test-keys|id-b": "wrong"})
        self.assertEqual(r.returncode, 1)
        self.assertIsNone(out)
        self.assertNotIn("Traceback", r.stderr)

    def test_parser_matches_openssl(self):
        env, ris = self.rw.cms_recipients(self.fx.ders["oaep"])
        self.assertTrue(env)
        self.assertEqual([r["alg"] for r in ris], [self.rw.OID_OAEP] * 2)
        serials = {self.rw.cert_ident(c)["serial"]
                   for c in (self.fx.a_cert, self.fx.b_cert)}
        self.assertEqual({r["serial"] for r in ris}, serials)

    def test_selftest_without_imap(self):
        r = self.fx.run("--selftest", secrets={"test-keys|id-b": PASS_B,
                                               "imap|me": "pw"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("OK    a: key matches certificate", r.stdout)
        self.assertIn("OK    b: key matches certificate", r.stdout)
        self.assertIn("OK    re-encrypting to identity: a", r.stdout)
        self.assertIn("FAIL  IMAP login", r.stdout)

    def test_selftest_missing_keychain_item(self):
        r = self.fx.run("--selftest", secrets={"imap|me": "pw"})
        self.assertIn("FAIL  b: private key not readable: no keychain item "
                      "for service test-keys, account id-b", r.stdout)

    def test_missing_config_file(self):
        r = self.fx.run("--selftest",
                        config=os.path.join(self.fx.dir, "missing.ini"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("config file not found", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_version(self):
        r = subprocess.run([sys.executable, SCRIPT, "--version"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "smime-rewrap " + self.rw.__version__)


class ConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rw = load_module()
        cls.dir = tempfile.mkdtemp(prefix="rewrap-config-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def write(self, text):
        fd, path = tempfile.mkstemp(suffix=".ini", dir=self.dir)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        return path

    MINIMAL = "[imap]\nhost = imap.example.net\nuser = me@example.net\n" \
              "[identity:main]\nkey = main.key\ncert = main.pem\n"

    def test_full_config(self):
        path = self.write("""
# comment
[imap]
host = imap.example.net
port = 1993
ssl = no
user = me@example.net   ; login name, not an alias
folders = INBOX, Lists/Crypto
archive_folder = Originals
lookback_days = 7
keychain_service = svc-imap

[general]
rewrap_identity = new
key_keychain_service = svc-key
legacy_rewrap_headers = X-Old-Marker
unwrap = no
openssl = /opt/example/bin/openssl
log_file = ~/rw.log
lock_file = run/rw.lock
state_file = run/rw.state.json
notify = no

[launchd]
label = org.example.rewrap
interval = 600

[identity:old]
key = keys/old.key
cert = keys/old.pem
keychain_account = acct-old

[identity:new]
key = /abs/new.key
cert = /abs/new.pem
""")
        c = self.rw.load_config(path)
        base = os.path.dirname(path)
        self.assertEqual(c["imap_host"], "imap.example.net")
        self.assertEqual(c["imap_port"], 1993)
        self.assertIs(c["imap_ssl"], False)
        self.assertEqual(c["imap_user"], "me@example.net")
        self.assertEqual(c["folders"], ["INBOX", "Lists/Crypto"])
        self.assertEqual(c["archive_folder"], "Originals")
        self.assertEqual(c["lookback_days"], 7)
        self.assertEqual(c["imap_keychain_service"], "svc-imap")
        self.assertEqual(c["rewrap_identity"], "new")
        self.assertEqual(c["key_keychain_service"], "svc-key")
        self.assertEqual(c["legacy_rewrap_headers"], ["X-Old-Marker"])
        self.assertEqual(c["openssl"], "/opt/example/bin/openssl")
        self.assertEqual(c["log_file"], os.path.expanduser("~/rw.log"))
        self.assertEqual(c["lock_file"], os.path.join(base, "run", "rw.lock"))
        self.assertEqual(c["state_file"], os.path.join(base, "run", "rw.state.json"))
        self.assertIs(c["unwrap"], False)
        self.assertIs(c["notify"], False)
        self.assertEqual(c["launchd_label"], "org.example.rewrap")
        self.assertEqual(c["interval_seconds"], 600)
        self.assertEqual(c["identities"], [
            ("old", os.path.join(base, "keys", "old.key"),
             os.path.join(base, "keys", "old.pem"), "acct-old"),
            ("new", "/abs/new.key", "/abs/new.pem", "")])
        self.assertEqual(c["config_path"], path)

    def test_defaults(self):
        c = self.rw.load_config(self.write(self.MINIMAL))
        self.assertEqual(c["imap_port"], 993)
        self.assertIs(c["imap_ssl"], True)
        self.assertEqual(c["folders"], ["INBOX"])
        self.assertEqual(c["archive_folder"], "SMIME-Originals")
        self.assertEqual(c["lookback_days"], 30)
        self.assertEqual(c["imap_keychain_service"], "smime-rewrap-imap")
        self.assertEqual(c["key_keychain_service"], "smime-rewrap-key")
        self.assertEqual(c["legacy_rewrap_headers"], [])
        self.assertEqual(c["rewrap_identity"], "main")
        self.assertEqual(c["launchd_label"],
                         "io.github.7hdmm9pp2w-code.smime-rewrap")
        self.assertEqual(c["interval_seconds"], 300)
        self.assertIs(c["notify"], True)
        self.assertIs(c["unwrap"], True)
        self.assertEqual(c["log_file"], os.path.expanduser(
            "~/Library/Logs/smime-rewrap.log"))
        self.assertEqual(c["state_file"], os.path.expanduser(
            "~/Library/Caches/smime-rewrap.state.json"))

    def test_parse_wrap_fetch(self):
        data = [
            # wrapper: text + embedded message with an S/MIME part
            b'1 (UID 11 BODYSTRUCTURE (("TEXT" "PLAIN" ("CHARSET" "us-ascii") NIL '
            b'NIL "7BIT" 12 1 NIL NIL NIL NIL)("MESSAGE" "RFC822" NIL NIL NIL "7BIT" '
            b'900 ("date" "subj" NIL NIL NIL NIL NIL NIL NIL "<m@x>") ("APPLICATION" '
            b'"PKCS7-MIME" ("smime-type" "enveloped-data") NIL NIL "BASE64" 600 NIL '
            b'NIL NIL NIL) 12 NIL NIL NIL NIL) "MIXED" ("BOUNDARY" "b") NIL NIL NIL))',
            # ordinary attachment, file name as a literal
            (b'2 (UID 12 BODYSTRUCTURE (("TEXT" "PLAIN" NIL NIL NIL "7BIT" 5 1 NIL '
             b'NIL NIL NIL)("APPLICATION" "PDF" ("NAME" {5}', b"a.pdf"),
            b') NIL NIL "BASE64" 100 NIL NIL NIL NIL) "MIXED" ("BOUNDARY" "c") '
            b'NIL NIL NIL))',
            # lower case, with a literal that looks like a UID
            (b'3 (UID 13 BODYSTRUCTURE (("text" "plain" NIL NIL NIL "7bit" 5 1 NIL '
             b'NIL NIL NIL)("message" "rfc822" NIL NIL NIL "7bit" 900 ("date" {6}',
             b"UID 99"),
            b' NIL NIL NIL NIL NIL NIL NIL NIL) ("application" "x-pkcs7-mime" NIL '
            b'NIL NIL "base64" 600 NIL NIL NIL NIL) 12 NIL NIL NIL NIL) "mixed" '
            b'("boundary" "d") NIL NIL NIL))',
            None,
        ]
        self.assertEqual(self.rw.parse_wrap_fetch(data), [b"11", b"13"])
        self.assertEqual(self.rw.parse_wrap_fetch(None), [])

    def test_errors(self):
        cases = [
            ("[imap]\nfolder = INBOX\n[identity:a]\nkey = k\ncert = c\n",
             "unknown option(s) in [imap]: folder"),
            ("[imapx]\nhost = h\n[identity:a]\nkey = k\ncert = c\n",
             "unknown section [imapx]"),
            ("[imap]\nport = abc\n[identity:a]\nkey = k\ncert = c\n",
             "port = 'abc' is not a valid int"),
            ("[imap]\nlookback_days = 0\n[identity:a]\nkey = k\ncert = c\n",
             "lookback_days must be greater than 0"),
            ("[general]\nrewrap_identity = b\n[identity:a]\nkey = k\ncert = c\n",
             "there is no [identity:b]"),
            ("[identity:a]\nkey = k\n", "[identity:a] is missing cert"),
            ("[identity:a]\nkey = k\ncert = c\npassphrase = x\n",
             "unknown option(s) in [identity:a]: passphrase"),
            ("[imap]\nhost = h\n", "no [identity:NAME] section"),
        ]
        for text, msg in cases:
            with self.subTest(msg=msg):
                with self.assertRaises(self.rw.RewrapError) as cm:
                    self.rw.load_config(self.write(text))
                self.assertIn(msg, str(cm.exception))
        with self.assertRaises(self.rw.RewrapError) as cm:
            self.rw.load_config(os.path.join(self.dir, "nope.ini"))
        self.assertIn("config file not found", str(cm.exception))

    def test_imap_user_required(self):
        self.rw.load_config(self.write(
            "[imap]\nhost = imap.example.net\n"
            "[identity:a]\nkey = k\ncert = c\n"))
        with self.assertRaises(self.rw.RewrapError) as cm:
            self.rw.imap_connect()
        self.assertIn("[imap] user is not set", str(cm.exception))

    def test_keywords_allowed(self):
        class FakeImap:
            def __init__(self, data):
                self.data = data

            def response(self, code):
                return code, self.data

        rw = self.rw
        self.assertTrue(rw.keywords_allowed(FakeImap([None])))
        self.assertTrue(rw.keywords_allowed(FakeImap(
            [b"(\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)"])))
        self.assertTrue(rw.keywords_allowed(FakeImap(
            [b"(\\Seen $SmimeChecked $SmimeRewrapped $SmimeFailed)"])))
        self.assertFalse(rw.keywords_allowed(FakeImap(
            [b"(\\Answered \\Flagged \\Deleted \\Seen \\Draft)"])))

    def test_install_writes_launch_agent(self):
        home = tempfile.mkdtemp(dir=self.dir)
        path = self.write(self.MINIMAL + (
            "[general]\nlog_file = %s/Logs/agent.log\n"
            "[launchd]\nlabel = org.example.test\ninterval = 120\n" % home))
        fake = mock.Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
        plist_file = os.path.join(home, "Library", "LaunchAgents",
                                  "org.example.test.plist")
        with mock.patch.dict(os.environ, {"HOME": home}), \
                mock.patch.object(sys, "platform", "darwin"), \
                mock.patch.object(self.rw.subprocess, "run", fake), \
                contextlib.redirect_stdout(io.StringIO()):
            self.rw.load_config(path)
            self.rw.install()
            with open(plist_file, "rb") as f:
                pl = plistlib.load(f)
            self.rw.uninstall()
        self.assertEqual(pl["Label"], "org.example.test")
        self.assertEqual(pl["ProgramArguments"], [
            sys.executable, os.path.realpath(SCRIPT), "--config", path, "--run"])
        self.assertEqual(pl["StartInterval"], 120)
        self.assertIs(pl["RunAtLoad"], True)
        self.assertEqual(pl["StandardOutPath"], home + "/Logs/agent.log")
        self.assertEqual(pl["StandardErrorPath"], home + "/Logs/agent.log")
        self.assertFalse(os.path.exists(plist_file))
        dom = "gui/%d" % os.getuid()
        self.assertEqual([c.args[0] for c in fake.call_args_list], [
            ["/bin/launchctl", "bootout", dom, plist_file],
            ["/bin/launchctl", "bootstrap", dom, plist_file],
            ["/bin/launchctl", "bootout", dom, plist_file]])

    def test_install_refused_off_macos(self):
        self.rw.load_config(self.write(self.MINIMAL))
        with mock.patch.object(sys, "platform", "linux"), \
                self.assertRaises(self.rw.RewrapError):
            self.rw.install()


class InitTests(unittest.TestCase):
    """The --init setup assistant. The keychain is never touched: the test
    secrets variable switches it to test mode."""

    @classmethod
    def setUpClass(cls):
        cls.fx = Fixture()
        cls.rw = load_module()
        cls.p12 = os.path.join(cls.fx.pki, "a.p12")
        ossl("pkcs12", "-export", "-in", cls.fx.a_cert, "-inkey", cls.fx.a_key,
             "-out", cls.p12, "-passout", "pass:export-pw")
        # Like older exports from Keychain Access (needs OpenSSL's legacy
        # provider to create; skipped if it is not available)
        cls.p12_legacy = os.path.join(cls.fx.pki, "a-legacy.p12")
        r = ossl("pkcs12", "-export", "-legacy", "-in", cls.fx.a_cert,
                 "-inkey", cls.fx.a_key, "-out", cls.p12_legacy,
                 "-passout", "pass:export-pw", check=False)
        if r.returncode != 0:
            cls.p12_legacy = None

    @classmethod
    def tearDownClass(cls):
        cls.fx.cleanup()

    @staticmethod
    def lines(*answers):
        return "\n".join(answers) + "\n"

    def assert_key_matches(self, key, passphrase, cert):
        pub = ossl("pkey", "-in", key, "-passin", "pass:" + passphrase,
                   "-pubout").stdout
        self.assertEqual(pub, ossl("x509", "-in", cert, "-noout",
                                   "-pubkey").stdout)

    def test_init_pem_two_identities(self):
        path = os.path.join(self.fx.dir, "init-pem", "config.ini")
        r = self.fx.run("--init", config=path, stdin_text=self.lines(
            "imap.example.net", "", "me@example.net", "INBOX, Lists/Crypto", "",
            # identity 1: default name, PEM key, certificate next to it, more
            "", self.fx.a_key, "", "y",
            # identity 2: default name, encrypted key, default keychain account
            "", self.fx.b_key, "", "", "",
            # rewrap identity, self-test
            "", "n"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        c = self.rw.load_config(path)
        self.assertEqual(c["imap_host"], "imap.example.net")
        self.assertEqual(c["imap_port"], 993)
        self.assertIs(c["imap_ssl"], True)
        self.assertEqual(c["imap_user"], "me@example.net")
        self.assertEqual(c["folders"], ["INBOX", "Lists/Crypto"])
        self.assertEqual(c["archive_folder"], "SMIME-Originals")
        self.assertEqual(c["rewrap_identity"], "current")
        self.assertEqual(c["identities"], [
            ("current", self.fx.a_key, self.fx.a_cert, ""),
            ("previous", self.fx.b_key, self.fx.b_cert, "smime-previous")])
        self.assertIn("Test mode: keychain not changed (the IMAP app password)",
                      r.stdout)
        self.assertIn("Test mode: keychain not changed (the passphrase of key "
                      "'previous')", r.stdout)
        self.assertIn("smime-rewrap --config '%s' --dry-run" % path, r.stdout)

    def test_init_keeps_existing_config(self):
        path = self.fx.config()
        with open(path) as f:
            before = f.read()
        r = self.fx.run("--init", config=path, stdin_text="\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Nothing changed", r.stdout)
        with open(path) as f:
            self.assertEqual(f.read(), before)

    def test_init_aborts_cleanly(self):
        path = os.path.join(self.fx.dir, "init-abort", "config.ini")
        r = self.fx.run("--init", config=path, stdin_text="imap.example.net\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Aborted.", r.stdout)
        self.assertNotIn("Traceback", r.stderr)
        self.assertFalse(os.path.exists(path))

    def test_init_p12(self):
        path = os.path.join(self.fx.dir, "init-p12", "config.ini")
        answers = ["imap.example.net", "", "me@example.net", "", "",
                   "", self.p12, "", "",   # name, .p12, keychain account, more
                   "n"]                    # self-test
        passwords = ["export-pw", "new-key-pw", "new-key-pw"]
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"SMIME_REWRAP_TEST_SECRETS": "{}"}), \
                mock.patch("builtins.input", side_effect=answers), \
                mock.patch.object(self.rw.getpass, "getpass",
                                  side_effect=passwords), \
                contextlib.redirect_stdout(out):
            rc = self.rw.init_wizard(path)
        self.assertEqual(rc, 0, out.getvalue())
        c = self.rw.load_config(path)
        name, key, cert, account = c["identities"][0]
        dest = os.path.join(os.path.dirname(path), "keys", "current")
        self.assertEqual((name, key, cert, account), (
            "current", os.path.join(dest, "privatekey.pem"),
            os.path.join(dest, "cert.pem"), "smime-current"))
        self.assertEqual(os.stat(key).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(dest).st_mode & 0o777, 0o700)
        with open(key, "rb") as f:
            self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", f.read())
        self.assertEqual(self.rw.cert_ident(cert)["serial"],
                         self.rw.cert_ident(self.fx.a_cert)["serial"])
        self.assert_key_matches(key, "new-key-pw", self.fx.a_cert)

    def test_import_p12_legacy(self):
        if not self.p12_legacy:
            self.skipTest("OpenSSL legacy provider not available")
        dest = os.path.join(self.fx.dir, "legacy-import")
        key, cert = self.rw.import_p12(self.p12_legacy, dest, "export-pw", "pw-2")
        self.assert_key_matches(key, "pw-2", self.fx.a_cert)
        # The extracted key is AES-256 encrypted even from a legacy export
        self.assertIn("aes-256-cbc", ossl("asn1parse", "-in", key).stdout.decode())

    def test_import_p12_wrong_password(self):
        dest = os.path.join(self.fx.dir, "wrong-import")
        with self.assertRaises(self.rw.RewrapError) as cm:
            self.rw.import_p12(self.p12, dest, "not-the-password", "pw")
        self.assertIn("wrong password?", str(cm.exception))
        self.assertFalse(os.path.exists(dest))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def user_exists(name):
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


@unittest.skipUnless(DOVECOT, "Dovecot not installed")
class ImapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fx = Fixture()
        d = os.path.join(cls.fx.dir, "dovecot")
        os.makedirs(d + "/mail")
        os.chmod(d, 0o755)
        cls.port = free_port()
        if os.geteuid() == 0:
            mail_user = "nobody"
            login_user = "dovenull" if user_exists("dovenull") else "nobody"
            internal = "dovecot" if user_exists("dovecot") else "nobody"
        else:
            mail_user = login_user = internal = pwd.getpwuid(os.getuid()).pw_name
        pw = pwd.getpwnam(mail_user)
        os.chown(d + "/mail", pw.pw_uid, pw.pw_gid)
        with open(d + "/passwd", "w") as f:
            f.write("me:{PLAIN}pw:%d:%d::%s/mail/me\n" % (pw.pw_uid, pw.pw_gid, d))
        cls.conf = d + "/dovecot.conf"
        with open(cls.conf, "w") as f:
            f.write("""protocols = imap
listen = 127.0.0.1
base_dir = {d}/run
ssl = no
auth_mechanisms = plain login
disable_plaintext_auth = no
mail_location = maildir:~/Maildir
mail_uid = {uid}
mail_gid = {gid}
first_valid_uid = 1
default_internal_user = {iu}
default_internal_group = {ig}
default_login_user = {lu}
log_path = {d}/dovecot.log
service anvil {{
  chroot =
}}
service imap-login {{
  chroot =
  inet_listener imap {{
    port = {port}
  }}
  inet_listener imaps {{
    port = 0
  }}
}}
passdb {{
  driver = passwd-file
  args = {d}/passwd
}}
userdb {{
  driver = passwd-file
  args = {d}/passwd
}}
""".format(d=d, uid=pw.pw_uid, gid=pw.pw_gid,
           ig=grp.getgrgid(pwd.getpwnam(internal).pw_gid).gr_name, iu=internal,
           lu=login_user, port=cls.port))
        subprocess.run([DOVECOT, "-c", cls.conf], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)  # the daemon keeps pipes open
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        cls.imap_section = {"host": "127.0.0.1", "port": str(cls.port),
                            "ssl": "no", "user": "me",
                            "keychain_service": "imap"}
        cls.secrets = {"test-keys|id-b": PASS_B, "imap|me": "pw"}

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["doveadm", "-c", cls.conf, "stop"],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        cls.fx.cleanup()

    def imap(self):
        m = imaplib.IMAP4("127.0.0.1", self.port)
        m.login("me", "pw")
        return m

    def state(self, folder):
        m = self.imap()
        out = {}
        typ, _ = m.select(folder, readonly=True)
        if typ == "OK":
            _, d = m.uid("SEARCH", "ALL")
            for uid in d[0].split():
                _, x = m.uid("FETCH", uid, "(FLAGS INTERNALDATE BODY.PEEK[])")
                meta = x[0][0].decode()
                mid = re.search(rb"Message-ID: <([^>]+)>", x[0][1]).group(1).decode()
                flags = set(re.search(r"FLAGS \(([^)]*)\)", meta).group(1).split())
                flags.discard("\\Recent")
                out[mid] = {"flags": flags,
                            "date": re.search(r'INTERNALDATE "([^"]+)"', meta).group(1),
                            "raw": x[0][1]}
        m.logout()
        return out

    def run_rw(self, *args, identities=None, general=None, secrets=None):
        cfg = self.fx.config(imap=self.imap_section, identities=identities,
                             general=general)
        return self.fx.run(*args, config=cfg,
                           secrets=self.secrets if secrets is None else secrets)

    def test_mailbox_flow(self):
        m = self.imap()
        today = time.strftime("%d-%b-%Y", time.gmtime())
        m.append("INBOX", None, '"%s 12:37:20 +0000"' % today, self.fx.emls["oaep"])
        m.append("INBOX", "(\\Seen \\Answered)", '"%s 11:33:35 +0000"' % today,
                 self.fx.emls["oaep_ber"])
        for n in ("pkcs1", "other", "plain", "broken", "forwarded", "attachment"):
            m.append("INBOX", "(\\Seen)", '"%s 10:00:00 +0000"' % today, self.fx.emls[n])
        m.append("INBOX", "(\\Seen $Label1)", '"%s 09:00:00 +0000"' % today,
                 self.fx.emls["wrapped_pkcs1"])
        m.append("INBOX", None, '"%s 08:00:00 +0000"' % today,
                 self.fx.emls["wrapped_oaep"])
        m.create("Archive")
        m.append("Archive", "(\\Seen)", '"01-Mar-2025 09:00:00 +0000"',
                 self.fx.emls["oaep_ski"])
        m.logout()
        before = self.state("INBOX")

        # A dry run changes nothing
        r = self.run_rw("--dry-run")
        self.assertIn("dry run: 4 message(s) would be changed", r.stderr)
        self.assertIn("WOULD unwrap (a)", r.stderr)
        self.assertIn("WOULD unwrap and rewrap", r.stderr)
        self.assertEqual({k: v["flags"] for k, v in self.state("INBOX").items()},
                         {k: v["flags"] for k, v in before.items()})
        self.assertFalse(os.path.exists(self.fx.state_file))

        # Real run
        r = self.run_rw("--run")
        self.assertEqual(r.returncode, 0, r.stderr)
        inbox, arch = self.state("INBOX"), self.state("SMIME-Originals")
        for mid in ("MID-oaep@example.org", "MID-oaep_ber@example.org"):
            self.assertIn(mid, inbox)
            self.assertIn(mid, arch)
            self.assertEqual(inbox[mid]["date"], before[mid]["date"])
            self.assertIn("$SmimeRewrapped", inbox[mid]["flags"])
            self.fx.verify_rewrapped(self, inbox[mid]["raw"], before[mid]["raw"])
        self.assertEqual(inbox["MID-oaep_ber@example.org"]["flags"] - {
            "$SmimeRewrapped", "$SmimeChecked"}, {"\\Seen", "\\Answered"})
        self.assertNotIn("\\Seen", inbox["MID-oaep@example.org"]["flags"])
        for mid in ("MID-pkcs1@example.org", "MID-other@example.org", "broken@x",
                    "MID-forwarded@example.net"):
            self.assertIn("$SmimeChecked", inbox[mid]["flags"])
        self.assertNotIn("$SmimeChecked", inbox["plain@x"]["flags"])
        self.assertEqual(inbox["attachment@x"]["flags"], {"\\Seen"})
        # Disclaimer wrappers: the embedded original replaces the wrapper,
        # which goes to the archive folder
        mid = "MID-wrapped_pkcs1@example.org"
        self.fx.verify_unwrapped(self, inbox[mid]["raw"], "wrapped_pkcs1")
        self.assertEqual(inbox[mid]["date"], before[mid]["date"])
        self.assertEqual(inbox[mid]["flags"], {"\\Seen", "$Label1",
                                               "$SmimeRewrapped", "$SmimeChecked"})
        self.assertEqual(arch[mid]["raw"], before[mid]["raw"])
        mid = "MID-wrapped_oaep@example.org"
        self.fx.verify_rewrapped(self, inbox[mid]["raw"],
                                 self.fx.inners["wrapped_oaep"])
        self.assertEqual(arch[mid]["raw"], before[mid]["raw"])
        with open(self.fx.state_file) as f:
            st = json.load(f)
        self.assertIn("me@127.0.0.1:%d/INBOX" % self.port, st)

        # Second run: idempotent
        self.run_rw("--run")
        self.assertEqual(set(self.state("INBOX")), set(inbox))
        self.assertEqual(len(self.state("SMIME-Originals")), 4)

        # One-off look-back with --days/--folder finds the old message
        r = self.run_rw("--dry-run", "--days", "3650", "--folder", "Archive")
        self.assertIn("dry run: 1 message(s) would be changed", r.stderr)

        # Failure path: only the old identity, with a wrong passphrase
        m = self.imap()
        m.append("INBOX", None, None, self.fx.emls["oaep_b_only"])
        m.logout()
        bad = {"identities": [("b", self.fx.b_key, self.fx.b_cert, "id-b")],
               "general": {"rewrap_identity": "b"},
               "secrets": {"test-keys|id-b": "wrong", "imap|me": "pw"}}
        self.run_rw("--run", **bad)
        self.run_rw("--run", **bad)
        st = self.state("INBOX")["MID-oaep_b_only@example.org"]
        self.assertIn("$SmimeFailed", st["flags"])
        # A failure is logged once, not on every run
        with open(self.fx.log_file, encoding="utf-8") as f:
            errors = [ln for ln in f
                      if " ERROR " in ln and "oaep b only" in ln]  # Q-encoding: _ = space
        self.assertEqual(len(errors), 1)

        # --retry-failed clears the keyword; with the right passphrase the
        # next run succeeds
        r = self.run_rw("--retry-failed")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[INBOX] 1 message(s) will be retried", r.stderr)
        st = self.state("INBOX")["MID-oaep_b_only@example.org"]
        self.assertNotIn("$SmimeFailed", st["flags"])
        with open(self.fx.state_file) as f:       # whole period once more
            self.assertNotIn("me@127.0.0.1:%d/INBOX" % self.port, json.load(f))
        self.run_rw("--run")
        st = self.state("INBOX")["MID-oaep_b_only@example.org"]
        self.assertIn("$SmimeRewrapped", st["flags"])
        self.assertEqual(len(self.state("SMIME-Originals")), 5)

    def test_wrapper_failure_and_retry(self):
        # A wrapper whose embedded message cannot be decrypted (here: wrong
        # passphrase for identity b) gets $SmimeFailed. After --retry-failed
        # it is found again although the state file says its UID has
        # already been looked at.
        m = self.imap()
        m.create("Wrapped")
        m.append("Wrapped", None, None, self.fx.emls["wrapped_mixed"])
        m.logout()
        mid = "MID-wrapped_mixed@example.org"
        wrong = {"test-keys|id-b": "wrong", "imap|me": "pw"}
        r = self.run_rw("--run", "--folder", "Wrapped", secrets=wrong)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("$SmimeFailed", self.state("Wrapped")[mid]["flags"])
        self.run_rw("--run", "--folder", "Wrapped")   # right passphrase
        self.assertIn("$SmimeFailed", self.state("Wrapped")[mid]["flags"])
        r = self.run_rw("--retry-failed", "--folder", "Wrapped")
        self.assertIn("[Wrapped] 1 message(s) will be retried", r.stderr)
        self.run_rw("--run", "--folder", "Wrapped")
        st = self.state("Wrapped")[mid]
        self.assertIn("$SmimeRewrapped", st["flags"])
        self.assertIn(b"X-Smime-Rewrap: unwrapped (b); ", st["raw"])
        self.assertIn(mid, self.state("SMIME-Originals"))

    def test_selftest_with_imap(self):
        r = self.run_rw("--selftest")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK    logged in as me on 127.0.0.1:%d" % self.port, r.stdout)
        self.assertIn("OK    folder INBOX (custom keywords allowed)", r.stdout)


if __name__ == "__main__":
    unittest.main()
