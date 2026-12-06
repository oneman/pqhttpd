#!/usr/bin/env python3
"""Unit tests for pqproxy's parser and decryptor (no network, no OpenSSL).

    python3 pqproxy/tests/test_unit.py
"""

import os
import random
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import tlsparse as P  # noqa: E402
import tlsdecrypt as D  # noqa: E402


# ----------------------------------------------------------------------------
# builders for synthetic TLS

def u8(v): return bytes([v])
def u16(v): return struct.pack(">H", v)
def u24(v): return struct.pack(">I", v)[1:]
def vec(n, b): return {1: u8, 2: u16, 3: u24}[n](len(b)) + b
def ext(t, body): return u16(t) + vec(2, body)


def client_hello(groups=(0x0202,), shares=((0x0202, 1568),), suites=(0x1302,), sigalgs=(0x0906,),
                 versions=(0x0304,), sni=b"localhost", random_=b"\x11" * 32, extra=b""):
    exts = b""
    if sni is not None:
        exts += ext(0, vec(2, u8(0) + vec(2, sni)))
    exts += ext(10, vec(2, b"".join(u16(g) for g in groups)))
    exts += ext(13, vec(2, b"".join(u16(s) for s in sigalgs)))
    exts += ext(16, vec(2, vec(1, b"http/1.1")))
    exts += ext(43, vec(1, b"".join(u16(v) for v in versions)))
    exts += ext(51, vec(2, b"".join(u16(g) + vec(2, b"\xAB" * n) for g, n in shares)))
    exts += extra
    body = u16(0x0303) + random_ + vec(1, b"\x22" * 32) + vec(2, b"".join(u16(s) for s in suites)) \
        + vec(1, b"\x00") + vec(2, exts)
    return u8(1) + u24(len(body)) + body


def server_hello(group=0x0202, share=1568, suite=0x1302, hrr=False):
    rnd = P.HRR_RANDOM if hrr else b"\x33" * 32
    ks = u16(group) if hrr else u16(group) + vec(2, b"\xCD" * share)
    exts = ext(43, u16(0x0304)) + ext(51, ks)
    body = u16(0x0303) + rnd + vec(1, b"\x22" * 32) + u16(suite) + u8(0) + vec(2, exts)
    return u8(2) + u24(len(body)) + body


def record(ctype, payload):
    return u8(ctype) + u16(0x0303) + u16(len(payload)) + payload


def feed_all(conn, chunks):
    out = []
    for d, data in chunks:
        out += conn.feed(d, data)
    return out


# ----------------------------------------------------------------------------

class ParseTests(unittest.TestCase):
    def test_cnsa_client_hello(self):
        c = P.Connection(1)
        recs = c.feed("c2s", record(22, client_hello()))
        self.assertEqual(len(recs), 1)
        r = recs[0]
        self.assertEqual(r["title"], "ClientHello")
        self.assertTrue(all(ch["ok"] for ch in r["checks"]), r["checks"])
        self.assertEqual(len(r["checks"]), 5)
        info = r["messages"][0]["info"]
        self.assertEqual(info["shares"], [(0x0202, 1568)])
        self.assertEqual(info["sni"], "localhost")
        self.assertEqual(r["wire"], 5 + r["length"])
        ks = [b for b in r["bars"] if b["label"] == "key_share"][0]
        self.assertEqual(ks["bytes"], 4 + 2 + 4 + 1568)

    def test_non_cnsa_client_hello_flags_every_rule(self):
        c = P.Connection(1)
        ch = client_hello(groups=(0x11EC, 0x001D, 0x0202), shares=((0x11EC, 1216), (0x001D, 32)),
                          suites=(0x1302, 0x1301, 0x1303), sigalgs=(0x0906, 0x0403),
                          versions=(0x0304, 0x0303))
        r = c.feed("c2s", record(22, ch))[0]
        bad = {x["label"] for x in r["checks"] if not x["ok"]}
        self.assertEqual(bad, {"TLS 1.3 only", "AES-256-GCM / SHA-384 only", "ML-KEM-1024 only",
                               "ML-KEM-1024 key share", "ML-DSA-87 signatures only"})
        self.assertIn("X25519MLKEM768", " ".join(v for _, v in r["fields"]))

    def test_byte_by_byte_equals_whole(self):
        data = record(22, client_hello()) + record(20, b"\x01")
        whole = P.Connection(1).feed("c2s", data)
        c = P.Connection(1)
        parts = []
        for i in range(len(data)):
            parts += c.feed("c2s", data[i:i + 1])
        strip = lambda rs: [{k: v for k, v in r.items() if k != "t"} for r in rs]  # noqa: E731
        self.assertEqual(strip(whole), strip(parts))
        self.assertEqual([r["title"] for r in parts], ["ClientHello", "ChangeCipherSpec"])

    def test_handshake_message_split_across_records(self):
        ch = client_hello()
        a, b = ch[:700], ch[700:]
        c = P.Connection(1)
        r1 = c.feed("c2s", record(22, a))
        r2 = c.feed("c2s", record(22, b))
        self.assertEqual(r1[0]["title"], "Handshake fragment")
        self.assertIn("ClientHello", r1[0]["fields"][-1][1])
        self.assertEqual(r2[0]["title"], "ClientHello")
        self.assertTrue(all(ch_["ok"] for ch_ in r2[0]["checks"]))

    def test_two_messages_in_one_record(self):
        c = P.Connection(1)
        c.feed("c2s", record(22, client_hello()))
        r = c.feed("s2c", record(22, server_hello() + u8(20) + u24(48) + b"\0" * 48))[0]
        self.assertEqual(r["title"], "ServerHello + Finished")

    def test_server_hello_and_hrr(self):
        c = P.Connection(1)
        c.feed("c2s", record(22, client_hello(groups=(0x11EC, 0x0202), shares=((0x11EC, 1216),))))
        r = c.feed("s2c", record(22, server_hello(hrr=True)))[0]
        self.assertEqual(r["title"], "HelloRetryRequest")
        self.assertTrue(c.hrr)
        self.assertFalse(c.server_hello)
        c.feed("c2s", record(22, client_hello()))
        r = c.feed("s2c", record(22, server_hello()))[0]
        self.assertEqual(r["title"], "ServerHello")
        self.assertEqual(r["messages"][0]["info"]["share_len"], 1568)
        self.assertTrue(all(x["ok"] for x in r["checks"]))
        self.assertEqual(c.suite, 0x1302)

    def test_inference_without_keys(self):
        c = P.Connection(1)
        feed_all(c, [("c2s", record(22, client_hello())), ("s2c", record(22, server_hello()))])
        rs = feed_all(c, [("s2c", record(20, b"\x01") + record(23, b"\0" * 38) + record(23, b"\0" * 7586)),
                          ("c2s", record(20, b"\x01") + record(23, b"\0" * 69)),
                          ("c2s", record(23, b"\0" * 93)), ("s2c", record(23, b"\0" * 234))])
        self.assertEqual([r["title"] for r in rs], [
            "ChangeCipherSpec", "Encrypted handshake (server)", "Encrypted handshake (server)",
            "ChangeCipherSpec", "Encrypted handshake (client)", "Encrypted application data",
            "Encrypted application data"])
        self.assertTrue(all(r["inferred"] for r in rs if r["encrypted"]))
        self.assertIn("69", " ".join(rs[4]["explain"]))

    def test_plain_alert(self):
        c = P.Connection(1)
        c.feed("c2s", record(22, client_hello(groups=(0x001D,), shares=((0x001D, 32),))))
        r = c.feed("s2c", record(21, b"\x02\x28"))[0]
        self.assertEqual(r["title"], "Alert: handshake_failure")
        self.assertEqual(r["kind"], "alert")

    def test_not_tls(self):
        c = P.Connection(1)
        r = c.feed("c2s", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertEqual(r[0]["title"], "Not TLS")
        self.assertIn("plain-text HTTP", r[0]["explain"][0])
        self.assertEqual(c.feed("c2s", b"more"), [])       # direction stays dead, no exception

    def test_oversized_record_header(self):
        c = P.Connection(1)
        c.feed("c2s", record(22, client_hello()))
        r = c.feed("c2s", b"\x17\x03\x03\xff\xff")
        self.assertEqual(r[0]["title"], "Bad record")

    def test_huge_handshake_length(self):
        c = P.Connection(1)
        r = c.feed("c2s", record(22, b"\x01\xff\xff\xff" + b"\0" * 10))
        self.assertIn("too large", " ".join(r[0]["explain"]))

    def test_truncated_client_hello_is_explained(self):
        ch = client_hello()
        bad = ch[:4] + ch[4:60]                     # length says more than the body has
        bad = u8(1) + u24(56) + ch[4:60]
        r = P.Connection(1).feed("c2s", record(22, bad))[0]
        self.assertIn("could not be parsed", " ".join(r["explain"]))

    def test_fuzz_never_raises(self):
        rnd = random.Random(1234)
        base = [record(22, client_hello()), record(22, server_hello()), record(20, b"\x01"),
                record(23, b"\0" * 100), record(21, b"\x01\x00")]
        for it in range(3000):
            data = bytearray(b"".join(rnd.sample(base, rnd.randint(1, len(base)))))
            for _ in range(rnd.randint(0, 12)):
                k = rnd.randrange(len(data))
                data[k] = rnd.randrange(256)
            if rnd.random() < 0.3:
                data = data[:rnd.randrange(len(data) + 1)]
            c = P.Connection(it)
            pos = 0
            while pos < len(data):
                n = rnd.randint(1, 300)
                for r in c.feed(rnd.choice(["c2s", "s2c"]), bytes(data[pos:pos + n])):
                    self.assertIn("title", r)
                pos += n
            c.give_up()

    def test_fuzz_x509(self):
        rnd = random.Random(99)
        for _ in range(3000):
            der = bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 200)))
            if rnd.random() < 0.5:
                der = b"\x30" + bytes([len(der) & 0x7F]) + der
            try:
                P.parse_x509(der)
            except P.ParseError:
                pass


# ----------------------------------------------------------------------------

@unittest.skipUnless(D.HAVE_AEAD, "cryptography not installed")
class DecryptTests(unittest.TestCase):
    def test_hkdf_expand_label_rfc8448(self):
        # RFC 8448 section 3 (TLS_AES_128_GCM_SHA256): handshake traffic keys
        import hashlib
        s = bytes.fromhex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
        self.assertEqual(D.hkdf_expand_label(hashlib.sha256, s, b"key", b"", 16).hex(),
                         "3fce516009c21727d0f2e4e86ee403bc")
        self.assertEqual(D.hkdf_expand_label(hashlib.sha256, s, b"iv", b"", 12).hex(),
                         "5d313eb2671276ee13000b30")
        c = bytes.fromhex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
        self.assertEqual(D.hkdf_expand_label(hashlib.sha256, c, b"key", b"", 16).hex(),
                         "dbfaa693d1762c5b666af5d950258d01")
        self.assertEqual(D.hkdf_expand_label(hashlib.sha256, c, b"iv", b"", 12).hex(),
                         "5bd3c71b836e0b76bb73265f")

    def _session(self, path, secrets, client_random, mode="w"):
        with open(path, mode) as f:
            for label, sec in secrets.items():
                f.write("%s %s %s\n" % (label, client_random.hex(), sec.hex()))

    @staticmethod
    def seal(secret, seq, inner_type, plaintext, pad=0):
        import hashlib
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key = D.hkdf_expand_label(hashlib.sha384, secret, b"key", b"", 32)
        iv = D.hkdf_expand_label(hashlib.sha384, secret, b"iv", b"", 12)
        nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))
        inner = plaintext + bytes([inner_type]) + b"\0" * pad
        hdr = b"\x17\x03\x03" + u16(len(inner) + 16)
        return hdr + AESGCM(key).encrypt(nonce, inner, hdr)

    def test_full_decrypted_flow_with_late_keylog(self):
        import hashlib
        cr = b"\x11" * 32
        sec = {k: hashlib.sha384(k.encode()).digest() for k in D.LABELS.values()}
        with tempfile.TemporaryDirectory() as td:
            kl = os.path.join(td, "keys.txt")
            open(kl, "w").close()
            dec = D.Decryptor(D.KeyLog(kl))
            c = P.Connection(1, dec)
            S = sec["SERVER_HANDSHAKE_TRAFFIC_SECRET"]
            C = sec["CLIENT_HANDSHAKE_TRAFFIC_SECRET"]
            SA, CA = sec["SERVER_TRAFFIC_SECRET_0"], sec["CLIENT_TRAFFIC_SECRET_0"]
            ee_body = vec(2, ext(16, vec(2, vec(1, b"http/1.1"))))
            ee = u8(8) + u24(len(ee_body)) + ee_body
            fin = u8(20) + u24(48) + b"\x07" * 48
            out = feed_all(c, [("c2s", record(22, client_hello(random_=cr))),
                               ("s2c", record(22, server_hello()) + record(20, b"\x01")),
                               ("s2c", self.seal(S, 0, 22, ee, pad=5) + self.seal(S, 1, 22, fin))])
            # the encrypted records are held until the keys appear
            self.assertEqual([r["title"] for r in out], ["ClientHello", "ServerHello", "ChangeCipherSpec"])
            self.assertIsNotNone(c.oldest_held())
            # a half-written key log line must not be used
            with open(kl, "a") as f:
                f.write("SERVER_HANDSHAKE_TRAFFIC_SECRET %s %s" % (cr.hex(), S.hex()[:20]))
            self.assertEqual(c.drain(), [])
            # the writer rewrites the file (new content, same inode): must start over
            self._session(kl, sec, cr)
            out = c.drain()
            self.assertEqual([r["title"] for r in out], ["EncryptedExtensions", "Finished"])
            self.assertTrue(all(r["decrypted"] for r in out))
            self.assertIn("5 B padding", out[0]["explain"][-1])
            out = feed_all(c, [
                ("c2s", record(20, b"\x01") + self.seal(C, 0, 22, fin)),
                ("c2s", self.seal(CA, 0, 23, b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n")),
                ("s2c", self.seal(SA, 0, 23, b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")),
                ("s2c", self.seal(SA, 1, 23, b"more body")),
                ("c2s", self.seal(CA, 1, 21, b"\x01\x00"))])
            self.assertEqual([r["title"] for r in out], [
                "ChangeCipherSpec", "Finished", "HTTP request: GET /x HTTP/1.1",
                "HTTP response: HTTP/1.1 200 OK", "HTTP data (server → client)", "Alert: close_notify"])
            self.assertIn("Host: h", out[2]["http_head"])
            self.assertTrue(out[2].get("http_start"))

    def test_key_update(self):
        import hashlib
        cr = b"\x22" * 32
        sec = {k: hashlib.sha384(b"x" + k.encode()).digest() for k in D.LABELS.values()}
        with tempfile.TemporaryDirectory() as td:
            kl = os.path.join(td, "keys.txt")
            self._session(kl, sec, cr)
            c = P.Connection(1, D.Decryptor(D.KeyLog(kl)))
            fin = u8(20) + u24(48) + b"\x07" * 48
            SA = sec["SERVER_TRAFFIC_SECRET_0"]
            SA1 = D.hkdf_expand_label(hashlib.sha384, SA, b"traffic upd", b"", 48)
            out = feed_all(c, [("c2s", record(22, client_hello(random_=cr))),
                               ("s2c", record(22, server_hello())),
                               ("s2c", self.seal(sec["SERVER_HANDSHAKE_TRAFFIC_SECRET"], 0, 22, fin)),
                               ("s2c", self.seal(SA, 0, 22, u8(24) + u24(1) + b"\x00")),
                               ("s2c", self.seal(SA1, 0, 23, b"HTTP/1.1 204 No Content\r\n\r\n"))])
            self.assertEqual([r["title"] for r in out][-2:], ["KeyUpdate", "HTTP response: HTTP/1.1 204 No Content"])

    def test_wrong_keys_fall_back_to_inference(self):
        import hashlib
        cr = b"\x33" * 32
        with tempfile.TemporaryDirectory() as td:
            kl = os.path.join(td, "keys.txt")
            self._session(kl, {"SERVER_HANDSHAKE_TRAFFIC_SECRET": b"\x01" * 48}, cr)
            c = P.Connection(1, D.Decryptor(D.KeyLog(kl)))
            real = hashlib.sha384(b"real").digest()
            out = feed_all(c, [("c2s", record(22, client_hello(random_=cr))),
                               ("s2c", record(22, server_hello())),
                               ("s2c", self.seal(real, 0, 22, b"\x08\x00\x00\x02\x00\x00")),
                               ("s2c", self.seal(real, 1, 22, b"\x08\x00\x00\x02\x00\x00"))])
            self.assertEqual(out[2]["title"], "Encrypted handshake (server)")
            self.assertIn("authentication failed", out[2]["decrypt_error"])
            self.assertTrue(out[3]["inferred"])

    def test_give_up_when_keys_never_come(self):
        with tempfile.TemporaryDirectory() as td:
            kl = os.path.join(td, "missing.txt")
            c = P.Connection(1, D.Decryptor(D.KeyLog(kl)))
            out = feed_all(c, [("c2s", record(22, client_hello())), ("s2c", record(22, server_hello())),
                               ("s2c", record(23, b"\0" * 50)), ("c2s", record(20, b"\x01"))])
            self.assertEqual(len(out), 2)               # ClientHello, ServerHello; rest held in order
            out = c.give_up()
            self.assertEqual([r["title"] for r in out], ["Encrypted handshake (server)", "ChangeCipherSpec"])
            self.assertIsNone(c.oldest_held())

    def test_give_up_keeps_arrival_order_across_directions(self):
        # regression: the client's (inferred) Finished must not turn the server's
        # earlier, still-held handshake records into "application data"
        with tempfile.TemporaryDirectory() as td:
            c = P.Connection(1, D.Decryptor(D.KeyLog(os.path.join(td, "none.txt"))))
            feed_all(c, [("c2s", record(22, client_hello())), ("s2c", record(22, server_hello())),
                         ("s2c", record(23, b"\0" * 38) + record(23, b"\0" * 7586)),
                         ("c2s", record(20, b"\x01") + record(23, b"\0" * 69)),
                         ("c2s", record(23, b"\0" * 93))])
            out = c.give_up()
            self.assertEqual([r["title"] for r in out], [
                "Encrypted handshake (server)", "Encrypted handshake (server)", "ChangeCipherSpec",
                "Encrypted handshake (client)", "Encrypted application data"])

    def test_keylog_replaced_and_garbage_lines(self):
        with tempfile.TemporaryDirectory() as td:
            kl = os.path.join(td, "k.txt")
            with open(kl, "w") as f:
                f.write("# comment\nGARBAGE\nCLIENT_RANDOM zz yy\nX %s %s\n" % ("00" * 31, "11" * 48))
            k = D.KeyLog(kl)
            k.refresh()
            self.assertEqual(k.secrets, {})
            os.unlink(kl)
            with open(kl, "w") as f:
                f.write("CLIENT_TRAFFIC_SECRET_0 %s %s\n" % ("ab" * 32, "cd" * 48))
            k.refresh()
            self.assertEqual(k.get(bytes.fromhex("ab" * 32), "CLIENT_TRAFFIC_SECRET_0"), bytes.fromhex("cd" * 48))


if __name__ == "__main__":
    unittest.main(verbosity=1)
