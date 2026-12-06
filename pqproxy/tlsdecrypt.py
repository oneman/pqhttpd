"""TLS 1.3 record decryption from an SSLKEYLOGFILE (optional pqproxy feature).

Only used with `pqproxy --keylog FILE`.  The key log must be written by one of
the two endpoints (for example pqget or pqhttpd linked against an OpenSSL
built with enable-sslkeylog, `openssl s_client -keylogfile`, or curl).

Key schedule (RFC 8446 section 7):
    key = HKDF-Expand-Label(secret, "key", "", key_length)
    iv  = HKDF-Expand-Label(secret, "iv",  "", 12)
    nonce = iv XOR (64-bit record sequence number, left-padded)
    additional data = the 5-byte record header
    next secret (KeyUpdate) = HKDF-Expand-Label(secret, "traffic upd", "", Hash.length)

HKDF is done with hmac/hashlib from the standard library.  The AEAD comes from
the `cryptography` package, which is needed only for this mode.
"""

import hashlib
import hmac
import os

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    HAVE_AEAD = True
except ImportError:          # pragma: no cover - depends on the system
    HAVE_AEAD = False

# suite -> (hash, key length, AEAD class name)
SUITES = {
    0x1301: (hashlib.sha256, 16, "aesgcm"),
    0x1302: (hashlib.sha384, 32, "aesgcm"),
    0x1303: (hashlib.sha256, 32, "chacha"),
}

LABELS = {
    ("c2s", "hs"): "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    ("s2c", "hs"): "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    ("c2s", "app"): "CLIENT_TRAFFIC_SECRET_0",
    ("s2c", "app"): "SERVER_TRAFFIC_SECRET_0",
}


def hkdf_expand(hashmod, prk, info, length):
    out = b""
    t = b""
    i = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashmod).digest()
        out += t
        i += 1
    return out[:length]


def hkdf_expand_label(hashmod, secret, label, context, length):
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    return hkdf_expand(hashmod, secret, info, length)


class KeyLog:
    """Incrementally reads an NSS key log file: {client_random: {label: secret}}."""

    def __init__(self, path):
        self.path = path
        self.pos = 0
        self.partial = b""
        self.secrets = {}
        self.ino = None
        self.head = b""          # first bytes seen, to notice a rewritten file

    def refresh(self):
        try:
            st = os.stat(self.path)
        except OSError:
            return
        try:
            with open(self.path, "rb") as f:
                head = f.read(len(self.head)) if self.head else b""
                if self.ino is not None and (st.st_ino != self.ino or st.st_size < self.pos
                                             or head != self.head):
                    self.pos, self.partial, self.head = 0, b"", b""   # replaced or rewritten
                self.ino = st.st_ino
                if st.st_size == self.pos:
                    return
                f.seek(self.pos)
                data = f.read(st.st_size - self.pos)
        except OSError:
            return
        if len(self.head) < 64:
            self.head = (self.head + data)[:64] if self.pos == len(self.head) else self.head
        self.pos += len(data)
        data = self.partial + data
        lines = data.split(b"\n")
        self.partial = lines.pop()               # incomplete last line
        for line in lines:
            self._line(line)

    def _line(self, line):
        parts = line.strip().split()
        if len(parts) != 3 or parts[0].startswith(b"#"):
            return
        try:
            label = parts[0].decode("ascii")
            cr = bytes.fromhex(parts[1].decode("ascii"))
            secret = bytes.fromhex(parts[2].decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            return
        if len(cr) != 32:
            return
        self.secrets.setdefault(cr, {})[label] = secret

    def get(self, client_random, label):
        return self.secrets.get(client_random, {}).get(label)


class DirState:
    def __init__(self):
        self.epoch = "hs"
        self.gen = 0            # KeyUpdate generation within "app"
        self.secret = None
        self.key = None
        self.iv = None
        self.seq = 0
        self.err = None


class Decryptor:
    """Per-connection decryption state, driven by tlsparse.Connection."""

    def __init__(self, keylog):
        if not HAVE_AEAD:
            raise RuntimeError("--keylog needs the Python 'cryptography' package "
                               "(pip install cryptography)")
        self.keylog = keylog
        self.client_random = None
        self.suite = None
        self.d = {"c2s": DirState(), "s2c": DirState()}

    # notifications from the parser
    def set_client_random(self, cr):
        self.client_random = cr

    def set_suite(self, suite):
        self.suite = suite

    def finished(self, direction):
        """This side sent Finished: its next record uses application keys."""
        ds = self.d[direction]
        if ds.epoch == "hs":
            ds.epoch, ds.gen, ds.secret, ds.key, ds.seq = "app", 0, None, None, 0

    def key_update(self, direction):
        ds = self.d[direction]
        if ds.secret is None or self.suite not in SUITES:
            ds.err = "KeyUpdate before keys were known"
            return
        h = SUITES[self.suite][0]
        ds.secret = hkdf_expand_label(h, ds.secret, b"traffic upd", b"", h().digest_size)
        ds.gen += 1
        self._derive(ds)

    # key management
    def _derive(self, ds):
        h, klen, _ = SUITES[self.suite]
        ds.key = hkdf_expand_label(h, ds.secret, b"key", b"", klen)
        ds.iv = hkdf_expand_label(h, ds.secret, b"iv", b"", 12)
        ds.seq = 0

    def ready(self, direction):
        """True if the keys for this direction's next record are known."""
        ds = self.d[direction]
        if ds.err:
            return True             # decrypt() will report the error
        if ds.key is not None:
            return True
        if self.client_random is None or self.suite is None:
            return False
        if self.suite not in SUITES:
            ds.err = "cipher suite 0x%04X not supported for decryption" % self.suite
            return True
        if ds.gen:
            return True
        self.keylog.refresh()
        secret = self.keylog.get(self.client_random, LABELS[(direction, ds.epoch)])
        if secret is None:
            return False
        if len(secret) != SUITES[self.suite][0]().digest_size:
            ds.err = "key log secret has the wrong length for this cipher suite"
            return True
        ds.secret = secret
        self._derive(ds)
        return True

    def error(self, direction):
        return self.d[direction].err

    def decrypt(self, direction, header, payload):
        """Return (inner content type, plaintext) or None on failure."""
        ds = self.d[direction]
        if ds.err or ds.key is None:
            ds.err = ds.err or "no key"
            return None
        _, _, kind = SUITES[self.suite]
        nonce = bytes(a ^ b for a, b in zip(ds.iv, ds.seq.to_bytes(12, "big")))
        aead = AESGCM(ds.key) if kind == "aesgcm" else ChaCha20Poly1305(ds.key)
        try:
            inner = aead.decrypt(nonce, payload, header)
        except Exception:
            ds.err = ("authentication failed at record %d of the %s %s keys (the key log doesn't "
                      "match this connection?)" % (ds.seq, direction, ds.epoch))
            return None
        ds.seq += 1
        # strip zero padding; the last non-zero byte is the real content type
        i = len(inner) - 1
        while i >= 0 and inner[i] == 0:
            i -= 1
        if i < 0:
            ds.err = "record has no inner content type (all padding)"
            return None
        return inner[i], inner[:i]
