"""TLS record and handshake parser for pqproxy.

Turns the two byte streams of one TCP connection into a list of plain
language "record" events.  It never raises on hostile input: anything it
can't make sense of becomes an event that says so, and parsing of that
direction stops (the proxy keeps relaying the bytes untouched).

Pure Python, standard library only.  Decryption is optional and lives in
tlsdecrypt.py; this module only calls it through the `Keys` interface.
"""

import collections
import hashlib
import ipaddress
import re

# ----------------------------------------------------------------------------
# Registries (IANA TLS parameters)
# ----------------------------------------------------------------------------

CONTENT_TYPES = {20: "change_cipher_spec", 21: "alert", 22: "handshake",
                 23: "application_data", 24: "heartbeat"}

HS_TYPES = {
    0: "HelloRequest", 1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket",
    5: "EndOfEarlyData", 8: "EncryptedExtensions", 11: "Certificate",
    12: "ServerKeyExchange", 13: "CertificateRequest", 14: "ServerHelloDone",
    15: "CertificateVerify", 16: "ClientKeyExchange", 20: "Finished",
    24: "KeyUpdate", 25: "CompressedCertificate", 254: "message_hash",
}

VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
            0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}

CIPHER_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256", 0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
}

GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001D: "x25519", 0x001E: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
    0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    0x0200: "ML-KEM-512", 0x0201: "ML-KEM-768", 0x0202: "ML-KEM-1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x001F: "brainpoolP256r1tls13", 0x0020: "brainpoolP384r1tls13",
    0x0021: "brainpoolP512r1tls13",
}
# Size in bytes of the client's key share / the server's reply for each group.
GROUP_SHARE_SIZES = {
    0x001D: (32, 32), 0x001E: (56, 56), 0x0017: (65, 65), 0x0018: (97, 97),
    0x0019: (133, 133), 0x0200: (800, 768), 0x0201: (1184, 1088),
    0x0202: (1568, 1568), 0x11EC: (1216, 1120), 0x11EB: (1249, 1153),
    0x11ED: (1665, 1665),
}
PQ_GROUPS = {0x0200, 0x0201, 0x0202}
HYBRID_GROUPS = {0x11EB, 0x11EC, 0x11ED}

SIGALGS = {
    0x0201: "rsa_pkcs1_sha1", 0x0203: "ecdsa_sha1",
    0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
    0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512", 0x0807: "ed25519", 0x0808: "ed448",
    0x0809: "rsa_pss_pss_sha256", 0x080A: "rsa_pss_pss_sha384",
    0x080B: "rsa_pss_pss_sha512",
    0x081A: "ecdsa_brainpoolP256r1tls13_sha256",
    0x081B: "ecdsa_brainpoolP384r1tls13_sha384",
    0x081C: "ecdsa_brainpoolP512r1tls13_sha512",
    0x0904: "ML-DSA-44", 0x0905: "ML-DSA-65", 0x0906: "ML-DSA-87",
}
PQ_SIGALGS = {0x0904, 0x0905, 0x0906}

EXTENSIONS = {
    0: "server_name", 1: "max_fragment_length", 5: "status_request",
    10: "supported_groups", 11: "ec_point_formats", 13: "signature_algorithms",
    14: "use_srtp", 15: "heartbeat", 16: "application_layer_protocol_negotiation",
    18: "signed_certificate_timestamp", 21: "padding", 22: "encrypt_then_mac",
    23: "extended_master_secret", 27: "compress_certificate",
    28: "record_size_limit", 35: "session_ticket", 41: "pre_shared_key",
    42: "early_data", 43: "supported_versions", 44: "cookie",
    45: "psk_key_exchange_modes", 47: "certificate_authorities",
    48: "oid_filters", 49: "post_handshake_auth",
    50: "signature_algorithms_cert", 51: "key_share", 57: "quic_transport_parameters",
    0xFE0D: "encrypted_client_hello", 0xFF01: "renegotiation_info",
}

ALERT_LEVELS = {1: "warning", 2: "fatal"}
ALERTS = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
    22: "record_overflow", 40: "handshake_failure", 42: "bad_certificate",
    43: "unsupported_certificate", 44: "certificate_revoked",
    45: "certificate_expired", 46: "certificate_unknown",
    47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied",
    50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
    71: "insufficient_security", 80: "internal_error",
    86: "inappropriate_fallback", 90: "user_canceled",
    109: "missing_extension", 110: "unsupported_extension",
    112: "unrecognized_name", 113: "bad_certificate_status_response",
    115: "unknown_psk_identity", 116: "certificate_required",
    120: "no_application_protocol",
}
ALERT_HELP = {
    "close_notify": "a clean shutdown: the sender has nothing more to say. "
                    "Because it is authenticated, an attacker can't fake an early end of the data.",
    "handshake_failure": "the two sides have no acceptable parameters in common. "
                         "This is what a CNSA 2.0 endpoint sends when the peer can't do ML-KEM-1024, "
                         "ML-DSA-87 or AES-256-GCM.",
    "protocol_version": "the peer offered a TLS version this side refuses (anything below TLS 1.3 here).",
    "insufficient_security": "the peer's parameters are weaker than this side accepts.",
    "bad_certificate": "the certificate could not be verified.",
    "unknown_ca": "the certificate chain doesn't lead to a trusted CA.",
    "certificate_expired": "the certificate is outside its validity period.",
    "decrypt_error": "a signature or Finished check failed: someone tampered, or the keys don't match.",
    "bad_record_mac": "a record failed AES-GCM authentication: it was altered in transit.",
    "no_application_protocol": "no common ALPN protocol (pqhttpd only speaks http/1.1).",
    "illegal_parameter": "a field had a value the protocol forbids.",
    "missing_extension": "a mandatory TLS 1.3 extension was absent.",
    "decode_error": "a message could not be parsed.",
}

HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

# Object identifiers seen in certificates
OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "1.2.840.113549.1.1.1": "rsaEncryption", "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.2.1": "id-ecPublicKey", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.10": "O", "2.5.4.11": "OU",
    "2.5.29.17": "subjectAltName", "2.5.29.19": "basicConstraints",
    "2.5.29.15": "keyUsage", "2.5.29.37": "extKeyUsage",
}
PQ_SIG_OIDS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}

MAX_PLAINTEXT = 1 << 14
MAX_CIPHERTEXT = (1 << 14) + 256
MAX_HS_MESSAGE = 1 << 20          # refuse to buffer handshake messages above 1 MiB


def hexs(v, width=4):
    return "0x%0*X" % (width, v)


def name_of(table, v, width=4):
    return table.get(v, "unknown (%s)" % hexs(v, width))


def fmt_bytes(n):
    return "{:,} B".format(n)


def safe_text(b, limit=600):
    """Printable, escaped view of untrusted bytes (for HTTP heads)."""
    out = []
    for ch in b[:limit]:
        if ch == 0x0A:
            out.append("\n")
        elif ch == 0x0D:
            continue
        elif ch == 0x09:
            out.append("\t")
        elif 0x20 <= ch < 0x7F:
            out.append(chr(ch))
        else:
            out.append("\\x%02x" % ch)
    s = "".join(out)
    if len(b) > limit:
        s += "\n…"
    return s


class ParseError(Exception):
    pass


class Reader:
    """Bounds-checked big-endian reader over bytes."""
    __slots__ = ("b", "i", "end")

    def __init__(self, b, start=0, end=None):
        self.b = b
        self.i = start
        self.end = len(b) if end is None else end

    def left(self):
        return self.end - self.i

    def take(self, n):
        if n < 0 or self.i + n > self.end:
            raise ParseError("truncated: wanted %d bytes, %d left" % (n, self.left()))
        v = self.b[self.i:self.i + n]
        self.i += n
        return v

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        v = self.take(2)
        return (v[0] << 8) | v[1]

    def u24(self):
        v = self.take(3)
        return (v[0] << 16) | (v[1] << 8) | v[2]

    def vec(self, lenbytes):
        n = {1: self.u8, 2: self.u16, 3: self.u24}[lenbytes]()
        return self.take(n)

    def sub(self, lenbytes):
        v = self.vec(lenbytes)
        return Reader(v)

    def done(self):
        return self.i >= self.end


def u16list(raw):
    if len(raw) % 2:
        raise ParseError("odd-length list of 16-bit values")
    return [(raw[i] << 8) | raw[i + 1] for i in range(0, len(raw), 2)]


# ----------------------------------------------------------------------------
# Minimal DER / X.509 reader (only what the explanation needs)
# ----------------------------------------------------------------------------

def der_tlv(b, i):
    """Return (tag, content_start, content_end) of the DER element at i."""
    if i + 2 > len(b):
        raise ParseError("DER truncated")
    tag = b[i]
    if tag & 0x1F == 0x1F:
        raise ParseError("DER high tag numbers not supported")
    ln = b[i + 1]
    j = i + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or j + n > len(b):
            raise ParseError("DER bad length")
        ln = int.from_bytes(b[j:j + n], "big")
        j += n
    if j + ln > len(b):
        raise ParseError("DER element overruns")
    return tag, j, j + ln


def der_children(b, start, end):
    out = []
    i = start
    while i < end:
        tag, s, e = der_tlv(b[:end], i)
        out.append((tag, s, e))
        i = e
    return out


def der_oid(raw):
    if not raw:
        raise ParseError("empty OID")
    first = raw[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    v = 0
    for c in raw[1:]:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(v)
            v = 0
    return ".".join(str(p) for p in parts)


def der_name(b, s, e):
    """X.501 Name -> dict of short attribute names to values (last wins) + text."""
    attrs = []
    for (_t, rs, re_) in der_children(b, s, e):          # SET
        for (_t2, as_, ae) in der_children(b, rs, re_):  # SEQUENCE
            kids = der_children(b, as_, ae)
            if len(kids) != 2 or kids[0][0] != 0x06:
                continue
            oid = der_oid(b[kids[0][1]:kids[0][2]])
            val = b[kids[1][1]:kids[1][2]].decode("utf-8", "replace")
            attrs.append((OIDS.get(oid, oid), val))
    return attrs


def der_time(b, tag, s, e):
    t = b[s:e].decode("ascii", "replace")
    if tag == 0x17 and len(t) >= 12:      # UTCTime YYMMDDhhmmssZ
        yy = int(t[0:2])
        year = (1900 if yy >= 50 else 2000) + yy
        return "%04d-%s-%s %s:%s:%s UTC" % (year, t[2:4], t[4:6], t[6:8], t[8:10], t[10:12])
    if tag == 0x18 and len(t) >= 14:      # GeneralizedTime
        return "%s-%s-%s %s:%s:%s UTC" % (t[0:4], t[4:6], t[6:8], t[8:10], t[10:12], t[12:14])
    return t


def parse_x509(der):
    """Pull out the fields the explanation shows.  Raises ParseError."""
    tag, s, e = der_tlv(der, 0)
    if tag != 0x30:
        raise ParseError("certificate is not a SEQUENCE")
    top = der_children(der, s, e)
    if len(top) != 3:
        raise ParseError("certificate does not have 3 parts")
    tbs, sigalg, sigval = top
    tbs_kids = der_children(der, tbs[1], tbs[2])
    k = 0
    if tbs_kids and tbs_kids[0][0] == 0xA0:   # [0] version
        k = 1
    if len(tbs_kids) < k + 6:
        raise ParseError("TBSCertificate too short")
    issuer = tbs_kids[k + 2]
    validity = tbs_kids[k + 3]
    subject = tbs_kids[k + 4]
    spki = tbs_kids[k + 5]
    vkids = der_children(der, validity[1], validity[2])
    spki_kids = der_children(der, spki[1], spki[2])
    if len(spki_kids) != 2:
        raise ParseError("bad SubjectPublicKeyInfo")
    alg_kids = der_children(der, spki_kids[0][1], spki_kids[0][2])
    key_oid = der_oid(der[alg_kids[0][1]:alg_kids[0][2]])
    key_bits = spki_kids[1]
    sig_alg_kids = der_children(der, sigalg[1], sigalg[2])
    sig_oid = der_oid(der[sig_alg_kids[0][1]:sig_alg_kids[0][2]])
    subj = der_name(der, subject[1], subject[2])
    iss = der_name(der, issuer[1], issuer[2])
    san = []
    # extensions: [3] EXPLICIT SEQUENCE OF Extension
    for kid in tbs_kids[k + 6:]:
        if kid[0] != 0xA3:
            continue
        for (_t, xs, xe) in der_children(der, kid[1], kid[2]):
            for (_t2, es, ee) in der_children(der, xs, xe):
                ext = der_children(der, es, ee)
                if not ext or ext[0][0] != 0x06:
                    continue
                if der_oid(der[ext[0][1]:ext[0][2]]) != "2.5.29.17":
                    continue
                octets = ext[-1]
                _t3, ss, se = der_tlv(der, octets[1])
                for (gt, gs, ge) in der_children(der, ss, se):
                    if gt == 0x82:
                        san.append(der[gs:ge].decode("ascii", "replace"))
                    elif gt == 0x87:
                        ip = der[gs:ge]
                        try:
                            san.append(str(ipaddress.ip_address(ip)))
                        except ValueError:
                            san.append("IP " + ip.hex())
    def cn(attrs):
        for a, v in attrs:
            if a == "CN":
                return v
        return ", ".join("%s=%s" % av for av in attrs) or "(empty)"
    return {
        "subject": cn(subj),
        "issuer": cn(iss),
        "self_signed": der[subject[1]:subject[2]] == der[issuer[1]:issuer[2]],
        "not_before": der_time(der, *vkids[0]) if len(vkids) > 0 else "?",
        "not_after": der_time(der, *vkids[1]) if len(vkids) > 1 else "?",
        "key_alg": OIDS.get(key_oid, key_oid),
        "key_bytes": max(0, key_bits[2] - key_bits[1] - 1),
        "sig_alg": OIDS.get(sig_oid, sig_oid),
        "sig_bytes": max(0, sigval[2] - sigval[1] - 1),
        "san": san,
        "der_bytes": len(der),
        "sha256": hashlib.sha256(der).hexdigest(),
    }


# ----------------------------------------------------------------------------
# Handshake message parsers -> dict(name, fields, bars, explain, checks, ...)
# ----------------------------------------------------------------------------

def _ext_list(r):
    exts = []
    seen = set()
    er = r.sub(2)
    while not er.done():
        et = er.u16()
        data = er.vec(2)
        if et in seen:
            raise ParseError("duplicate extension %s" % name_of(EXTENSIONS, et))
        seen.add(et)
        exts.append((et, data))
    if not r.done():
        raise ParseError("trailing bytes after extensions")
    return exts


def _check(ok, label, detail):
    return {"ok": bool(ok), "label": label, "detail": detail}


def parse_client_hello(body):
    r = Reader(body)
    legacy = r.u16()
    random = r.take(32)
    sid = r.vec(1)
    suites = u16list(r.vec(2))
    comp = r.vec(1)
    exts = _ext_list(r) if not r.done() else []
    info = {"random": random.hex(), "legacy_version": legacy, "suites": suites,
            "session_id_len": len(sid), "compression": list(comp)}
    fields = [("Legacy version", "%s (frozen at TLS 1.2 for compatibility)" % name_of(VERSIONS, legacy)),
              ("Random", random.hex()[:32] + "…"),
              ("Session ID", "%d bytes (middlebox compatibility only)" % len(sid)),
              ("Cipher suites", ", ".join(name_of(CIPHER_SUITES, s) for s in suites))]
    bars = [("random", 32, "dim"), ("session id", len(sid) + 1, "dim"),
            ("cipher suites", 2 + 2 * len(suites), "dim")]
    groups, shares, sigalgs, versions, alpn, sni = [], [], [], [], [], None
    ext_names = []
    for et, data in exts:
        en = name_of(EXTENSIONS, et)
        ext_names.append(en)
        er = Reader(data)
        if et == 0:
            lr = er.sub(2)
            while not lr.done():
                nt = lr.u8()
                nm = lr.vec(2)
                if nt == 0:
                    sni = nm.decode("ascii", "replace")
        elif et == 10:
            groups = u16list(er.vec(2))
        elif et == 13:
            sigalgs = u16list(er.vec(2))
        elif et == 43:
            versions = u16list(er.vec(1))
        elif et == 16:
            lr = er.sub(2)
            while not lr.done():
                alpn.append(lr.vec(1).decode("ascii", "replace"))
        elif et == 51:
            lr = er.sub(2)
            while not lr.done():
                g = lr.u16()
                ks = lr.vec(2)
                shares.append((g, len(ks)))
        kind = "pq" if et == 51 else "dim"
        bars.append((en, 4 + len(data), kind))
    info.update(groups=groups, shares=shares, sigalgs=sigalgs, versions=versions,
                alpn=alpn, sni=sni, extensions=ext_names)
    if sni:
        fields.append(("Server name (SNI)", sni + "  (sent in clear text)"))
    if versions:
        fields.append(("Supported versions", ", ".join(name_of(VERSIONS, v) for v in versions)))
    if groups:
        fields.append(("Key exchange groups", ", ".join(name_of(GROUPS, g) for g in groups)))
    for g, n in shares:
        fields.append(("Key share", "%s: %s" % (name_of(GROUPS, g), fmt_bytes(n))))
    if sigalgs:
        fields.append(("Signature algorithms", ", ".join(name_of(SIGALGS, s) for s in sigalgs)))
    if alpn:
        fields.append(("ALPN", ", ".join(alpn)))
    fields.append(("Extensions", ", ".join(ext_names)))
    checks = [
        _check(versions == [0x0304], "TLS 1.3 only",
               "offers " + (", ".join(name_of(VERSIONS, v) for v in versions) or "no supported_versions (TLS 1.2 or older)")),
        _check(suites == [0x1302], "AES-256-GCM / SHA-384 only",
               ", ".join(name_of(CIPHER_SUITES, s) for s in suites)),
        _check(groups == [0x0202], "ML-KEM-1024 only",
               ", ".join(name_of(GROUPS, g) for g in groups) or "none"),
        _check([g for g, _ in shares] == [0x0202], "ML-KEM-1024 key share",
               ", ".join("%s %s" % (name_of(GROUPS, g), fmt_bytes(n)) for g, n in shares) or "none"),
        _check(sigalgs == [0x0906], "ML-DSA-87 signatures only",
               ", ".join(name_of(SIGALGS, s) for s in sigalgs) or "none"),
    ]
    share_txt = []
    for g, n in shares:
        if g == 0x0202:
            share_txt.append("an ML-KEM-1024 encapsulation key (%s). That is the client's public half "
                             "of the key exchange; a classical X25519 share is only 32 bytes" % fmt_bytes(n))
        else:
            share_txt.append("a %s share (%s)" % (name_of(GROUPS, g), fmt_bytes(n)))
    explain = [
        "The client opens the handshake in clear text. In one message it says which versions, "
        "cipher suites, key-exchange groups and signature algorithms it accepts.",
    ]
    if share_txt:
        explain.append("To save a round trip it guesses the group and sends its key share right away: "
                       + "; ".join(share_txt) + ".")
    if all(c["ok"] for c in checks):
        explain.append("Every option on offer is CNSA 2.0: TLS 1.3, AES-256-GCM with SHA-384, ML-KEM-1024 "
                       "and ML-DSA-87, with no classical or hybrid fallback. This is what pqget sends.")
    else:
        bad = [c["label"] for c in checks if not c["ok"]]
        explain.append("This client also offers non-CNSA options (fails: %s). A CNSA 2.0 server such as "
                       "pqhttpd ignores them and only accepts ML-KEM-1024 and ML-DSA-87." % ", ".join(bad))
    if sni:
        explain.append("The server name (%s) is visible to anyone on the path." % sni)
    compare = [{"label": "a classical X25519 key share", "bytes": 32}] if shares else []
    return {"name": "ClientHello", "fields": fields, "bars": bars, "checks": checks,
            "explain": explain, "info": info, "compare": compare}


def parse_server_hello(body):
    r = Reader(body)
    legacy = r.u16()
    random = r.take(32)
    sid = r.vec(1)
    suite = r.u16()
    comp = r.u8()
    exts = _ext_list(r) if not r.done() else []
    hrr = random == HRR_RANDOM
    version, group, share_len, cookie = None, None, None, 0
    ext_names = []
    for et, data in exts:
        ext_names.append(name_of(EXTENSIONS, et))
        er = Reader(data)
        if et == 43:
            version = er.u16()
        elif et == 51:
            group = er.u16()
            if not hrr:
                share_len = len(er.vec(2))
        elif et == 44:
            cookie = len(data)
    info = {"random": random.hex(), "suite": suite, "version": version, "group": group,
            "share_len": share_len, "hrr": hrr, "compression": comp,
            "extensions": ext_names}
    neg_version = version if version is not None else legacy
    fields = [("Version", name_of(VERSIONS, neg_version)),
              ("Cipher suite", name_of(CIPHER_SUITES, suite)),
              ("Random", random.hex()[:32] + "…" if not hrr else "the special HelloRetryRequest value")]
    if group is not None:
        fields.append(("Key exchange", name_of(GROUPS, group)))
    if share_len is not None:
        fields.append(("Key share", "%s ciphertext: %s" % (name_of(GROUPS, group), fmt_bytes(share_len))))
    fields.append(("Extensions", ", ".join(ext_names) or "none"))
    checks = [
        _check(neg_version == 0x0304, "TLS 1.3", name_of(VERSIONS, neg_version)),
        _check(suite == 0x1302, "TLS_AES_256_GCM_SHA384", name_of(CIPHER_SUITES, suite)),
        _check(group == 0x0202, "ML-KEM-1024", name_of(GROUPS, group) if group is not None else "none"),
    ]
    bars = [("random", 32, "dim"), ("cipher suite", 2, "dim")]
    for et, data in exts:
        bars.append((name_of(EXTENSIONS, et), 4 + len(data), "pq" if et == 51 else "dim"))
    if hrr:
        explain = [
            "HelloRetryRequest: the server can't use the key share the client guessed, so it asks the "
            "client to start over with %s. It costs one extra round trip but nothing is weakened."
            % (name_of(GROUPS, group) if group is not None else "another group"),
            "It looks like a ServerHello, but its Random field is a fixed magic value "
            "(SHA-256 of \"HelloRetryRequest\") that marks it as a retry.",
        ]
        return {"name": "HelloRetryRequest", "fields": fields, "bars": bars, "checks": checks,
                "explain": explain, "info": info}
    explain = ["The server answers in clear text, choosing %s, %s and %s." % (
        name_of(VERSIONS, neg_version), name_of(CIPHER_SUITES, suite),
        name_of(GROUPS, group) if group is not None else "no key exchange group")]
    if group == 0x0202:
        explain.append(
            "Its key share is an ML-KEM-1024 ciphertext (%s). The server ran ML-KEM's Encapsulate "
            "with the client's public key: that produces a fresh 32-byte shared secret plus this "
            "ciphertext. Only the client, with its private decapsulation key, can turn the ciphertext "
            "back into the secret." % fmt_bytes(share_len or 0))
        explain.append(
            "ML-KEM (FIPS 203) is built on the Module-LWE lattice problem. No known quantum algorithm "
            "solves it efficiently, unlike the factoring and discrete logarithms behind RSA, ECDH and "
            "X25519, which Shor's algorithm breaks. Recording this traffic today and decrypting it later "
            "with a quantum computer doesn't work.")
    explain.append("Both sides now feed the shared secret into HKDF-SHA-384. Everything after this "
                   "message is encrypted with AES-256-GCM.")
    compare = [{"label": "a classical X25519 key share", "bytes": 32}] if share_len else []
    return {"name": "ServerHello", "fields": fields, "bars": bars, "checks": checks,
            "explain": explain, "info": info, "compare": compare}


def parse_encrypted_extensions(body):
    r = Reader(body)
    exts = _ext_list(r)
    fields, names = [], []
    alpn = None
    for et, data in exts:
        names.append(name_of(EXTENSIONS, et))
        if et == 16:
            lr = Reader(data).sub(2)
            alpn = lr.vec(1).decode("ascii", "replace")
            fields.append(("ALPN", alpn))
    fields.append(("Extensions", ", ".join(names) or "none"))
    explain = ["The first encrypted handshake message. It carries the server's answers that don't "
               "need to be in clear text, here the application protocol%s." % (
                   " (%s)" % alpn if alpn else "")]
    return {"name": "EncryptedExtensions", "fields": fields, "explain": explain,
            "info": {"alpn": alpn, "extensions": names},
            "bars": [(n, 0, "dim") for n in names]}


def parse_certificate(body):
    r = Reader(body)
    ctx = r.vec(1)
    lr = r.sub(3)
    certs = []
    while not lr.done():
        der = lr.vec(3)
        _ext = lr.vec(2)
        try:
            certs.append(parse_x509(der))
        except ParseError as e:
            certs.append({"error": str(e), "der_bytes": len(der)})
    fields, bars, checks = [], [], []
    for i, c in enumerate(certs):
        role = "Leaf" if i == 0 else ("Root CA" if c.get("self_signed") else "Intermediate CA")
        if "error" in c:
            fields.append(("%s certificate" % role, "%s, unparsable: %s" % (fmt_bytes(c["der_bytes"]), c["error"])))
            continue
        fields.append(("%s certificate" % role, "%s, issued by %s" % (c["subject"], c["issuer"])))
        fields.append(("  key / signature", "%s public key %s, %s signature %s" % (
            c["key_alg"], fmt_bytes(c["key_bytes"]), c["sig_alg"], fmt_bytes(c["sig_bytes"]))))
        fields.append(("  valid", "%s to %s" % (c["not_before"], c["not_after"])))
        if c["san"]:
            fields.append(("  names", ", ".join(c["san"])))
        other = c["der_bytes"] - c["key_bytes"] - c["sig_bytes"]
        tag = "cert %d " % (i + 1) if len(certs) > 1 else ""
        bars += [(tag + "public key", c["key_bytes"], "pq" if c["key_alg"] in PQ_SIG_OIDS else "bad"),
                 (tag + "signature", c["sig_bytes"], "sig" if c["sig_alg"] in PQ_SIG_OIDS else "bad"),
                 (tag + "names, dates, extensions", max(0, other), "dim")]
        checks.append(_check(c["key_alg"] == "ML-DSA-87" and c["sig_alg"] == "ML-DSA-87",
                             "%s is ML-DSA-87" % role, "%s key, %s signature" % (c["key_alg"], c["sig_alg"])))
    if len(certs) == 1:
        explain = ["The server's certificate, encrypted, so a passive observer can't see who the server "
                   "is (only the clear-text SNI gives a hint). The root CA isn't sent: the client "
                   "already has it as its trust anchor."]
    else:
        explain = ["The server's certificate chain (%d certificates), encrypted, so a passive observer "
                   "can't see who the server is (only the clear-text SNI gives a hint)." % len(certs)]
    if certs and all(c.get("key_alg") == "ML-DSA-87" and c.get("sig_alg") == "ML-DSA-87" for c in certs):
        explain.append(("The certificate holds" if len(certs) == 1 else "Every certificate holds") + " an ML-DSA-87 public key (2,592 bytes) and is signed with "
                       "ML-DSA-87 (4,627-byte signatures). ML-DSA (FIPS 204) is a lattice signature at "
                       "NIST security category 5. An RSA-2048 key is 256 bytes and an ECDSA P-384 "
                       "signature about 100: post-quantum authentication is what makes this message big.")
        explain.append("pqget insists that every certificate up to and including the root is ML-DSA-87. "
                       "Stock OpenSSL would accept an ML-DSA-87 leaf signed by a classical CA.")
    elif certs:
        explain.append("Not every certificate here is ML-DSA-87, so pqget would refuse this chain.")
    if ctx:
        explain.append("It has a certificate_request_context, so this answers a CertificateRequest.")
    return {"name": "Certificate", "fields": fields, "bars": bars, "checks": checks,
            "explain": explain, "info": {"certs": certs}}


def parse_certificate_verify(body):
    r = Reader(body)
    alg = r.u16()
    sig = r.vec(2)
    fields = [("Signature algorithm", name_of(SIGALGS, alg)),
              ("Signature", fmt_bytes(len(sig)))]
    explain = ["The server signs a hash of every handshake message so far with its %s private key. "
               "This proves it really holds the key in the certificate, and that both sides saw the "
               "same ClientHello and ServerHello." % name_of(SIGALGS, alg),
               "This is what stops a man in the middle, this proxy included: it could swap in its own "
               "ML-KEM key, but it can't produce this signature without the server's private key."]
    if alg == 0x0906:
        explain.append("An ML-DSA-87 signature is always %s." % fmt_bytes(4627))
    return {"name": "CertificateVerify", "fields": fields,
            "bars": [("signature", len(sig), "sig" if alg in PQ_SIGALGS else "bad")],
            "checks": [_check(alg == 0x0906, "ML-DSA-87 signature", name_of(SIGALGS, alg))],
            "compare": [{"label": "a classical ECDSA P-384 signature (at most)", "bytes": 104}],
            "explain": explain, "info": {"sigalg": alg, "sig_len": len(sig)}}


def parse_finished(body, sender):
    who = "server" if sender == "s2c" else "client"
    explain = ["The %s's Finished: an HMAC over the whole handshake transcript, keyed from the "
               "handshake secret (%d bytes, so SHA-384). If anyone changed even one bit of any "
               "earlier message, this check fails and the connection dies." % (who, len(body))]
    if who == "server":
        explain.append("After it, the server switches to its application traffic keys.")
    else:
        explain.append("The handshake is complete. Both sides switch to fresh application traffic "
                       "keys, and the HTTP request can go out.")
    return {"name": "Finished", "fields": [("Verify data", "%s (HMAC-SHA-%d)" % (
        fmt_bytes(len(body)), len(body) * 8))], "explain": explain,
        "bars": [("HMAC", len(body), "dim")], "info": {"verify_len": len(body)}}


def parse_key_update(body):
    req = body[0] if body else None
    return {"name": "KeyUpdate",
            "fields": [("update_requested", {0: "no", 1: "yes"}.get(req, str(req)))],
            "explain": ["The sender switches to the next generation of traffic keys (a new HKDF "
                        "step from the current secret). Long connections do this so no single key "
                        "encrypts too much data."],
            "info": {"request_update": req}, "bars": []}


def parse_new_session_ticket(body):
    return {"name": "NewSessionTicket", "fields": [("Size", fmt_bytes(len(body)))],
            "explain": ["A resumption ticket. pqhttpd never sends these: CNSA 2.0 forbids "
                        "resumption and 0-RTT, so every connection does a full ML-KEM-1024 "
                        "key exchange."],
            "info": {}, "bars": [],
            "checks": [_check(False, "No resumption tickets", "server sent a ticket")]}


def parse_handshake_message(mtype, body, direction):
    name = HS_TYPES.get(mtype, "unknown handshake type %d" % mtype)
    try:
        if mtype == 1:
            m = parse_client_hello(body)
        elif mtype == 2:
            m = parse_server_hello(body)
        elif mtype == 8:
            m = parse_encrypted_extensions(body)
        elif mtype == 11:
            m = parse_certificate(body)
        elif mtype == 15:
            m = parse_certificate_verify(body)
        elif mtype == 20:
            m = parse_finished(body, direction)
        elif mtype == 24:
            m = parse_key_update(body)
        elif mtype == 4:
            m = parse_new_session_ticket(body)
        else:
            m = {"name": name, "fields": [], "explain": ["Handshake message %s." % name],
                 "info": {}, "bars": []}
    except ParseError as e:
        m = {"name": name, "fields": [("Parse error", str(e))],
             "explain": ["This %s could not be parsed: %s." % (name, e)],
             "info": {"error": str(e)}, "bars": []}
    m["type"] = mtype
    m["length"] = len(body)
    m.setdefault("checks", [])
    m["bars"] = [{"label": l, "bytes": n, "kind": k} for (l, n, k) in m.get("bars", [])]
    m["fields"] = [[k, v] for (k, v) in m["fields"]]
    return m


# ----------------------------------------------------------------------------
# Connection state machine
# ----------------------------------------------------------------------------

HTTP_REQ = re.compile(rb"^[A-Z]{3,10} \S+ HTTP/\d\.\d\r?\n")
HTTP_RESP = re.compile(rb"^HTTP/\d\.\d \d{3}")


class Direction:
    def __init__(self, name):
        self.name = name          # "c2s" or "s2c"
        self.buf = bytearray()
        self.dead = None          # reason parsing stopped
        self.records = 0
        self.hs_buf = bytearray()  # handshake reassembly
        self.encrypted = False    # has this side started sending encrypted records
        self.finished = False     # saw (or inferred) this side's Finished
        self.app_records = 0
        self.http_msgs = 0
        self.pending = collections.deque()  # raw records not yet explained
        self.give_up = False      # stop waiting for keys from the key log


class Connection:
    """Parses both directions of one TCP connection.

    feed(direction, data) returns a list of finished record dicts in order.
    A record dict has the keys the UI renders (see make_record).
    `decryptor`, if given, is a tlsdecrypt.Decryptor for this connection.
    """

    def __init__(self, conn_id, decryptor=None):
        self.id = conn_id
        self.d = {"c2s": Direction("c2s"), "s2c": Direction("s2c")}
        self.decryptor = decryptor
        self.client_random = None
        self.suite = None
        self.hrr = False
        self.server_hello = False
        self.group = None
        self.order = collections.deque()

    # -- byte stream -> records ------------------------------------------------
    #
    # Records are explained strictly in arrival order across both directions.
    # With a decryptor, an encrypted record whose keys aren't in the key log
    # yet is held (with everything after it) until the keys show up or the
    # caller calls give_up(); then it is explained from its position instead.

    def feed(self, direction, data, t=0.0):
        """Add bytes; return the records that are now ready, in order."""
        st = self.d[direction]
        if not st.dead:
            st.buf += data
            self._split(st, t)
        return self.drain()

    def _split(self, st, t):
        while len(st.buf) >= 5 and not st.dead:
            ctype = st.buf[0]
            ver = (st.buf[1] << 8) | st.buf[2]
            ln = (st.buf[3] << 8) | st.buf[4]
            if ctype not in CONTENT_TYPES or st.buf[1] != 0x03 or ln > MAX_CIPHERTEXT:
                if st.records == 0:
                    why = "this doesn't look like TLS (first bytes %s)" % bytes(st.buf[:5]).hex()
                    if bytes(st.buf[:4]) in (b"GET ", b"HEAD", b"POST", b"OPTI", b"PUT ",
                                             b"DELE", b"HTTP", b"CONN", b"PATC", b"TRAC"):
                        why = "this is plain-text HTTP, not TLS"
                else:
                    why = "malformed record header %s" % bytes(st.buf[:5]).hex()
                st.dead = why
                n = len(st.buf)
                st.buf.clear()
                self.order.append({"t": t, "dir": st.name, "rec": self._notice(
                    st.name, "Not TLS" if st.records == 0 else "Bad record", why +
                    ". The proxy keeps relaying the bytes but stops explaining this direction.", n)})
                return
            if len(st.buf) < 5 + ln:
                return
            header = bytes(st.buf[:5])
            payload = bytes(st.buf[5:5 + ln])
            del st.buf[:5 + ln]
            st.records += 1
            slot = {"t": t, "dir": st.name, "raw": (ctype, ver, header, payload, st.records),
                    "rec": None}
            self.order.append(slot)
            st.pending.append(slot)

    def _process(self):
        """Explain pending records strictly in arrival order (both directions).

        Strict order matters: explaining one side's record can change how the
        other side's records are inferred (the client's Finished ends the
        server's handshake flight), so a record waiting for keys holds back
        everything that arrived after it.
        """
        for slot in self.order:
            if slot["rec"] is not None or slot.get("drop"):
                continue
            st = self.d[slot["dir"]]
            if "raw" not in slot:            # notice slots are created resolved
                continue
            ctype, ver, header, payload, seq = slot["raw"]
            if st.dead:
                slot["drop"] = True
                st.pending.popleft()
                continue
            enc = ctype == 23 or (ctype in (21, 22) and st.encrypted)
            if (enc and self.decryptor is not None and not st.give_up
                    and not self.decryptor.ready(st.name)):
                return
            st.pending.popleft()
            try:
                rec = self._record(st, ctype, ver, header, payload)
            except ParseError as e:
                st.dead = str(e)
                rec = self._notice(st.name, "Parse error", str(e), len(payload) + 5)
            rec["seq"] = seq
            slot["rec"] = rec
            del slot["raw"]

    def drain(self):
        self._process()
        out = []
        while self.order and (self.order[0]["rec"] is not None or self.order[0].get("drop")):
            slot = self.order.popleft()
            if slot.get("drop"):
                continue
            rec = slot["rec"]
            rec["t"] = slot["t"]
            out.append(rec)
        return out

    def oldest_held(self):
        """Arrival time of the oldest record still waiting for keys, or None."""
        ts = [st.pending[0]["t"] for st in self.d.values() if st.pending]
        return min(ts) if ts else None

    def give_up(self, direction=None):
        """Stop waiting for keys (one direction or both) and explain by inference."""
        for name, st in self.d.items():
            if direction in (None, name) and st.pending:
                st.give_up = True
        return self.drain()

    def _notice(self, direction, title, text, nbytes):
        return {"dir": direction, "kind": "notice", "title": title, "ctype": None,
                "length": nbytes, "wire": nbytes, "encrypted": False, "inferred": False,
                "messages": [], "fields": [], "explain": [text], "checks": [], "bars": []}

    def _base(self, st, ctype, ver, payload):
        return {"dir": st.name, "ctype": ctype, "ctype_name": CONTENT_TYPES.get(ctype, str(ctype)),
                "record_version": ver, "length": len(payload), "wire": len(payload) + 5,
                "encrypted": False, "inferred": False, "messages": [], "fields": [],
                "explain": [], "checks": [], "bars": [], "seq": st.records}

    def _record(self, st, ctype, ver, header, payload):
        rec = self._base(st, ctype, ver, payload)
        if ctype == 22 and not st.encrypted:
            return self._handshake_plain(st, rec, payload)
        if ctype == 20:
            rec.update(kind="ccs", title="ChangeCipherSpec",
                       explain=["A one-byte dummy record. TLS 1.3 doesn't use it; it is sent only so "
                                "old middleboxes treat the connection like a resumed TLS 1.2 session "
                                "(RFC 8446, appendix D.4). It carries no security meaning."],
                       fields=[["Payload", payload.hex() or "(empty)"]])
            if len(payload) != 1 or payload != b"\x01":
                rec["checks"] = [_check(False, "Valid CCS", "payload %s" % payload.hex())]
            return rec
        if ctype == 21 and not st.encrypted:
            return self._alert(rec, payload, encrypted=False)
        if ctype == 23 or (ctype in (21, 22) and st.encrypted):
            st.encrypted = True
            rec["encrypted"] = True
            if self.decryptor is not None and not st.give_up and self.decryptor.ready(st.name):
                res = self.decryptor.decrypt(st.name, header, payload)
                if res is not None:
                    inner_type, plaintext = res
                    return self._decrypted(st, rec, inner_type, plaintext)
                rec["decrypt_error"] = self.decryptor.error(st.name)
                st.give_up = True
            return self._infer(st, rec)
        rec.update(kind="other", title=CONTENT_TYPES.get(ctype, "record type %d" % ctype),
                   explain=["A %s record (%s)." % (rec["ctype_name"], fmt_bytes(len(payload)))])
        return rec

    def _alert(self, rec, payload, encrypted):
        if len(payload) != 2:
            rec.update(kind="alert", title="Alert (malformed)",
                       explain=["An alert record whose length isn't 2 bytes."])
            return rec
        lvl, desc = payload[0], payload[1]
        dname = ALERTS.get(desc, "alert %d" % desc)
        rec.update(kind="alert", title="Alert: %s" % dname,
                   fields=[["Level", ALERT_LEVELS.get(lvl, str(lvl))], ["Description", dname]],
                   info={"level": lvl, "description": desc})
        help_ = ALERT_HELP.get(dname, "")
        sender = "client" if rec["dir"] == "c2s" else "server"
        txt = "The %s sends a %s alert: %s." % (sender, ALERT_LEVELS.get(lvl, "?"), dname)
        if help_:
            txt += " That means " + help_
        rec["explain"] = [txt]
        if not encrypted:
            rec["explain"].append("This alert is in clear text because the handshake hadn't "
                                  "reached encryption yet.")
        if dname != "close_notify":
            rec["kind"] = "alert"
        else:
            rec["kind"] = "close"
        return rec

    def _hs_messages(self, st, data):
        """Append handshake bytes; return list of complete (type, body)."""
        st.hs_buf += data
        msgs = []
        while len(st.hs_buf) >= 4:
            mtype = st.hs_buf[0]
            mlen = int.from_bytes(st.hs_buf[1:4], "big")
            if mlen > MAX_HS_MESSAGE:
                raise ParseError("handshake message of %d bytes is too large" % mlen)
            if len(st.hs_buf) < 4 + mlen:
                break
            body = bytes(st.hs_buf[4:4 + mlen])
            del st.hs_buf[:4 + mlen]
            msgs.append((mtype, body))
        return msgs

    def _pending_hs_name(self, st):
        if len(st.hs_buf) >= 4:
            mlen = int.from_bytes(st.hs_buf[1:4], "big")
            return "%s (%s of %s received)" % (HS_TYPES.get(st.hs_buf[0], "message"),
                                               fmt_bytes(len(st.hs_buf) - 4), fmt_bytes(mlen))
        return None

    def _apply_messages(self, st, rec, msgs):
        parsed = []
        for mtype, body in msgs:
            m = parse_handshake_message(mtype, body, st.name)
            parsed.append(m)
            info = m.get("info", {})
            if mtype == 1 and self.client_random is None and "random" in info:
                self.client_random = bytes.fromhex(info["random"])
                if self.decryptor is not None:
                    self.decryptor.set_client_random(self.client_random)
            if mtype == 2:
                if info.get("hrr"):
                    self.hrr = True
                elif "suite" in info:
                    self.server_hello = True
                    self.suite = info["suite"]
                    self.group = info.get("group")
                    if self.decryptor is not None:
                        self.decryptor.set_suite(self.suite)
            if mtype == 20:
                st.finished = True
                if self.decryptor is not None:
                    self.decryptor.finished(st.name)
            if mtype == 24 and self.decryptor is not None:
                self.decryptor.key_update(st.name)
        rec["messages"] = parsed
        if parsed:
            rec["title"] = " + ".join(m["name"] for m in parsed)
            for m in parsed:
                rec["fields"] += [[(m["name"] + ": " if len(parsed) > 1 else "") + k, v]
                                  for k, v in m["fields"]]
                rec["explain"] += m["explain"]
                rec["checks"] += m.get("checks", [])
                rec["bars"] += m.get("bars", [])
                rec["compare"] = rec.get("compare", []) + m.get("compare", [])
        pend = self._pending_hs_name(st)
        if pend:
            rec["fields"].append(["Continues in next record", pend])
            if not parsed:
                rec["title"] = "Handshake fragment"
                rec["explain"].append("Part of a handshake message too big for one record: %s." % pend)
        return rec

    def _handshake_plain(self, st, rec, payload):
        rec["kind"] = "handshake"
        try:
            msgs = self._hs_messages(st, payload)
        except ParseError as e:
            st.dead = str(e)
            rec.update(title="Handshake (bad)", explain=[str(e)])
            return rec
        return self._apply_messages(st, rec, msgs)

    def _decrypted(self, st, rec, inner_type, pt):
        rec["decrypted"] = True
        rec["inner_type"] = inner_type
        rec["inner_length"] = len(pt)
        lead = ("Encrypted record, decrypted with the key log: %s of ciphertext = %s of plaintext + "
                "1 byte inner content type + %s padding + 16-byte AES-GCM tag." % (
                    fmt_bytes(rec["length"]),
                    fmt_bytes(len(pt)), fmt_bytes(max(0, rec["length"] - len(pt) - 17))))
        if inner_type == 22:
            rec["kind"] = "handshake"
            try:
                msgs = self._hs_messages(st, pt)
            except ParseError as e:
                st.dead = str(e)
                rec.update(title="Handshake (bad)", explain=[str(e)])
                return rec
            self._apply_messages(st, rec, msgs)
        elif inner_type == 21:
            self._alert(rec, pt, encrypted=True)
        elif inner_type == 23:
            self._app_data(st, rec, pt)
        else:
            rec.update(kind="other", title="Inner type %d" % inner_type)
        rec["explain"].append(lead)
        return rec

    def _app_data(self, st, rec, pt):
        rec["kind"] = "appdata"
        st.app_records += 1
        who = "client" if st.name == "c2s" else "server"
        if (st.name == "c2s" and HTTP_REQ.match(pt)) or (st.name == "s2c" and HTTP_RESP.match(pt)):
            st.http_msgs += 1
            head, _, rest = pt.partition(b"\r\n\r\n")
            first = head.split(b"\r\n", 1)[0]
            rec["title"] = ("HTTP request: " if st.name == "c2s" else "HTTP response: ") + \
                safe_text(first, 120)
            rec["http_start"] = True
            rec["http_head"] = safe_text(head, 1500)
            rec["fields"] = [["HTTP head", fmt_bytes(len(head) + 4 if _ else len(head))],
                             ["Body bytes in this record", fmt_bytes(len(rest))]]
            if st.name == "c2s":
                rec["explain"] = ["The HTTP request, inside a TLS application_data record "
                                  "encrypted with the client's application traffic key "
                                  "(AES-256-GCM). On the wire it is indistinguishable from random bytes."]
            else:
                rec["explain"] = ["The HTTP response head%s, encrypted with the server's application "
                                  "traffic key." % (" and the start of the body" if rest else "")]
        else:
            rec["title"] = "HTTP data (%s → %s)" % (who, "server" if who == "client" else "client")
            rec["explain"] = ["More HTTP bytes, encrypted with AES-256-GCM. Each record holds at most "
                              "16 KB of plaintext and has its own 16-byte authentication tag."]
        rec["bars"] = [{"label": "HTTP bytes", "bytes": len(pt), "kind": "app"},
                       {"label": "type + padding + tag", "bytes": rec["length"] - len(pt), "kind": "dim"}]

    def _infer(self, st, rec):
        """Explain an encrypted record we can't decrypt, from its position."""
        rec["inferred"] = True
        n = rec["length"]
        if not st.finished:
            if st.name == "s2c":
                rec["kind"] = "handshake"
                rec["title"] = "Encrypted handshake (server)"
                rec["explain"] = [
                    "From here on the server's handshake is encrypted with AES-256-GCM under keys "
                    "derived from the ML-KEM-1024 shared secret. The proxy can't read it.",
                    "From its position, this is the server's flight: EncryptedExtensions, the ML-DSA-87 "
                    "certificate chain (each certificate carries a 2,592-byte public key and a "
                    "4,627-byte signature), CertificateVerify (a fresh 4,627-byte ML-DSA-87 signature) "
                    "and Finished. That is why it is so large.",
                    "Run pqproxy with --keylog to see inside."]
                rec["bars"] = [{"label": "encrypted handshake", "bytes": n, "kind": "enc"}]
            else:
                rec["kind"] = "handshake"
                rec["title"] = "Encrypted handshake (client)"
                st.finished = True
                rec["explain"] = [
                    "The client's encrypted Finished: an HMAC-SHA-384 over the whole handshake. "
                    "%s on the wire = 4-byte header + 48-byte HMAC + 1 content-type byte + "
                    "16-byte AES-GCM tag." % fmt_bytes(n)
                    if n == 69 else
                    "The client's encrypted handshake reply, most likely just Finished (an "
                    "HMAC-SHA-384 over the whole handshake).",
                    "The proxy infers this from position and size; run with --keylog to decrypt."]
                rec["bars"] = [{"label": "encrypted Finished", "bytes": n, "kind": "enc"}]
                # once the client has finished, the server's handshake flight is over too
                self.d["s2c"].finished = True
            return rec
        rec["kind"] = "appdata"
        st.app_records += 1
        rec["title"] = "Encrypted application data"
        rec["explain"] = [
            "Application data (here, HTTP) encrypted with AES-256-GCM under the %s's application "
            "traffic key. The proxy sees only the length: %s of ciphertext, which is the plaintext "
            "plus 17 bytes (content type and 16-byte tag)." % (
                "client" if st.name == "c2s" else "server", fmt_bytes(n))]
        rec["bars"] = [{"label": "ciphertext", "bytes": n, "kind": "enc"}]
        return rec
