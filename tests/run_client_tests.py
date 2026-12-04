#!/usr/bin/env python3
"""
End-to-end tests for pqget, the CNSA 2.0 HTTP/1.1 client.

Three kinds of peer:
  * pqhttpd (the real server),
  * `openssl s_server` configured to break one CNSA 2.0 rule at a time
    (an independent implementation, so the policy is not tested against itself),
  * tests/mock_server, which answers with canned, often malformed, bytes.

usage: tests/run_client_tests.py --client ./pqget --server ./pqhttpd \
           --mock ./mock_server --openssl /path/to/openssl [--fips-conf FILE]
"""
import argparse
import concurrent.futures
import glob
import hashlib
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

EX_OK, EX_LOCAL, EX_CONN, EX_PROTO, EX_HTTP = 0, 1, 2, 3, 4
results = []
A = None          # parsed arguments
TMP = None


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS  " if cond else "FAIL  ") + name + ("" if cond or not detail else "  -- " + str(detail)[:400]))
    sys.stdout.flush()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def pqget(*args, timeout=60, env=None, cwd=None):
    r = subprocess.run([A.client] + list(args), capture_output=True, timeout=timeout, env=env, cwd=cwd)
    return r.returncode, r.stdout, r.stderr.decode(errors="replace")


def ossl(*args, cwd):
    subprocess.run([A.openssl] + list(args), cwd=cwd, check=True, capture_output=True)


# --------------------------------------------------------------------------
# PKI
# --------------------------------------------------------------------------

LEAF_EXT = """basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = {san}
"""


def make_pkis():
    env = dict(os.environ, OPENSSL=A.openssl)
    good = os.path.join(TMP, "pki")
    other = os.path.join(TMP, "other")
    for d in (good, other):
        os.mkdir(d)
        subprocess.run([os.path.join(ROOT, "mkcert.sh"), "localhost"], cwd=d, env=env,
                       check=True, capture_output=True)
    bad = os.path.join(TMP, "bad")
    os.mkdir(bad)

    def leaf(name, ca_pem, ca_key, key, san, extra=()):
        with open(os.path.join(bad, name + ".ext"), "w") as f:
            f.write(LEAF_EXT.format(san=san))
        ossl("req", "-new", "-key", key, "-subj", "/CN=localhost", "-out", name + ".csr", cwd=bad)
        ossl("x509", "-req", "-in", name + ".csr", "-CA", ca_pem, "-CAkey", ca_key,
             "-CAcreateserial", "-extfile", name + ".ext", "-out", name + ".pem", *extra, cwd=bad)

    ossl("genpkey", "-algorithm", "ML-DSA-65", "-out", "d65.key", cwd=bad)
    ossl("req", "-new", "-x509", "-key", "d65.key", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost", "-out", "d65.pem", cwd=bad)
    ossl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", "ec.key", cwd=bad)
    ossl("req", "-new", "-x509", "-sha384", "-key", "ec.key", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost", "-out", "ec.pem", cwd=bad)
    ossl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", "ecca.key", cwd=bad)
    ossl("req", "-new", "-x509", "-sha384", "-key", "ecca.key", "-subj", "/CN=ECDSA CA",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", "ecca.pem", cwd=bad)
    gkey = os.path.join(good, "key.pem")
    leaf("mix", "ecca.pem", "ecca.key", gkey, "DNS:localhost", ["-sha384"])
    leaf("wrongname", os.path.join(good, "ca.pem"), os.path.join(good, "ca.key"), gkey, "DNS:other.example")
    leaf("expired", os.path.join(good, "ca.pem"), os.path.join(good, "ca.key"), gkey,
         "DNS:localhost", ["-not_before", "20200101000000Z", "-not_after", "20200201000000Z"])
    return good, other, bad


# --------------------------------------------------------------------------
# Peers
# --------------------------------------------------------------------------

class Proc:
    def __init__(self, cmd, cwd=None, ready=None):
        self.port = None
        self.log = os.path.join(TMP, "proc-%d.log" % len(os.listdir(TMP)))
        self.logf = open(self.log, "wb")
        self.p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE if ready else self.logf,
                                  stderr=self.logf)
        if ready:
            deadline = time.time() + 10
            while time.time() < deadline:
                line = self.p.stdout.readline()
                if not line or ready in line:
                    break

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(5)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        if self.p.stdout:
            self.p.stdout.close()
        self.logf.close()

    def text(self):
        with open(self.log, errors="replace") as f:
            return f.read()


def start_pqhttpd(www, good):
    port = free_port()
    cmd = [A.server, "-c", os.path.join(good, "cert.pem"), "-k", os.path.join(good, "key.pem"),
           "-p", str(port), "-b", "127.0.0.1", "-l"]
    if os.geteuid() == 0:
        cmd += ["-u", "nobody"]
    s = Proc(cmd, cwd=www)
    s.port = port
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return s
        except OSError:
            time.sleep(0.05)
    raise SystemExit("pqhttpd did not start:\n" + s.text())


def start_s_server(cert, key, *extra, bind_all=False):
    port = free_port()
    cmd = [A.openssl, "s_server", "-accept", ("%d" % port) if bind_all else ("127.0.0.1:%d" % port),
           "-cert", cert, "-key", key, "-www"] + list(extra)
    s = Proc(cmd, ready=b"ACCEPT")
    s.port = port
    return s


_mock_seq = [0]


def start_mock(responses, *flags, good, port=None):
    port = port or free_port()
    _mock_seq[0] += 1
    seq = _mock_seq[0]                      # ports can be reused: name files by instance
    files = []
    for i, data in enumerate(responses):
        fn = os.path.join(TMP, "resp-%d-%d" % (seq, i))
        with open(fn, "wb") as f:
            f.write(data)
        files += ["-r", fn]
    reqlog = os.path.join(TMP, "mock-%d.reqs" % seq)
    cmd = [A.mock, "-c", os.path.join(good, "cert.pem"), "-k", os.path.join(good, "key.pem"),
           "-p", str(port), "-l", reqlog] + files + list(flags)
    m = Proc(cmd, ready=b"READY")
    m.port = port
    m.reqlog = reqlog
    return m


def reqs(m):
    try:
        with open(m.reqlog, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return b""


# --------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------

def usage_tests(good):
    ca = os.path.join(good, "ca.pem")
    rc, _, _ = pqget()
    check("usage: no URL -> 1", rc == EX_LOCAL)
    for url, name in [
        ("http://localhost/", "plaintext http:// refused"),
        ("ftp://localhost/", "other scheme refused"),
        ("localhost/x", "missing scheme refused"),
        ("https://user:pw@localhost/", "credentials in URL refused"),
        ("https://localhost:0/", "port 0 refused"),
        ("https://localhost:70000/", "port 70000 refused"),
        ("https://localhost:8a/", "non-numeric port refused"),
        ("https://bücher.example/", "non-ASCII host refused (punycode required)"),
        ("https://[::1/", "unterminated IPv6 literal refused"),
        ("https://[zz::1]/", "invalid IPv6 literal refused"),
        ("https:///path", "empty host refused"),
    ]:
        rc, out, err = pqget("-C", ca, url)
        check("usage: %s -> 1" % name, rc == EX_LOCAL and out == b"", (rc, err))
    for h, name in [
        ("X-A: 1\r\nInjected: 1", "CRLF injection in -H"),
        ("Host: evil", "-H Host"),
        ("Content-Length: 5", "-H Content-Length"),
        ("Transfer-Encoding: chunked", "-H Transfer-Encoding"),
        ("Bad Name: x", "-H with space in name"),
        ("NoColon", "-H without colon"),
    ]:
        rc, _, err = pqget("-C", ca, "-H", h, "https://localhost:1/")
        check("usage: refuses %s -> 1" % name, rc == EX_LOCAL, (rc, err))
    rc, _, _ = pqget("-m", "0", "https://localhost:1/")
    check("usage: -m 0 refused", rc == EX_LOCAL)
    rc, _, err = pqget("-C", "/nonexistent.pem", "https://localhost:1/")
    check("usage: unreadable CA file -> 1", rc == EX_LOCAL and "trust anchors" in err, err)
    rc, _, err = pqget("-C", ca, "https://localhost:%d/" % free_port())
    check("usage: connection refused -> 2", rc == EX_CONN and "cannot connect" in err, err)


def pqhttpd_tests(www, good, other):
    ca = os.path.join(good, "ca.pem")
    srv = start_pqhttpd(www, good)
    base = "https://localhost:%d" % srv.port
    try:
        rc, out, err = pqget("-C", ca, base + "/hello.txt")
        check("pqhttpd: GET file", rc == 0 and out == b"hello world\n", (rc, err))
        rc, out, _ = pqget("-C", ca, "-i", base + "/hello.txt")
        check("pqhttpd: -i prints head then body",
              rc == 0 and out.startswith(b"HTTP/1.1 200 OK\r\n") and out.endswith(b"\r\n\r\nhello world\n"))
        t = time.time()
        rc, out, _ = pqget("-C", ca, "-I", base + "/big.bin")
        check("pqhttpd: -I sends HEAD, prints head, no body, no wait",
              rc == 0 and out.startswith(b"HTTP/1.1 200 OK") and out.endswith(b"\r\n\r\n")
              and b"Content-Length: 20971520" in out and time.time() - t < 5)
        rc, out, err = pqget("-C", ca, base + "/nope")
        check("pqhttpd: 404 without -f -> 0 and body", rc == 0 and out == b"404 Not Found\n", (rc, err))
        rc, out, err = pqget("-C", ca, "-f", base + "/nope")
        check("pqhttpd: 404 with -f -> 4, no output", rc == EX_HTTP and out == b"" and "404" in err, (rc, err))
        rc, out, _ = pqget("-C", ca, base + "/sub")
        check("pqhttpd: redirect not followed without -L", rc == 0 and out == b"301 Moved Permanently\n")
        rc, out, _ = pqget("-C", ca, "-L", base + "/sub")
        check("pqhttpd: -L follows to the listing", rc == 0 and b'href="a.txt"' in out)
        rc, out, err = pqget("-C", ca, base + "/space name.txt", base + "/café.txt",
                             base + "/hello.txt#fragment")
        check("pqhttpd: space and UTF-8 in URL are percent-encoded, fragment dropped",
              rc == 0 and out == b"s\nu\nhello world\n", (rc, out, err))
        rc, out, err = pqget("-C", ca, "https://127.0.0.1:%d/hello.txt" % srv.port)
        check("pqhttpd: IP-literal URL verified against IP SAN", rc == 0 and out == b"hello world\n", err)

        before = srv.text().count("TLSv1.3")
        rc, out, _ = pqget("-C", ca, base + "/hello.txt", base + "/sub/a.txt", base + "/hello.txt")
        time.sleep(0.3)
        log = srv.text()
        check("pqhttpd: 3 URLs on one keep-alive connection (one handshake)",
              rc == 0 and out == b"hello world\na\nhello world\n" and log.count("TLSv1.3") - before == 1)

        rc, out, err = pqget("-v", "-C", ca, base + "/hello.txt")
        check("pqhttpd: -v reports CNSA parameters on stderr only",
              rc == 0 and out == b"hello world\n" and "MLKEM1024" in err and "TLS_AES_256_GCM_SHA384" in err
              and "all ML-DSA-87" in err and "> GET /hello.txt HTTP/1.1" in err, err)

        rc, out, _ = pqget("-C", ca, "-i", base + "/hello.txt")
        lm = [l for l in out.split(b"\r\n") if l.startswith(b"Last-Modified:")][0].split(b": ", 1)[1].decode()
        rc, out, err = pqget("-C", ca, "-i", "-H", "If-Modified-Since: " + lm, base + "/hello.txt")
        check("pqhttpd: -H If-Modified-Since -> 304, no body",
              rc == 0 and out.startswith(b"HTTP/1.1 304 ") and out.endswith(b"\r\n\r\n"), (rc, err))

        with open(os.path.join(www, "big.bin"), "rb") as f:
            want = hashlib.sha256(f.read()).hexdigest()
        rc, out, _ = pqget("-C", ca, base + "/big.bin")
        check("pqhttpd: 20 MB to stdout intact", rc == 0 and hashlib.sha256(out).hexdigest() == want)
        dl = os.path.join(TMP, "dl")
        os.mkdir(dl)
        target = os.path.join(dl, "big.bin")
        rc, _, err = pqget("-C", ca, "-o", target, base + "/big.bin")
        with open(target, "rb") as f:
            got = hashlib.sha256(f.read()).hexdigest()
        check("pqhttpd: -o writes the file intact", rc == 0 and got == want, err)
        check("pqhttpd: -o leaves no temporary files", os.listdir(dl) == ["big.bin"], os.listdir(dl))
        with open(target, "wb") as f:
            f.write(b"KEEP")
        rc, _, _ = pqget("-C", ca, "-f", "-o", target, base + "/hello.txt", base + "/nope")
        with open(target, "rb") as f:
            kept = f.read()
        check("pqhttpd: failed run never replaces an existing -o file",
              rc == EX_HTTP and kept == b"KEEP" and os.listdir(dl) == ["big.bin"], (rc, kept, os.listdir(dl)))
        rc, _, err = pqget("-C", ca, "-o", os.path.join(TMP, "no-such-dir", "f"), base + "/hello.txt")
        check("pqhttpd: -o into a missing directory -> 1", rc == EX_LOCAL, err)

        p1 = subprocess.Popen([A.client, "-C", ca, base + "/big.bin"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE)
        p1.stdout.read(10)
        p1.stdout.close()
        try:
            rc = p1.wait(30)
            err = p1.stderr.read().decode(errors="replace")
        except subprocess.TimeoutExpired:
            p1.kill()
            rc, err = None, "hung"
        check("pqhttpd: reader closing the pipe -> exit 1, no hang, no SIGPIPE death",
              rc == EX_LOCAL and "cannot write output" in err, (rc, err))

        def one(i):
            return pqget("-C", ca, base + "/hello.txt")[:2]
        with concurrent.futures.ThreadPoolExecutor(30) as ex:
            res = list(ex.map(one, range(30)))
        check("pqhttpd: 30 concurrent clients", all(r == (0, b"hello world\n") for r in res))

        rc, _, err = pqget(base + "/hello.txt")
        check("pqhttpd: no trust anchor for the CA -> 2", rc == EX_CONN and "verification failed" in err, err)
        rc, _, err = pqget("-C", os.path.join(other, "ca.pem"), base + "/hello.txt")
        check("pqhttpd: different ML-DSA-87 CA -> 2", rc == EX_CONN and "verification failed" in err, err)

        if A.fips_conf:
            env = dict(os.environ, OPENSSL_CONF=A.fips_conf)
            rc, out, err = pqget("-F", "-C", ca, base + "/hello.txt", env=env)
            check("pqhttpd: -F (FIPS provider only) works", rc == 0 and out == b"hello world\n", err)
            rc, _, err = pqget("-F", "-C", ca, base + "/hello.txt",
                               env=dict(os.environ, OPENSSL_CONF="/dev/null"))
            check("pqhttpd: -F without a FIPS configuration -> 1", rc == EX_LOCAL and "FIPS" in err, err)
        time.sleep(0.3)
        check("pqhttpd: server saw no crashed connection", "died from signal" not in srv.text())
    finally:
        srv.stop()


def policy_tests(good, other, bad):
    ca = os.path.join(good, "ca.pem")
    gcert, gkey = os.path.join(good, "cert.pem"), os.path.join(good, "key.pem")
    cnsa = ["-groups", "MLKEM1024", "-sigalgs", "mldsa87", "-ciphersuites", "TLS_AES_256_GCM_SHA384"]

    def against(cert, key, extra, client_ca, host="localhost", bind_all=False):
        s = start_s_server(cert, key, *extra, bind_all=bind_all)
        try:
            return pqget("-C", client_ca, "https://%s:%d/" % (host, s.port), timeout=30)
        finally:
            s.stop()

    rc, out, err = against(gcert, gkey, cnsa, ca)
    check("policy: control - CNSA 2.0 openssl s_server accepted", rc == 0 and b"<HTML>" in out, (rc, err))
    s = start_s_server(gcert, gkey, *cnsa)
    try:
        url = "https://localhost:%d/" % s.port
        rc, out, err = pqget("-C", ca, url, url)
    finally:
        s.stop()
    check("policy: server issuing session tickets, two connections, no resumption",
          rc == 0 and out.count(b"<HTML>") == 2, (rc, err))

    refused = [
        ("TLS 1.2 only", gcert, gkey, ["-tls1_2"], ca),
        ("X25519 only", gcert, gkey, ["-groups", "X25519"], ca),
        ("P-384 ECDHE only", gcert, gkey, ["-groups", "secp384r1"], ca),
        ("hybrid SecP384r1MLKEM1024", gcert, gkey, ["-groups", "SecP384r1MLKEM1024"], ca),
        ("hybrid X25519MLKEM768", gcert, gkey, ["-groups", "X25519MLKEM768"], ca),
        ("MLKEM768", gcert, gkey, ["-groups", "MLKEM768"], ca),
        ("AES-128-GCM suite", gcert, gkey, ["-groups", "MLKEM1024", "-ciphersuites", "TLS_AES_128_GCM_SHA256"], ca),
        ("ChaCha20 suite", gcert, gkey, ["-groups", "MLKEM1024", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"], ca),
        ("ML-DSA-65 certificate", os.path.join(bad, "d65.pem"), os.path.join(bad, "d65.key"), cnsa[:2],
         os.path.join(bad, "d65.pem")),
        ("ECDSA P-384 certificate", os.path.join(bad, "ec.pem"), os.path.join(bad, "ec.key"), cnsa[:2],
         os.path.join(bad, "ec.pem")),
        ("certificate for another host name", os.path.join(bad, "wrongname.pem"), gkey, cnsa, ca),
        ("expired certificate", os.path.join(bad, "expired.pem"), gkey, cnsa, ca),
        ("certificate from an untrusted ML-DSA-87 CA", os.path.join(other, "cert.pem"),
         os.path.join(other, "key.pem"), cnsa, ca),
    ]
    for name, cert, key, extra, cca in refused:
        rc, out, err = against(cert, key, extra, cca)
        check("policy: refuses %s -> 2" % name, rc == EX_CONN and out == b"", (rc, err))

    # ML-DSA-87 leaf whose issuer signed it with ECDSA.  Plain X.509 validation
    # accepts it; only the CNSA chain rule may reject it.
    mix, ecca = os.path.join(bad, "mix.pem"), os.path.join(bad, "ecca.pem")
    s = start_s_server(mix, gkey, *cnsa)
    try:
        r = subprocess.run([A.openssl, "s_client", "-connect", "127.0.0.1:%d" % s.port,
                            "-servername", "localhost", "-verify_hostname", "localhost",
                            "-CAfile", ecca, "-verify_return_error"] + cnsa,
                           input=b"", capture_output=True, timeout=20)
        control = r.returncode == 0 and b"Verify return code: 0" in r.stdout
        rc, out, err = pqget("-C", ecca, "https://localhost:%d/" % s.port, timeout=30)
    finally:
        s.stop()
    check("policy: control - stock OpenSSL verifies the ECDSA-signed ML-DSA-87 leaf", control)
    check("policy: refuses ML-DSA-87 leaf signed by an ECDSA CA (chain rule) -> 2",
          rc == EX_CONN and out == b"" and "ML-DSA-87" in err and "depth 0" in err, (rc, err))

    rc, out, err = against(gcert, gkey, cnsa, ca, host="127.0.0.2", bind_all=True)
    check("policy: refuses IP address not in the certificate -> 2",
          rc == EX_CONN and "verification failed" in err, (rc, err))


def mock_tests(good):
    ca = os.path.join(good, "ca.pem")

    def run(responses, flags=(), urls=("/x",), args=(), timeout=30, port_fmt=False):
        if port_fmt:                        # responses need the port: reserve it first
            port = free_port()
            responses = [r.replace(b"%d", b"%d" % port) for r in responses]
            m = start_mock(responses, *flags, good=good, port=port)
        else:
            m = start_mock(responses, *flags, good=good)
        try:
            r = pqget(*(["-C", ca] + list(args) + ["https://localhost:%d%s" % (m.port, u) for u in urls]),
                      timeout=timeout)
        finally:
            time.sleep(0.1)
            m.stop()
        return r + (reqs(m),)

    OK = b"HTTP/1.1 200 OK\r\n"
    cases = [
        # name, response(s), mock flags, expected rc, expected stdout (None = don't care), stderr needle
        ("Content-Length body", [OK + b"Content-Length: 5\r\n\r\nhello"], (), 0, b"hello", None),
        ("Content-Length truncated (close_notify)", [OK + b"Content-Length: 10\r\n\r\nhello"], (), 3, None, "truncated"),
        ("Content-Length truncated (no close_notify)", [OK + b"Content-Length: 10\r\n\r\nhello"], ("-a",), 3, None, "truncated"),
        ("close-delimited body ended by close_notify", [OK + b"\r\nhello world"], (), 0, b"hello world", None),
        ("close-delimited body without close_notify", [OK + b"\r\nhello world"], ("-a",), 3, None, "close_notify"),
        ("HTTP/1.0 close-delimited body", [b"HTTP/1.0 200 OK\r\n\r\nold"], (), 0, b"old", None),
        ("chunked with extensions and trailers",
         [OK + b"Transfer-Encoding: chunked\r\n\r\n5;a=b\r\nhello\r\n6 ; x\r\n world\r\n0\r\nX-T: 1\r\n\r\n"], (), 0, b"hello world", None),
        ("chunked with bare LF line endings", [b"HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n5\nhello\n0\n\n"], (), 0, b"hello", None),
        ("chunked, upper-case hex with leading zeros",
         [OK + b"Transfer-Encoding: chunked\r\n\r\n000000000000000000A\r\n0123456789\r\n0\r\n\r\n"], (), 0, b"0123456789", None),
        ("chunked without last-chunk", [OK + b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"], (), 3, None, "truncated"),
        ("chunked cut mid-chunk, no close_notify", [OK + b"Transfer-Encoding: chunked\r\n\r\n9\r\nhello"], ("-a",), 3, None, "truncated"),
        ("chunk size not hex", [OK + b"Transfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n"], (), 3, None, "chunk-size"),
        ("chunk size overflowing 64 bits", [OK + b"Transfer-Encoding: chunked\r\n\r\n10000000000000000\r\nhello\r\n0\r\n\r\n"], (), 3, None, "chunk-size"),
        ("negative chunk size", [OK + b"Transfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n"], (), 3, None, "chunk-size"),
        ("missing CRLF after chunk data", [OK + b"Transfer-Encoding: chunked\r\n\r\n5\r\nhelloX\r\n0\r\n\r\n"], (), 3, None, "CRLF"),
        ("malformed trailer", [OK + b"Transfer-Encoding: chunked\r\n\r\n0\r\nno colon here\r\n\r\n"], (), 3, None, "trailer"),
        ("Transfer-Encoding: gzip", [OK + b"Transfer-Encoding: gzip\r\n\r\nxx"], (), 3, None, "Transfer-Encoding"),
        ("Transfer-Encoding: gzip, chunked", [OK + b"Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"], (), 3, None, "Transfer-Encoding"),
        ("Transfer-Encoding: chunked, chunked", [OK + b"Transfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n"], (), 3, None, "Transfer-Encoding"),
        ("Transfer-Encoding + Content-Length (smuggling)",
         [OK + b"Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"], (), 3, None, "smuggling"),
        ("Transfer-Encoding in HTTP/1.0", [b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"], (), 3, None, "HTTP/1.0"),
        ("Content-Length: 5, 5", [OK + b"Content-Length: 5, 5\r\n\r\nhello"], (), 0, b"hello", None),
        ("Content-Length: 5, 6", [OK + b"Content-Length: 5, 6\r\n\r\nhello!"], (), 3, None, "Content-Length"),
        ("two different Content-Length fields", [OK + b"Content-Length: 5\r\nContent-Length: 6\r\n\r\nhello!"], (), 3, None, "Content-Length"),
        ("Content-Length: abc", [OK + b"Content-Length: abc\r\n\r\nhello"], (), 3, None, "Content-Length"),
        ("Content-Length: -1", [OK + b"Content-Length: -1\r\n\r\nhello"], (), 3, None, "Content-Length"),
        ("Content-Length: +5", [OK + b"Content-Length: +5\r\n\r\nhello"], (), 3, None, "Content-Length"),
        ("Content-Length with 19 digits", [OK + b"Content-Length: 1000000000000000000\r\n\r\nhello"], (), 3, None, "Content-Length"),
        ("100 Continue before the response", [b"HTTP/1.1 100 Continue\r\n\r\n" + OK + b"Content-Length: 2\r\n\r\nok"], (), 0, b"ok", None),
        ("103 Early Hints before the response",
         [b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n" + OK + b"Content-Length: 2\r\n\r\nok"], (), 0, b"ok", None),
        ("101 Switching Protocols", [b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n"], (), 3, None, "101"),
        ("11 interim responses", [b"HTTP/1.1 100 Continue\r\n\r\n" * 11 + OK + b"Content-Length: 2\r\n\r\nok"], (), 3, None, "1xx"),
        ("HTTP/2 status line", [b"HTTP/2 200\r\n\r\n"], (), 3, None, "status line"),
        ("HTTP/2.0 status line", [b"HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"], (), 3, None, "version"),
        ("lower-case http/1.1", [b"http/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"], (), 3, None, "status line"),
        ("4-digit status", [b"HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n"], (), 3, None, "status line"),
        ("status 099", [b"HTTP/1.1 099 X\r\nContent-Length: 0\r\n\r\n"], (), 3, None, "status code"),
        ("status 600", [b"HTTP/1.1 600 X\r\nContent-Length: 0\r\n\r\n"], (), 3, None, "status code"),
        ("garbage instead of HTTP", [b"hello there\r\n\r\n"], (), 3, None, "status line"),
        ("status line without reason phrase", [b"HTTP/1.1 200\r\nContent-Length: 2\r\n\r\nok"], (), 0, b"ok", None),
        ("NUL in a header", [OK + b"X-A: a\x00b\r\nContent-Length: 0\r\n\r\n"], (), 3, None, "NUL"),
        ("bare CR in a header", [OK + b"X-A: a\rb\r\nContent-Length: 0\r\n\r\n"], (), 3, None, "bare CR"),
        ("control byte in a header", [OK + b"X-A: a\x1bb\r\nContent-Length: 0\r\n\r\n"], (), 3, None, "control"),
        ("space before colon", [OK + b"Content-Length : 2\r\n\r\nok"], (), 3, None, "field name"),
        ("empty field name", [OK + b": x\r\nContent-Length: 2\r\n\r\nok"], (), 3, None, "malformed"),
        ("obs-fold in an ordinary field (tolerated)", [OK + b"X-A: a\r\n  b\r\nContent-Length: 2\r\n\r\nok"], (), 0, b"ok", None),
        ("obs-fold in Content-Length", [OK + b"Content-Length: 2\r\n 0\r\n\r\nok"], (), 3, None, "obs-fold"),
        ("header section over 64 KB", [OK + b"X-Big: " + b"a" * 70000 + b"\r\n\r\n"], (), 3, None, "exceeds"),
        ("300 header fields", [OK + b"".join(b"X-%d: y\r\n" % i for i in range(300)) + b"\r\n"], (), 3, None, "fields"),
        ("server closes without a response", [b""], (), 3, None, "without responding"),
        ("204 No Content", [b"HTTP/1.1 204 No Content\r\n\r\n"], (), 0, b"", None),
        ("304 Not Modified ignores Content-Length", [b"HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n"], (), 0, b"", None),
    ]
    for name, resp, flags, want_rc, want_out, needle in cases:
        rc, out, err, _ = run(resp, flags)
        ok = rc == want_rc and (want_out is None or out == want_out) and (needle is None or needle in err)
        check("mock: %s -> %d" % (name, want_rc), ok, (rc, out[:80], err))

    t = time.time()
    rc, out, err, _ = run([OK + b"Content-Length: 100\r\n\r\n"], ("-K",), args=("-I",))
    check("mock: HEAD response with Content-Length is not waited on",
          rc == 0 and out == OK + b"Content-Length: 100\r\n\r\n" and time.time() - t < 5, (rc, err))
    rc, out, err, _ = run([b"HTTP/1.1 204 No Content\r\n\r\n"], args=("-i",))
    check("mock: -i with 204 prints the head only", rc == 0 and out == b"HTTP/1.1 204 No Content\r\n\r\n")

    rc, out, err, log = run([OK + b"Content-Length: 2\r\n\r\nok"], ("-K",), urls=("/1", "/2", "/3"))
    check("mock: keep-alive, 3 requests on 1 connection",
          rc == 0 and out == b"okokok" and log.count(b"conn ") == 1 and log.count(b"GET /") == 3, (rc, log))
    rc, out, err, log = run([OK + b"Content-Length: 2\r\n\r\nok"], ("-n", "2"), urls=("/1", "/2"))
    check("mock: server drops an idle keep-alive connection -> transparent retry",
          rc == 0 and out == b"okok" and log.count(b"conn ") == 2, (rc, err, log))
    rc, out, err, log = run([OK + b"Connection: close\r\nContent-Length: 2\r\n\r\nok"], ("-K", "-n", "2"),
                            urls=("/1", "/2"))
    check("mock: Connection: close honoured (new connection for next URL)",
          rc == 0 and out == b"okok" and log.count(b"conn ") == 2, (rc, err, log))
    rc, out, err, log = run([b"HTTP/1.1 204 No Content\r\n\r\nJUNK"], ("-K", "-n", "2"), urls=("/1", "/2"))
    check("mock: stray bytes after a response -> connection not reused",
          rc == 0 and log.count(b"conn ") == 2, (rc, err, log))

    rc, out, err, log = run([b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n"], ("-K",),
                            args=("-L",))
    check("mock: redirect loop stops after 10 redirects -> 3",
          rc == EX_PROTO and "redirects" in err and log.count(b"GET /") == 11, (rc, err, log.count(b"GET /")))
    rc, out, err, log = run([b"HTTP/1.1 301 Moved\r\nLocation: http://localhost/x\r\nContent-Length: 0\r\n\r\n"],
                            args=("-L",))
    check("mock: redirect to http:// refused -> 3", rc == EX_PROTO and "non-https" in err, (rc, err))
    rc, out, err, log = run([b"HTTP/1.1 302 Found\r\nLocation: ../c/./d/../e?q=1#frag\r\nContent-Length: 4\r\n\r\nskip",
                             OK + b"Content-Length: 2\r\n\r\nok"], ("-K",), urls=("/a/b/x?old=1",), args=("-L",))
    check("mock: relative redirect resolved per RFC 3986 (dot segments, query, fragment)",
          rc == 0 and out == b"ok" and b"GET /a/c/e?q=1 HTTP/1.1" in log, (rc, err, log))
    rc, out, err, log = run([b"HTTP/1.1 307 TR\r\nLocation: ?only=query\r\nContent-Length: 0\r\n\r\n",
                             OK + b"Content-Length: 2\r\n\r\nok"], ("-K",), urls=("/p/q",), args=("-L",))
    check("mock: query-only redirect keeps the path", rc == 0 and b"GET /p/q?only=query HTTP/1.1" in log, log)
    rc, out, err, log = run([b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n"],
                            args=("-L",))
    check("mock: two Location fields -> 3", rc == EX_PROTO and "Location" in err, (rc, err))
    rc, out, err, log = run([b"HTTP/1.1 302 Found\r\nLocation: /a\r\nContent-Length: 4\r\n\r\nbody"])
    check("mock: 302 without -L returns its body", rc == 0 and out == b"body")

    rc, out, err, log = run([OK + b"Content-Length: 2\r\n\r\nok"], urls=("/a b/café?x=1#frag",),
                            args=("-H", "X-Test: 1", "-H", "If-None-Match: \"v1\""))
    m = log.split(b"\r\n")
    check("mock: request line, Host, User-Agent, custom headers, no fragment",
          rc == 0 and b"\nGET /a%20b/caf%C3%A9?x=1 HTTP/1.1\r\n" in log
          and any(l.startswith(b"Host: localhost:") for l in m)
          and b"User-Agent: pqget/1.0" in m and b"X-Test: 1" in m and b'If-None-Match: "v1"' in m
          and b"frag" not in log, log)

    rc, out, err, log = run([OK + b"Content-Length: 2\r\n\r\nok"], urls=("/x/./y/../z/.?q=/../",))
    check("mock: dot segments removed from the URL path (not the query)",
          rc == 0 and b"\nGET /x/z/?q=/../ HTTP/1.1\r\n" in log, log)
    rc, out, err, log = run([b"HTTP/1.1 301 M\r\nLocation: https://localhost:%d/a/../b\r\nContent-Length: 0\r\n\r\n",
                             OK + b"Content-Length: 2\r\n\r\nok"], ("-K",), args=("-L",), port_fmt=True)
    check("mock: absolute https redirect on the same origin reuses the connection, dots removed",
          rc == 0 and out == b"ok" and b"\nGET /b HTTP/1.1\r\n" in log and log.count(b"conn ") == 1, (rc, err, log))
    rc, out, err, _ = run([b"HTTP/1.1 500 Oops\r\nContent-Length: 4\r\n\r\nfail"], args=("-f",))
    check("mock: -f with 500 -> 4 and no output", rc == EX_HTTP and out == b"", (rc, out))
    t = time.time()
    rc, out, err, _ = run([], ("-S",), args=("-m", "2"))
    dt = time.time() - t
    check("mock: silent server -> timeout -> 2 within ~2 s", rc == EX_CONN and "timed out" in err and dt < 8,
          (rc, err, dt))


def main():
    global A, TMP
    ap = argparse.ArgumentParser()
    ap.add_argument("--client", required=True)
    ap.add_argument("--server", required=True)
    ap.add_argument("--mock", required=True)
    ap.add_argument("--openssl", required=True)
    ap.add_argument("--fips-conf")
    A = ap.parse_args()
    A.client, A.server, A.mock = (os.path.abspath(p) for p in (A.client, A.server, A.mock))
    TMP = tempfile.mkdtemp(prefix="pqget-test-")
    os.chmod(TMP, 0o755)
    try:
        good, other, bad = make_pkis()
        www = os.path.join(TMP, "www")
        os.makedirs(os.path.join(www, "sub"))
        for name, data in {"index.html": b"<h1>i</h1>\n", "hello.txt": b"hello world\n",
                           "sub/a.txt": b"a\n", "space name.txt": b"s\n",
                           "café.txt": b"u\n"}.items():
            with open(os.path.join(www, name), "wb") as f:
                f.write(data)
        with open(os.path.join(www, "big.bin"), "wb") as f:
            f.write(os.urandom(20 * 1024 * 1024))
        for dp, _, fns in os.walk(www):
            os.chmod(dp, 0o755)
            for fn in fns:
                os.chmod(os.path.join(dp, fn), 0o644)

        usage_tests(good)
        pqhttpd_tests(www, good, other)
        policy_tests(good, other, bad)
        mock_tests(good)
        leftovers = glob.glob(os.path.join(TMP, "**", "*.??????"), recursive=True)
        check("no temporary output files left anywhere", not leftovers, leftovers)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    failed = [n for n, ok in results if not ok]
    print("\n%d passed, %d failed" % (len(results) - len(failed), len(failed)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
