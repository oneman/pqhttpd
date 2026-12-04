#!/usr/bin/env python3
"""
End-to-end tests for pqhttpd.

Uses `openssl s_client` (OpenSSL >= 3.5) as the TLS client, because few other
clients speak ML-KEM-1024 / ML-DSA-87 yet.  Creates its own PKI, fixture tree
and server instances in a temporary directory.

usage: tests/run_tests.py --server ./pqhttpd --openssl /path/to/openssl [--quick]
"""
import argparse
import concurrent.futures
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

CNSA = ["-groups", "MLKEM1024", "-sigalgs", "mldsa87",
        "-ciphersuites", "TLS_AES_256_GCM_SHA384"]

results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS  " if cond else "FAIL  ") + name + ("" if cond or not detail else "  -- " + detail))
    sys.stdout.flush()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Server:
    def __init__(self, args, opts, root, cert, key, extra=()):
        self.port = free_port()
        self.log = os.path.join(opts.tmp, "server-%d.log" % self.port)
        cmd = [args.server, "-c", cert, "-k", key, "-p", str(self.port), "-b", "127.0.0.1"]
        if os.geteuid() == 0:
            cmd += ["-u", "nobody"]
        cmd += list(extra)
        self.cmd = cmd
        self.logf = open(self.log, "w")
        self.proc = subprocess.Popen(cmd, cwd=root, stdout=self.logf, stderr=subprocess.STDOUT)

    def wait_ready(self, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.5).close()
                return True
            except OSError:
                time.sleep(0.05)
        return False

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.logf.close()

    def logtext(self):
        with open(self.log, errors="replace") as f:
            return f.read()


class Client:
    def __init__(self, openssl, ca, port):
        self.openssl, self.ca, self.port = openssl, ca, port

    def tls(self, args, data=b"", timeout=20):
        cmd = [self.openssl, "s_client", "-connect", "127.0.0.1:%d" % self.port,
               "-servername", "localhost", "-CAfile", self.ca, "-verify_return_error"] + args
        return subprocess.run(cmd, input=data, capture_output=True, timeout=timeout)

    def raw(self, data, args=None, timeout=40):
        """Send raw bytes over a CNSA TLS connection; return everything received."""
        r = self.tls(CNSA + ["-quiet", "-nocommands"] + (args or []), data, timeout)
        return r.stdout

    def http(self, data, head=False, **kw):
        return parse_responses(self.raw(data, **kw), head)


def parse_responses(buf, head=False):
    """head: bool for all responses, or a list with one flag per response."""
    out = []
    while buf:
        is_head = head[len(out)] if isinstance(head, list) and len(out) < len(head) else (head is True)
        i = buf.find(b"\r\n\r\n")
        if i < 0:
            out.append({"status": None, "headers": {}, "body": buf, "raw": buf})
            break
        lines = buf[:i].decode("latin-1").split("\r\n")
        parts = lines[0].split(" ", 2)
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
        hdrs = {}
        for line in lines[1:]:
            k, _, v = line.partition(":")
            hdrs.setdefault(k.strip().lower(), []).append(v.strip())
        buf = buf[i + 4:]
        n = 0
        if not is_head and status not in (204, 304) and "content-length" in hdrs:
            n = int(hdrs["content-length"][0])
        out.append({"status": status, "headers": hdrs, "body": buf[:n], "line": lines[0]})
        buf = buf[n:]
    return out


def status(rs, i=0):
    return rs[i]["status"] if len(rs) > i else None


def hdr(rs, name, i=0):
    v = rs[i]["headers"].get(name.lower()) if len(rs) > i else None
    return v[0] if v else None


def ossl(args, openssl, cwd):
    subprocess.run([openssl] + args, cwd=cwd, check=True, capture_output=True)


def make_pkis(opts, openssl):
    good = os.path.join(opts.tmp, "pki")
    os.mkdir(good)
    env = dict(os.environ, OPENSSL=openssl)
    subprocess.run([os.path.join(ROOT, "mkcert.sh"), "localhost"], cwd=good, env=env,
                   check=True, capture_output=True)
    bad = os.path.join(opts.tmp, "bad")
    os.mkdir(bad)
    # ML-DSA-65: post-quantum, but the wrong (non-CNSA) parameter set.
    ossl(["genpkey", "-algorithm", "ML-DSA-65", "-out", "d65.key"], openssl, bad)
    ossl(["req", "-new", "-x509", "-key", "d65.key", "-subj", "/CN=localhost", "-out", "d65.pem"], openssl, bad)
    # ECDSA P-384: CNSA 1.0, classical.
    ossl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", "ec.key"], openssl, bad)
    ossl(["req", "-new", "-x509", "-sha384", "-key", "ec.key", "-subj", "/CN=localhost", "-out", "ec.pem"], openssl, bad)
    # ML-DSA-87 leaf signed by an ECDSA CA.
    ossl(["req", "-new", "-key", os.path.join(good, "key.pem"), "-subj", "/CN=localhost", "-out", "mix.csr"], openssl, bad)
    ossl(["x509", "-req", "-in", "mix.csr", "-CA", "ec.pem", "-CAkey", "ec.key", "-sha384",
          "-CAcreateserial", "-out", "mix.pem"], openssl, bad)
    # Mismatched ML-DSA-87 key.
    ossl(["genpkey", "-algorithm", "ML-DSA-87", "-out", "other.key"], openssl, bad)
    for f in os.listdir(bad):
        os.chmod(os.path.join(bad, f), 0o600)
    return good, bad


# Expected Content-Type for each extension pqhttpd knows.  Written out by hand
# (not derived from pqhttpd.c) so a typo in the server's table is caught.
MIME_TYPES = {
    "html": "text/html; charset=utf-8", "htm": "text/html; charset=utf-8",
    "xhtml": "application/xhtml+xml",
    "css": "text/css; charset=utf-8", "js": "text/javascript; charset=utf-8",
    "mjs": "text/javascript; charset=utf-8",
    "json": "application/json", "jsonld": "application/ld+json",
    "webmanifest": "application/manifest+json",
    "txt": "text/plain; charset=utf-8", "md": "text/markdown; charset=utf-8",
    "csv": "text/csv; charset=utf-8", "xml": "application/xml",
    "svg": "image/svg+xml", "png": "image/png", "jpg": "image/jpeg",
    "jpeg": "image/jpeg", "gif": "image/gif", "apng": "image/apng",
    "bmp": "image/bmp", "webp": "image/webp", "avif": "image/avif",
    "ico": "image/vnd.microsoft.icon", "pdf": "application/pdf",
    "wasm": "application/wasm", "mp4": "video/mp4", "webm": "video/webm",
    "ogv": "video/ogg", "mp3": "audio/mpeg", "m4a": "audio/mp4",
    "ogg": "audio/ogg", "opus": "audio/ogg", "wav": "audio/wav",
    "woff": "font/woff", "woff2": "font/woff2", "ttf": "font/ttf", "otf": "font/otf",
    "zip": "application/zip", "gz": "application/gzip", "tar": "application/x-tar",
}
OCTET = "application/octet-stream"
# Names whose type is decided by an edge case of the extension rule.
MIME_EDGE = {
    "UPPER.PDF": "application/pdf",             # extension match is case-insensitive
    "Mixed.Png": "image/png",
    "archive.tar.gz": "application/gzip",       # last extension wins
    "page.html.bak": OCTET,                     # .bak is unknown
    "noext": OCTET,                             # no extension
    "trailing.": OCTET,                         # empty extension
    "unknown.xyz": OCTET,
    "png": OCTET,                               # bare name equal to an extension
    "fakehtml": OCTET,                          # no dot, ends in an extension
    "dot.d/plain": OCTET,                       # dot only in the directory name
    "dot.d/x.pdf": "application/pdf",
}


def make_tree(opts):
    www = os.path.join(opts.tmp, "www")
    os.makedirs(os.path.join(www, "sub"))
    os.makedirs(os.path.join(www, "sub2"))
    os.makedirs(os.path.join(www, ".git"))
    os.makedirs(os.path.join(www, "listing", "dir"))
    files = {
        "index.html": b"<h1>root index</h1>\n",
        "hello.txt": b"hello world\n",
        "sub/a.txt": b"a\n",
        "sub2/index.html": b"sub2 index\n",
        ".secret": b"SECRET\n",
        ".git/config": b"[core]\n",
        "listing/weird <b>&\"x.txt": b"w\n",
        "listing/a'b.txt": b"q\n",
        "listing/space name.txt": b"s\n",
        "listing/100%.txt": b"p\n",
        "listing/.hidden": b"h\n",
        "listing/café.txt": b"u\n",
        "noread.txt": b"nope\n",
    }
    os.makedirs(os.path.join(www, "types", "dot.d"))
    for ext in MIME_TYPES:
        files["types/f." + ext] = b"type test " + ext.encode() + b"\n"
    for name in MIME_EDGE:
        files["types/" + name] = b"edge " + name.encode() + b"\n"
    # Nested site: a/b/c with an index, documents and images at each level.
    os.makedirs(os.path.join(www, "docs", "2026", "q4"))
    os.makedirs(os.path.join(www, "docs", "my dir"))
    os.makedirs(os.path.join(www, "docs", "pics.png"))     # a directory named like a file
    files.update({
        "docs/index.htm": b"docs htm only\n",              # index.htm is NOT an index
        "docs/2026/index.html": b"<p>2026 index</p>\n",
        "docs/2026/q4/report.pdf": b"%PDF-1.7\n%fake\n",
        "docs/2026/q4/chart.png": b"\x89PNG\r\n\x1a\nfake",
        "docs/2026/q4/index.html": b"<p>q4 index</p>\n",
        "docs/2026/q4/.draft.pdf": b"DRAFT\n",
        "docs/my dir/index.html": b"spaced\n",
        "docs/pics.png/inner.txt": b"inner\n",
    })
    for name, data in files.items():
        with open(os.path.join(www, name), "wb") as f:
            f.write(data)
    with open(os.path.join(opts.tmp, "outside.txt"), "wb") as f:
        f.write(b"OUTSIDE\n")
    os.symlink("hello.txt", os.path.join(www, "link_ok"))
    os.symlink("sub", os.path.join(www, "link_subdir"))
    os.symlink("/etc/passwd", os.path.join(www, "link_abs"))
    os.symlink("../outside.txt", os.path.join(www, "link_up"))
    os.symlink("..", os.path.join(www, "link_dir_up"))
    os.symlink("/proc/self/root", os.path.join(www, "link_magic"))
    os.symlink("sub/../../outside.txt", os.path.join(www, "link_sneaky"))
    os.mkfifo(os.path.join(www, "fifo"))
    with open(os.path.join(www, "big.bin"), "wb") as f:
        f.write(os.urandom(48 * 1024 * 1024 + 12345))
    for dp, dns, fns in os.walk(www):
        os.chmod(dp, 0o755)
        for fn in fns:
            p = os.path.join(dp, fn)
            if not os.path.islink(p):
                os.chmod(p, 0o644)
    os.chmod(os.path.join(www, "noread.txt"), 0o000)
    os.chmod(opts.tmp, 0o755)
    os.chmod(os.path.join(opts.tmp, "outside.txt"), 0o644)
    return www


def tls_tests(c):
    ok = lambda r: r.returncode == 0 and b"Cipher is TLS_AES_256_GCM_SHA384" in r.stdout
    r = c.tls(CNSA + ["-alpn", "http/1.1", "-msg", "-ign_eof", "-nocommands"],
              b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    out = r.stdout + r.stderr
    check("tls: CNSA 2.0 client connects", ok(r), out[-400:].decode(errors="replace"))
    check("tls: negotiated group is MLKEM1024", b"Negotiated TLS1.3 group: MLKEM1024" in out)
    check("tls: server signature is ML-DSA-87", b"Peer signature type: mldsa87" in out)
    check("tls: ALPN http/1.1 selected", b"ALPN protocol: http/1.1" in out)
    check("tls: no NewSessionTicket sent (no resumption, no 0-RTT)",
          b"hello world" in out and b"NewSessionTicket" not in out and
          b"New Session Ticket arrived" not in out)

    refused = [
        ("default OpenSSL client (X25519MLKEM768 hybrid first)", []),
        ("TLS 1.2", ["-tls1_2"]),
        ("X25519 only", ["-groups", "X25519"]),
        ("secp384r1 only", ["-groups", "secp384r1"]),
        ("hybrid SecP384r1MLKEM1024", ["-groups", "SecP384r1MLKEM1024"]),
        ("hybrid X25519MLKEM768", ["-groups", "X25519MLKEM768"]),
        ("MLKEM768", ["-groups", "MLKEM768"]),
        ("MLKEM512", ["-groups", "MLKEM512"]),
        ("AES-128-GCM suite", ["-groups", "MLKEM1024", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]),
        ("ChaCha20 suite", ["-groups", "MLKEM1024", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"]),
        ("ML-DSA-65 sigalg only", ["-groups", "MLKEM1024", "-sigalgs", "mldsa65"]),
        ("ECDSA/RSA-PSS sigalgs only", ["-groups", "MLKEM1024", "-sigalgs",
                                        "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:ed25519"]),
        ("ALPN h2 only", CNSA + ["-alpn", "h2"]),
    ]
    for name, args in refused:
        r = c.tls(args)
        check("tls: refuses " + name, r.returncode != 0 and b"Cipher is TLS_" not in r.stdout,
              r.stdout[-300:].decode(errors="replace"))

    r = c.tls(["-groups", "X25519:MLKEM1024", "-sigalgs", "mldsa87", "-msg"])
    check("tls: HelloRetryRequest moves X25519 key share to MLKEM1024",
          ok(r) and b"Negotiated TLS1.3 group: MLKEM1024" in r.stdout, r.stdout[-300:].decode(errors="replace"))
    r = c.tls(CNSA + ["-alpn", "h2,http/1.1"])
    check("tls: ALPN h2,http/1.1 -> http/1.1", ok(r) and b"ALPN protocol: http/1.1" in r.stdout)
    r = c.tls(CNSA)
    check("tls: no ALPN accepted", ok(r))


def http_tests(c, www, srv):
    H = b"Host: localhost\r\n"
    CL = b"Connection: close\r\n"

    def get(path, extra=b"", method=b"GET", ver=b"HTTP/1.1", head=False):
        return c.http(method + b" " + path + b" " + ver + b"\r\n" + H + extra + CL + b"\r\n", head=head)

    rs = get(b"/hello.txt")
    check("http: GET file 200", status(rs) == 200 and rs[0]["body"] == b"hello world\n")
    check("http: Content-Type text/plain", hdr(rs, "content-type") == "text/plain; charset=utf-8")
    check("http: nosniff, Date, Last-Modified, Connection: close",
          hdr(rs, "x-content-type-options") == "nosniff" and hdr(rs, "date") and
          hdr(rs, "last-modified") and hdr(rs, "connection") == "close")
    rs = get(b"/hello.txt", method=b"HEAD", head=True)
    check("http: HEAD has length, no body", status(rs) == 200 and hdr(rs, "content-length") == "12"
          and len(rs) == 1)
    rs = get(b"/")
    check("http: / serves index.html", status(rs) == 200 and b"root index" in rs[0]["body"]
          and hdr(rs, "content-type").startswith("text/html"))
    rs = get(b"/sub")
    check("http: directory without slash -> 301 /sub/", status(rs) == 301 and hdr(rs, "location") == "/sub/")
    rs = get(b"/sub?x=1&y=%41")
    check("http: redirect keeps query", status(rs) == 301 and hdr(rs, "location") == "/sub/?x=1&y=%41")
    rs = get(b"//sub")
    check("http: //sub redirect is not protocol-relative (no open redirect)",
          status(rs) == 301 and hdr(rs, "location") == "/sub/")
    rs = get(b"/sub/")
    check("http: dir listing", status(rs) == 200 and b'href="a.txt"' in rs[0]["body"])
    rs = get(b"/sub2/")
    check("http: subdir index.html", status(rs) == 200 and rs[0]["body"] == b"sub2 index\n")
    rs = get(b"/listing/")
    body = rs[0]["body"] if rs else b""
    check("http: listing HTML-escapes names",
          b"weird &lt;b&gt;&amp;&quot;x.txt" in body and b"a&#39;b.txt" in body and b"<b>" not in body)
    check("http: listing URL-encodes hrefs",
          b'href="weird%20%3Cb%3E%26%22x.txt"' in body and b'href="100%25.txt"' in body
          and b'href="caf%C3%A9.txt"' in body and b'href="dir/"' in body)
    check("http: listing hides dotfiles", b".hidden" not in body)
    check("http: listing has CSP default-src 'none'",
          hdr(rs, "content-security-policy") == "default-src 'none'")
    mime_tests(get)
    subdir_tests(get)

    rs = get(b"/listing/100%25.txt")
    check("http: percent-encoded name", status(rs) == 200 and rs[0]["body"] == b"p\n")
    rs = get(b"/listing/space%20name.txt")
    check("http: encoded space", status(rs) == 200)
    rs = get(b"/listing/caf%C3%A9.txt")
    check("http: UTF-8 name", status(rs) == 200 and rs[0]["body"] == b"u\n")

    for path, want, name in [
        (b"/.secret", 404, "dotfile hidden"),
        (b"/.git/config", 404, ".git hidden"),
        (b"/sub/.././.secret", 400, "dot segments rejected"),
        (b"/../outside.txt", 400, "../ rejected"),
        (b"/%2e%2e/outside.txt", 400, "%2e%2e rejected"),
        (b"/sub/%2E%2E/%2e%2e/outside.txt", 400, "encoded ../.. rejected"),
        (b"/sub%2f..%2f..%2foutside.txt", 400, "%2f rejected"),
        (b"/hello.txt%00.png", 400, "%00 rejected"),
        (b"/%0a", 400, "encoded LF rejected"),
        (b"/%zz", 400, "bad escape rejected"),
        (b"/abc%", 400, "truncated escape rejected"),
        (b"/hello.txt#frag", 400, "fragment rejected"),
        (b"/nope", 404, "missing file 404"),
        (b"/hello.txt/", 404, "file with trailing slash 404"),
        (b"/link_ok", 200, "symlink inside root followed"),
        (b"/link_subdir/a.txt", 200, "symlinked dir inside root"),
        (b"/link_abs", 404, "absolute symlink escape blocked"),
        (b"/link_up", 404, "../ symlink escape blocked"),
        (b"/link_dir_up/outside.txt", 404, "symlinked .. dir escape blocked"),
        (b"/link_magic/etc/passwd", 404, "/proc magic link blocked"),
        (b"/link_sneaky", 404, "symlink via subdir/../.. escape blocked"),
        (b"/noread.txt", 403, "unreadable file 403"),
        (b"*", 400, "asterisk-form with GET rejected"),
        (b"foo", 400, "relative target rejected"),
        (b"https://localhost/hello.txt", 200, "absolute-form accepted"),
        (b"HTTP://anything", 200, "absolute-form, no path, case-insensitive scheme"),
        (b"ftp://x/hello.txt", 400, "non-http scheme rejected"),
    ]:
        rs = get(path)
        check("http: %s (%s -> %d)" % (name, path.decode(), want), status(rs) == want,
              "got %r" % (status(rs),))
    rs = get(b"/link_up")
    check("http: escaped file content never returned", all(b"OUTSIDE" not in r["body"] for r in rs))
    rs = get(b"/link_abs")
    check("http: /etc/passwd never returned", all(b"root:" not in r["body"] for r in rs))

    t = time.time()
    rs = get(b"/fifo")
    check("http: FIFO refused without blocking", status(rs) == 403 and time.time() - t < 5)

    # Methods
    rs = get(b"/", method=b"POST")
    check("http: POST -> 405 + Allow", status(rs) == 405 and hdr(rs, "allow") == "GET, HEAD, OPTIONS")
    rs = get(b"/", method=b"DELETE")
    check("http: DELETE -> 405", status(rs) == 405)
    rs = get(b"/", method=b"get")
    check("http: lowercase method -> 501 (methods are case-sensitive)", status(rs) == 501)
    rs = get(b"/", method=b"BREW")
    check("http: unknown method -> 501", status(rs) == 501)
    rs = get(b"*", method=b"OPTIONS")
    check("http: OPTIONS * -> 204 + Allow, no Content-Length",
          status(rs) == 204 and hdr(rs, "allow") and hdr(rs, "content-length") is None)
    rs = get(b"/hello.txt", method=b"OPTIONS")
    check("http: OPTIONS /path -> 204", status(rs) == 204)

    # Versions and framing
    raw = lambda b: c.http(b)
    rs = raw(b"GET /hello.txt HTTP/1.0\r\n\r\n")
    check("http: HTTP/1.0 without Host ok, closes", status(rs) == 200 and hdr(rs, "connection") == "close")
    rs = raw(b"GET /hello.txt HTTP/1.1\r\n" + CL + b"\r\n")
    check("http: HTTP/1.1 without Host -> 400", status(rs) == 400)
    rs = raw(b"GET /hello.txt HTTP/1.1\r\n" + H + H + CL + b"\r\n")
    check("http: two Host fields -> 400", status(rs) == 400)
    rs = raw(b"GET /hello.txt HTTP/1.1\r\nHost: a b\r\n" + CL + b"\r\n")
    check("http: invalid Host -> 400", status(rs) == 400)
    rs = raw(b"GET /hello.txt HTTP/2.0\r\n" + H + CL + b"\r\n")
    check("http: HTTP/2.0 -> 505", status(rs) == 505)
    rs = raw(b"GET /hello.txt HTTP/1.2\r\n" + H + CL + b"\r\n")
    check("http: HTTP/1.2 treated as 1.1", status(rs) == 200 and rs[0]["line"].startswith("HTTP/1.1 "))
    for bad, name in [
        (b"GET /hello.txt http/1.1\r\n" + H + CL + b"\r\n", "lowercase version"),
        (b"GET /hello.txt HTTP/1.1 \r\n" + H + CL + b"\r\n", "trailing space in request line"),
        (b"GET  /hello.txt HTTP/1.1\r\n" + H + CL + b"\r\n", "double space"),
        (b"GET /hello.txt HTTP/11\r\n" + H + CL + b"\r\n", "malformed version"),
        (b"GET /a b HTTP/1.1\r\n" + H + CL + b"\r\n", "space in target"),
        (b"GET /hello.txt HTTP/1.1\r\n" + H + b" folded: x\r\n" + CL + b"\r\n", "obs-fold"),
        (b"GET /hello.txt HTTP/1.1\r\n" + H + b"X-A : b\r\n" + CL + b"\r\n", "space before colon"),
        (b"GET /hello.txt HTTP/1.1\r\n" + H + b"X-A: b\rc\r\n" + CL + b"\r\n", "bare CR"),
        (b"GET /hello.txt HTTP/1.1\r\n" + H + b"X-A: b\x00c\r\n" + CL + b"\r\n", "NUL in field"),
        (b"GET /hello.txt HTTP/1.1\r\n" + H + b"X-A: b\x01c\r\n" + CL + b"\r\n", "control char in field"),
        (b"GET /hello.txt HTTP/1.1\r\n" + H + b"no-colon\r\n" + CL + b"\r\n", "field without colon"),
        (b"GET /hello.txt HTTP/1.1\r\n" + H + b": empty-name\r\n" + CL + b"\r\n", "empty field name"),
        (b"GET /h\xc3\xa9.txt HTTP/1.1\r\n" + H + CL + b"\r\n", "raw non-ASCII in target"),
        (b"GET /hello.txt HTTP/1.1\r\n" + H + b"Content-Length: abc\r\n" + CL + b"\r\n", "bad Content-Length"),
        (b"GET /hello.txt HTTP/1.1\r\n" + H + b"Content-Length: 0\r\nContent-Length: 1\r\n" + CL + b"\r\n",
         "conflicting Content-Length"),
        (b"GET /hello.txt HTTP/1.1\r\n" + H + b"Content-Length: -1\r\n" + CL + b"\r\n", "negative Content-Length"),
        (b"GET /hello.txt HTTP/1.1\r\n" + H + b"Content-Length: 99999999999999999999\r\n" + CL + b"\r\n",
         "overflowing Content-Length"),
    ]:
        rs = raw(bad)
        check("http: %s -> 400" % name, status(rs) == 400 and len(rs) == 1, "got %r" % (status(rs),))
    rs = raw(b"GET /hello.txt HTTP/1.1\r\n" + H + b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
             b"GET /hello.txt HTTP/1.1\r\n" + H + b"\r\n")
    check("http: Transfer-Encoding -> 501 and close (no smuggling)", status(rs) == 501 and len(rs) == 1
          and hdr(rs, "connection") == "close")
    rs = raw(b"GET /hello.txt HTTP/1.1\r\n" + H + b"Content-Length: 5\r\n\r\nGET /hello.txt HTTP/1.1\r\n" + H + b"\r\n")
    check("http: request body -> 413 and close (no smuggling)", status(rs) == 413 and len(rs) == 1)
    rs = raw(b"GET /hello.txt HTTP/1.1\r\n" + H + b"Content-Length: 0\r\n" + CL + b"\r\n")
    check("http: Content-Length: 0 fine", status(rs) == 200)
    rs = raw(b"GET /" + b"a" * 8001 + b" HTTP/1.1\r\n" + H + CL + b"\r\n")
    check("http: 8001-byte target -> 414", status(rs) == 414)
    rs = raw(b"GET /" + b"a" * 20000)
    check("http: 20000-byte request line -> 414", status(rs) == 414)
    rs = raw(b"GET / HTTP/1.1\r\n" + H + b"X-Big: " + b"b" * 17000 + b"\r\n\r\n")
    check("http: 17 KB header -> 431", status(rs) == 431)
    rs = raw(b"GET / HTTP/1.1\r\n" + H + b"".join(b"X-%d: y\r\n" % i for i in range(120)) + CL + b"\r\n")
    check("http: 121 fields -> 431", status(rs) == 431)
    rs = raw(b"\r\n\r\nGET /hello.txt HTTP/1.1\r\n" + H + CL + b"\r\n")
    check("http: leading empty lines ignored", status(rs) == 200)
    rs = raw(b"GET /hello.txt HTTP/1.1\nHost: x\nConnection: close\n\n")
    check("http: bare-LF line endings accepted", status(rs) == 200)

    # Keep-alive and pipelining
    req = b"GET /hello.txt HTTP/1.1\r\n" + H + b"\r\n"
    rs = c.http(req + b"HEAD /hello.txt HTTP/1.1\r\n" + H + b"\r\n" + b"GET /sub HTTP/1.1\r\n" + H + CL + b"\r\n",
                head=[False, True, False])
    check("http: pipelined GET+HEAD+GET -> 200,200,301 in order",
          [r["status"] for r in rs] == [200, 200, 301] and rs[0]["body"] == b"hello world\n"
          and hdr(rs, "connection", 2) == "close", repr([r["status"] for r in rs]))
    n = 1001
    data = c.raw(req * n + b"GET /hello.txt HTTP/1.1\r\n" + H + CL + b"\r\n", timeout=120)
    cnt = data.count(b"HTTP/1.1 200 OK")
    check("http: 1000-request cap per connection, last says close",
          cnt == 1000 and data.rstrip().endswith(b"hello world") and
          data.count(b"Connection: close") == 1, "got %d responses" % cnt)
    rs = raw(b"GET /hello.txt HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET /hello.txt HTTP/1.0\r\n\r\n")
    check("http: HTTP/1.0 keep-alive", [r["status"] for r in rs] == [200, 200] and
          hdr(rs, "connection", 0) == "keep-alive" and hdr(rs, "connection", 1) == "close")

    # Conditional requests
    lm = hdr(get(b"/hello.txt"), "last-modified")
    rs = get(b"/hello.txt", b"If-Modified-Since: " + lm.encode() + b"\r\n")
    check("http: If-Modified-Since -> 304, no body, no Content-Length",
          status(rs) == 304 and hdr(rs, "content-length") is None and hdr(rs, "last-modified") == lm)
    rs = get(b"/hello.txt", b"If-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT\r\n")
    check("http: old If-Modified-Since -> 200", status(rs) == 200)
    rs = get(b"/hello.txt", b"If-Modified-Since: Sunday, 06-Nov-94 08:49:37 GMT\r\n")
    check("http: RFC 850 date parsed -> 200", status(rs) == 200)
    rs = get(b"/hello.txt", b"If-Modified-Since: garbage\r\n")
    check("http: invalid date ignored -> 200", status(rs) == 200)
    rs = get(b"/hello.txt", b"If-Modified-Since: Fri, 01 Jan 2999 00:00:00 GMT\r\n")
    check("http: future date ignored -> 200", status(rs) == 200)
    rs = get(b"/hello.txt", b"If-None-Match: *\r\n")
    check("http: If-None-Match: * -> 304", status(rs) == 304)
    rs = get(b"/hello.txt", b"If-None-Match: \"abc\"\r\nIf-Modified-Since: " + lm.encode() + b"\r\n")
    check("http: If-None-Match overrides If-Modified-Since -> 200", status(rs) == 200)

    # Large file integrity
    with open(os.path.join(www, "big.bin"), "rb") as f:
        want = hashlib.sha256(f.read()).hexdigest()
    rs = get(b"/big.bin")
    check("http: 48 MB file intact (sha256)", status(rs) == 200 and
          hashlib.sha256(rs[0]["body"]).hexdigest() == want and
          hdr(rs, "content-type") == "application/octet-stream")

    # Log hygiene
    get(b'/x"y\\z')
    time.sleep(0.3)
    log = srv.logtext()
    check("http: quotes/backslashes escaped in log", '/x\\x22y\\x5cz' in log)

    # Concurrency
    def one(_):
        return status(get(b"/hello.txt"))
    with concurrent.futures.ThreadPoolExecutor(80) as ex:
        sts = list(ex.map(one, range(80)))
    check("http: 80 concurrent connections all 200", sts.count(200) == 80, repr(sts))


def slow_tests(c):
    def partial(_):
        t = time.time()
        rs = c.http(b"GET /hello.txt HTTP/1.1\r\nHost: x\r\n", timeout=60)
        return status(rs), time.time() - t

    def idle(_):
        t = time.time()
        d = c.raw(b"", timeout=60)
        return d, time.time() - t

    def drip(_):
        # One byte every 10 s keeps the idle timer happy; the 30 s cap must still fire.
        cmd = [c.openssl, "s_client", "-connect", "127.0.0.1:%d" % c.port, "-CAfile", c.ca,
               "-quiet", "-nocommands"] + CNSA
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        t = time.time()
        try:
            for ch in b"GET /hello.txt HTTP/1.1\r\nHost: x\r\n":
                if p.poll() is not None:
                    break
                p.stdin.write(bytes([ch]))
                p.stdin.flush()
                time.sleep(10)
        except BrokenPipeError:
            pass
        try:
            p.stdin.close()
        except BrokenPipeError:
            pass
        p.wait(30)
        return time.time() - t

    with concurrent.futures.ThreadPoolExecutor(3) as ex:
        fp, fi, fd = ex.submit(partial, 0), ex.submit(idle, 0), ex.submit(drip, 0)
        st, dt = fp.result()
        check("slow: incomplete request -> 408 after idle timeout", st == 408 and 13 < dt < 25,
              "status %r after %.1fs" % (st, dt))
        d, dt = fi.result()
        check("slow: idle connection closed silently", d == b"" and 13 < dt < 25, "%r after %.1fs" % (d, dt))
        dt = fd.result()
        check("slow: drip-fed request killed at 30 s cap", 25 < dt < 50, "%.1fs" % dt)


def startup_tests(args, opts, www, good, bad):
    cases = [
        ("ML-DSA-65 certificate", os.path.join(bad, "d65.pem"), os.path.join(bad, "d65.key"), "ML-DSA-87"),
        ("ECDSA P-384 certificate", os.path.join(bad, "ec.pem"), os.path.join(bad, "ec.key"), "ML-DSA-87"),
        ("ML-DSA-87 leaf signed by ECDSA CA", os.path.join(bad, "mix.pem"), os.path.join(good, "key.pem"),
         "signed with"),
        ("mismatched key", os.path.join(good, "cert.pem"), os.path.join(bad, "other.key"), "key"),
    ]
    for name, cert, key, msg in cases:
        s = Server(args, opts, www, cert, key)
        try:
            rc = s.proc.wait(10)
        except subprocess.TimeoutExpired:
            rc = None
        s.stop()
        check("startup: refuses %s" % name, rc == 1 and msg in s.logtext(), s.logtext()[-300:])
    if os.geteuid() == 0:
        p = subprocess.run([args.server, "-c", os.path.join(good, "cert.pem"), "-k",
                            os.path.join(good, "key.pem"), "-p", str(free_port())],
                           cwd=www, capture_output=True, timeout=10)
        check("startup: refuses to run as root without -u", p.returncode == 1 and b"root" in p.stderr)


def mime_tests(get):
    for ext, want in MIME_TYPES.items():
        rs = get(b"/types/f." + ext.encode())
        check("mime: .%s -> %s" % (ext, want),
              status(rs) == 200 and hdr(rs, "content-type") == want and
              hdr(rs, "x-content-type-options") == "nosniff" and
              rs[0]["body"] == b"type test " + ext.encode() + b"\n",
              "got %r %r" % (status(rs), hdr(rs, "content-type")))
    for name, want in MIME_EDGE.items():
        rs = get(b"/types/" + name.encode())
        check("mime: %s -> %s" % (name, want),
              status(rs) == 200 and hdr(rs, "content-type") == want and
              hdr(rs, "x-content-type-options") == "nosniff",
              "got %r %r" % (status(rs), hdr(rs, "content-type")))
    rs = get(b"/types/f.pdf", method=b"HEAD", head=True)
    check("mime: HEAD carries the same Content-Type and no body",
          status(rs) == 200 and hdr(rs, "content-type") == "application/pdf" and
          hdr(rs, "content-length") == str(len(b"type test pdf\n")) and len(rs) == 1)
    rs = get(b"/types/f.png", b"If-None-Match: *\r\n")
    check("mime: 304 sends no Content-Type for an empty body",
          status(rs) == 304 and hdr(rs, "content-type") is None, repr(rs[:1]))


def subdir_tests(get):
    for path, want_status, want_body, want_type, name in [
        (b"/docs/2026/q4/report.pdf", 200, b"%PDF-1.7\n%fake\n", "application/pdf",
         "PDF two levels down"),
        (b"/docs/2026/q4/chart.png", 200, b"\x89PNG\r\n\x1a\nfake", "image/png",
         "PNG two levels down"),
        (b"/docs/2026/", 200, b"<p>2026 index</p>\n", "text/html; charset=utf-8",
         "nested dir/ -> index.html"),
        (b"/docs/2026/q4/", 200, b"<p>q4 index</p>\n", "text/html; charset=utf-8",
         "deeper dir/ -> index.html"),
        (b"/docs/2026//q4///report.pdf", 200, b"%PDF-1.7\n%fake\n", "application/pdf",
         "repeated slashes collapse"),
        (b"/docs/2026/q4/index.html", 200, b"<p>q4 index</p>\n", "text/html; charset=utf-8",
         "index.html by name"),
        (b"/docs/my%20dir/", 200, b"spaced\n", "text/html; charset=utf-8",
         "encoded space in dir name"),
        (b"/docs/pics.png/inner.txt", 200, b"inner\n", "text/plain; charset=utf-8",
         "file inside dir named like a file"),
        (b"/docs/2026/q4/report.pdf?v=2", 200, b"%PDF-1.7\n%fake\n", "application/pdf",
         "query string ignored for type"),
    ]:
        rs = get(path)
        check("subdir: %s (%s)" % (name, path.decode()),
              status(rs) == want_status and rs[0]["body"] == want_body and
              hdr(rs, "content-type") == want_type,
              "got %r %r" % (status(rs), hdr(rs, "content-type")))

    for path, loc, name in [
        (b"/docs/2026", "/docs/2026/", "nested dir without slash"),
        (b"/docs/2026/q4", "/docs/2026/q4/", "deeper dir without slash"),
        (b"/docs/2026/q4?a=b", "/docs/2026/q4/?a=b", "nested redirect keeps query"),
        (b"/docs/my%20dir", "/docs/my%20dir/", "redirect re-encodes space"),
        (b"/docs/pics.png", "/docs/pics.png/", "dir named like a file redirects"),
        (b"//docs//2026", "/docs/2026/", "no protocol-relative redirect from nested path"),
        (b"https://evil.example/docs/2026", "/docs/2026/", "absolute-form host not reflected"),
    ]:
        rs = get(path)
        check("subdir: %s -> 301 %s" % (name, loc),
              status(rs) == 301 and hdr(rs, "location") == loc,
              "got %r %r" % (status(rs), hdr(rs, "location")))

    for path, want, name in [
        (b"/docs/2026/q4/report.pdf/", 404, "file with trailing slash in subdir"),
        (b"/docs/2026/q4/.draft.pdf", 404, "dotfile in subdir hidden"),
        (b"/docs/2026/q4/%2edraft.pdf", 404, "encoded dotfile in subdir hidden"),
        (b"/docs/2026/q4/../../../outside.txt", 400, "../ from subdir rejected"),
        (b"/docs/2026/q4/missing.pdf", 404, "missing file in subdir"),
        (b"/docs/nope/", 404, "missing subdir"),
    ]:
        rs = get(path)
        check("subdir: %s (%s -> %d)" % (name, path.decode(), want), status(rs) == want,
              "got %r" % (status(rs),))
    rs = get(b"/docs/")
    body = rs[0]["body"] if rs else b""
    check("subdir: index.htm is not used as an index (listing instead)",
          status(rs) == 200 and b"docs htm only" not in body and b'href="2026/"' in body and
          b'href="index.htm"' in body and hdr(rs, "content-type") == "text/html; charset=utf-8")
    rs = get(b"/docs/2026/q4/")
    check("subdir: index.html wins over listing", b".draft" not in rs[0]["body"])


def options_tests(args, opts, www, good):
    s = Server(args, opts, www, os.path.join(good, "cert.pem"), os.path.join(good, "key.pem"), ["-d"])
    try:
        check("options: server with -d starts", s.wait_ready())
        c = Client(args.openssl, os.path.join(good, "ca.pem"), s.port)
        g = lambda p: status(c.http(b"GET " + p + b" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
        check("options: -d serves dotfiles", g(b"/.secret") == 200)
        check("options: -d still rejects ..", g(b"/../outside.txt") == 400)
        check("options: no -l -> directory without index is 403", g(b"/sub/") == 403)
        check("options: no -l -> nested dir with index.html still 200", g(b"/docs/2026/q4/") == 200)
        check("options: no -l -> nested file still 200", g(b"/docs/2026/q4/report.pdf") == 200)
        check("options: -d serves dotfile in subdir", g(b"/docs/2026/q4/.draft.pdf") == 200)
    finally:
        s.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--openssl", required=True)
    ap.add_argument("--quick", action="store_true", help="skip the ~60 s timeout tests")
    args = ap.parse_args()
    args.server = os.path.abspath(args.server)

    class O:
        pass
    opts = O()
    opts.tmp = tempfile.mkdtemp(prefix="pqhttpd-test-")
    srv = None
    try:
        good, bad = make_pkis(opts, args.openssl)
        www = make_tree(opts)
        srv = Server(args, opts, www, os.path.join(good, "cert.pem"), os.path.join(good, "key.pem"), ["-l"])
        if not srv.wait_ready():
            print(srv.logtext())
            sys.exit("server did not start")
        c = Client(args.openssl, os.path.join(good, "ca.pem"), srv.port)
        tls_tests(c)
        http_tests(c, www, srv)
        if not args.quick:
            slow_tests(c)
        startup_tests(args, opts, www, good, bad)
        options_tests(args, opts, www, good)
        time.sleep(0.5)
        log = srv.logtext()
        check("server: no connection process crashed", "died from signal" not in log,
              [l for l in log.splitlines() if "died" in l][:3])
        check("server: still running", srv.proc.poll() is None)
    finally:
        if srv:
            srv.stop()
        shutil.rmtree(opts.tmp, ignore_errors=True)

    failed = [n for n, ok in results if not ok]
    print("\n%d passed, %d failed" % (len(results) - len(failed), len(failed)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
