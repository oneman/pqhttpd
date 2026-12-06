#!/usr/bin/env python3
"""End-to-end tests for pqproxy against the real pqhttpd, pqget and openssl.

    python3 pqproxy/tests/run_proxy_tests.py --client ./pqget --server ./pqhttpd \
        --openssl /opt/openssl-3.5/bin/openssl [--chromium PATH] [--voice-dir DIR]

Decryption checks need an OpenSSL built with enable-sslkeylog (so pqget and
pqhttpd honour SSLKEYLOGFILE); without it they are skipped and reported.
The browser and video checks need Playwright and ffmpeg; they are skipped,
and reported, when those are missing.
"""

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROXY_DIR = os.path.dirname(HERE)
ROOT = os.path.dirname(PROXY_DIR)
PROXY = os.path.join(PROXY_DIR, "pqproxy.py")
VIDEO = os.path.join(PROXY_DIR, "pqvideo.py")

results = []
skipped = []
A = None
TMP = None


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS  " if cond else "FAIL  ") + name + ("" if cond or not detail else "  -- " + str(detail)[:600]))
    sys.stdout.flush()


def skip(name, why):
    skipped.append((name, why))
    print("SKIP  %s  -- %s" % (name, why))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


class Server:
    def __init__(self, root, env=None):
        self.port = free_port()
        cmd = [A.server, "-c", os.path.join(TMP, "pki", "cert.pem"), "-k", os.path.join(TMP, "pki", "key.pem"),
               "-p", str(self.port), "-b", "127.0.0.1"]
        if os.geteuid() == 0:
            cmd += ["-u", "nobody"]
        self.log = open(os.path.join(TMP, "server-%d.log" % self.port), "w")
        self.p = subprocess.Popen(cmd, cwd=root, stderr=self.log, env=env)
        if not wait_port(self.port):
            raise RuntimeError("pqhttpd didn't start")

    def stop(self):
        self.p.terminate()
        self.p.wait(10)
        self.log.close()


class Proxy:
    def __init__(self, upstream_port, keylog=None, extra=(), ui=True, hold=1.5):
        self.port = free_port()
        self.ui_port = free_port() if ui else None
        self.trace = os.path.join(TMP, "trace-%d.jsonl" % self.port)
        cmd = [sys.executable, PROXY, "-l", "127.0.0.1:%d" % self.port,
               "-u", "127.0.0.1:%d" % upstream_port, "--trace", self.trace, "--hold", str(hold)]
        cmd += ["--ui", "127.0.0.1:%d" % self.ui_port] if ui else ["--no-ui"]
        if keylog:
            cmd += ["--keylog", keylog]
        cmd += list(extra)
        self.errlog = os.path.join(TMP, "proxy-%d.log" % self.port)
        self.err = open(self.errlog, "w")
        self.p = subprocess.Popen(cmd, stderr=self.err)
        # don't probe the relay port: a probe would itself be a (junk) connection
        want = "to watch" if ui else "relaying"
        end = time.time() + 10
        while want not in open(self.errlog).read() and time.time() < end and self.p.poll() is None:
            time.sleep(0.05)
        if want not in open(self.errlog).read():
            self.p.kill()
            raise RuntimeError("pqproxy didn't start: " + open(self.errlog).read())

    def events(self, settle=None, until=None, timeout=15):
        """Read the trace.  Waits until `until(events)` is true (or timeout)."""
        if settle:
            time.sleep(settle)
        end = time.time() + timeout
        while True:
            evs = []
            if os.path.exists(self.trace):
                with open(self.trace) as f:
                    for line in f:
                        if line.endswith("\n"):
                            evs.append(json.loads(line))
            if until is None or until(evs) or time.time() > end:
                return evs
            time.sleep(0.1)

    def stop(self):
        self.p.send_signal(signal.SIGTERM)
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()
        self.err.close()
        return self.p.returncode


def closed(n=1):
    return lambda evs: sum(1 for e in evs if e["type"] == "conn_close") >= n


def records(evs, conn=None):
    """Record events with coalescing updates applied."""
    out, by = [], {}
    for e in evs:
        if e["type"] == "record" and (conn is None or e["conn"] == conn):
            out.append(dict(e))
            by[e["id"]] = out[-1]
        elif e["type"] == "update" and e["id"] in by:
            by[e["id"]].update(count=e["count"], bytes=e["bytes"])
    return out


def pqget(*args, env=None, timeout=60):
    r = subprocess.run([A.client, "-C", os.path.join(TMP, "pki", "ca.pem")] + list(args),
                       capture_output=True, timeout=timeout, env=env)
    return r.returncode, r.stdout, r.stderr.decode(errors="replace")


def titles(recs):
    return [r["title"] for r in recs]


# ----------------------------------------------------------------------------

HANDSHAKE_INFERRED = ["ClientHello", "ServerHello", "ChangeCipherSpec",
                      "Encrypted handshake (server)", "Encrypted handshake (server)",
                      "Encrypted handshake (server)", "Encrypted handshake (server)",
                      "ChangeCipherSpec", "Encrypted handshake (client)"]
HANDSHAKE_DECRYPTED = ["ClientHello", "ServerHello", "ChangeCipherSpec", "EncryptedExtensions",
                       "Certificate", "CertificateVerify", "Finished", "ChangeCipherSpec", "Finished"]


def test_relay_without_keys(srv):
    px = Proxy(srv.port)
    try:
        rc, out, err = pqget("https://localhost:%d/hello.txt" % px.port)
        check("no keylog: pqget through the proxy succeeds", rc == 0, err)
        check("no keylog: body is byte-identical", out == open(os.path.join(TMP, "www", "hello.txt"), "rb").read())
        evs = px.events(until=closed())
        recs = records(evs)
        t = titles(recs)
        check("no keylog: handshake sequence explained in order", t[:9] == HANDSHAKE_INFERRED, t)
        check("no keylog: then request, response, two close records",
              t[9:] == ["Encrypted application data"] * 4, t[9:])
        ch = recs[0]
        check("ClientHello from pqget passes every CNSA 2.0 check",
              len(ch["checks"]) == 5 and all(c["ok"] for c in ch["checks"]), ch["checks"])
        info = ch["messages"][0]["info"]
        check("ClientHello: one ML-KEM-1024 key share of 1568 bytes", info["shares"] == [[0x0202, 1568]], info["shares"])
        check("ClientHello: only TLS_AES_256_GCM_SHA384, ML-KEM-1024, ML-DSA-87",
              info["suites"] == [0x1302] and info["groups"] == [0x0202] and info["sigalgs"] == [0x0906], info)
        check("ClientHello: SNI localhost and ALPN http/1.1", info["sni"] == "localhost" and info["alpn"] == ["http/1.1"])
        sh = recs[1]["messages"][0]["info"]
        check("ServerHello: ML-KEM-1024 ciphertext of 1568 bytes, TLS 1.3, AES-256-GCM",
              sh["group"] == 0x0202 and sh["share_len"] == 1568 and sh["version"] == 0x0304 and sh["suite"] == 0x1302, sh)
        check("encrypted records are marked inferred", all(r["inferred"] for r in recs if r["encrypted"]))
        check("client Finished is 69 bytes (48-byte HMAC-SHA-384)", recs[8]["length"] == 69, recs[8]["length"])
        close = [e for e in evs if e["type"] == "conn_close"][0]
        up = sum(r["bytes"] for r in recs if r["dir"] == "c2s")
        down = sum(r["bytes"] for r in recs if r["dir"] == "s2c")
        check("every byte is accounted for by a record (both directions)",
              (up, down) == (close["c2s_bytes"], close["s2c_bytes"]), (up, down, close))
        check("connection close event says who closed", close["closed_by"] in ("client", "server"), close)
        order = [e["type"] for e in evs]
        check("events are ordered open, records, close",
              order[0] == "conn_open" and order[-1] == "conn_close" and "conn_open" not in order[1:])
        stderr = open(px.errlog).read()
        check("console prints one line per record", stderr.count("#1 C") == len(recs), stderr[-800:])
    finally:
        px.stop()


def test_keylog(srv, label, client_env, server_env_srv=None):
    kl = os.path.join(TMP, "keys-%s.txt" % label)
    px = Proxy(srv.port, keylog=kl)
    try:
        env = dict(os.environ)
        if client_env:
            env["SSLKEYLOGFILE"] = kl
        rc, out, err = pqget("https://localhost:%d/hello.txt" % px.port, "https://localhost:%d/sub/" % px.port,
                             env=env)
        check("keylog (%s): pqget succeeds" % label, rc == 0, err)
        evs = px.events(until=closed())
        recs = records(evs)
        t = titles(recs)
        check("keylog (%s): every handshake message decrypted and named" % label, t[:9] == HANDSHAKE_DECRYPTED, t)
        check("keylog (%s): both requests and responses decrypted" % label, t[9:13] == [
            "HTTP request: GET /hello.txt HTTP/1.1", "HTTP response: HTTP/1.1 200 OK",
            "HTTP request: GET /sub/ HTTP/1.1", "HTTP response: HTTP/1.1 200 OK"], t[9:])
        check("keylog (%s): close_notify both ways" % label, t[13:] == ["Alert: close_notify"] * 2, t[13:])
        check("keylog (%s): no decryption errors, nothing inferred" % label,
              not any(r.get("decrypt_error") or r["inferred"] for r in recs))
        cert = recs[4]["messages"][0]["info"]["certs"]
        c0 = cert[0] if cert else {}
        check("Certificate: leaf is ML-DSA-87 key (2592 B) signed with ML-DSA-87 (4627 B)",
              c0.get("key_alg") == "ML-DSA-87" and c0.get("sig_alg") == "ML-DSA-87"
              and c0.get("key_bytes") == 2592 and c0.get("sig_bytes") == 4627, c0)
        check("Certificate: subject localhost, issuer is the test CA, SAN includes localhost",
              c0.get("subject") == "localhost" and "localhost" in c0.get("san", []) and not c0.get("self_signed"), c0)
        der = open(os.path.join(TMP, "pki", "cert.der"), "rb").read()
        check("Certificate: SHA-256 matches cert.pem", c0.get("sha256") == hashlib.sha256(der).hexdigest())
        cv = recs[5]["messages"][0]["info"]
        check("CertificateVerify: ML-DSA-87, 4627-byte signature", cv == {"sigalg": 0x0906, "sig_len": 4627}, cv)
        check("server and client Finished are 48 bytes",
              recs[6]["messages"][0]["info"]["verify_len"] == 48 == recs[8]["messages"][0]["info"]["verify_len"])
        ee = recs[3]["messages"][0]["info"]
        check("EncryptedExtensions: ALPN http/1.1", ee.get("alpn") == "http/1.1", ee)
        check("decrypted HTTP head shows the request headers",
              "Host: localhost:%d" % px.port in recs[9].get("http_head", ""), recs[9].get("http_head"))
        check("inner lengths are consistent (ciphertext = plaintext + type + padding + 16-byte tag)",
              all(r["length"] - r["inner_length"] >= 17 for r in recs if r.get("decrypted")))
    finally:
        px.stop()


def test_big_transfer(srv):
    kl = os.path.join(TMP, "keys-big.txt")
    px = Proxy(srv.port, keylog=kl)
    try:
        out = os.path.join(TMP, "big.out")
        env = dict(os.environ, SSLKEYLOGFILE=kl)
        t0 = time.time()
        rc, _, err = pqget("-o", out, "https://localhost:%d/big.bin" % px.port, env=env, timeout=120)
        dt = time.time() - t0
        src = os.path.join(TMP, "www", "big.bin")
        check("16 MB through the proxy: pqget succeeds", rc == 0, err)
        check("16 MB through the proxy: SHA-256 identical",
              rc == 0 and hashlib.sha256(open(out, "rb").read()).digest() == hashlib.sha256(open(src, "rb").read()).digest())
        evs = px.events(until=closed())
        recs = records(evs)
        resp = [r for r in recs if r["title"].startswith("HTTP response")]
        check("16 MB: body records are coalesced into the response step",
              len(resp) == 1 and resp[0]["count"] >= 1024, [(r["title"], r.get("count")) for r in recs])
        close = [e for e in evs if e["type"] == "conn_close"][0]
        check("16 MB: byte counts add up", sum(r["bytes"] for r in recs if r["dir"] == "s2c") == close["s2c_bytes"])
        check("16 MB: trace stays small (coalesced records)",
              len([e for e in evs if e["type"] == "record"]) < 30, len(evs))
        print("      (16 MB with decryption in %.1f s)" % dt)
    finally:
        px.stop()


def test_concurrency(srv):
    px = Proxy(srv.port)
    try:
        def one(i):
            return pqget("https://localhost:%d/hello.txt" % px.port)
        with concurrent.futures.ThreadPoolExecutor(20) as ex:
            res = list(ex.map(one, range(30)))
        check("30 parallel clients through the proxy all succeed", all(r[0] == 0 for r in res),
              [r[2] for r in res if r[0]][:2])
        evs = px.events(until=closed(30))
        n_open = sum(1 for e in evs if e["type"] == "conn_open")
        n_close = sum(1 for e in evs if e["type"] == "conn_close")
        check("30 parallel: 30 opens and 30 closes", n_open == 30 and n_close == 30, (n_open, n_close))
        ok = True
        for c in range(1, 31):
            t = titles(records(evs, c))
            if t[:9] != HANDSHAKE_INFERRED:
                ok = False
                print("      conn", c, t)
                break
        check("30 parallel: each connection's records stay in order", ok)
        conn_ids = [e["conn"] for e in evs if e["type"] == "conn_close"]
        last_rec = {}
        for i, e in enumerate(evs):
            if e["type"] in ("record", "update"):
                last_rec[e["conn"]] = i
        close_after = all(i > last_rec.get(e["conn"], -1) for i, e in enumerate(evs) if e["type"] == "conn_close")
        check("30 parallel: close comes after every record of its connection", close_after and len(set(conn_ids)) == 30)
    finally:
        px.stop()


def s_client(port, *extra, data=b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"):
    cmd = [A.openssl, "s_client", "-connect", "127.0.0.1:%d" % port, "-servername", "localhost",
           "-CAfile", os.path.join(TMP, "pki", "ca.pem"), "-ign_eof", "-quiet"] + list(extra)
    r = subprocess.run(cmd, input=data, capture_output=True, timeout=30)
    return r.returncode, r.stdout, r.stderr.decode(errors="replace")


def test_s_client(srv):
    px = Proxy(srv.port)
    try:
        # hybrid first, ML-KEM-1024 second: pqhttpd must answer with HelloRetryRequest
        rc, out, err = s_client(px.port, "-groups", "X25519MLKEM768:MLKEM1024", "-tls1_3")
        check("s_client hybrid-first: the request still succeeds through the proxy", b"200 OK" in out, err)
        evs = px.events(until=closed())
        t = titles(records(evs))
        # s_client sends middlebox-compatibility CCS records around the retry
        core = [x for x in t if x != "ChangeCipherSpec"]
        check("HelloRetryRequest is recognised, then the second ClientHello and ServerHello",
              core[:4] == ["ClientHello", "HelloRetryRequest", "ClientHello", "ServerHello"], t)
        recs = records(evs)
        first = recs[0]
        bad = {c["label"] for c in first["checks"] if not c["ok"]}
        check("first ClientHello flagged: not ML-KEM-1024 only, hybrid key share",
              {"ML-KEM-1024 only", "ML-KEM-1024 key share"} <= bad, bad)
        hrr = recs[1]["messages"][0]["info"]
        check("HelloRetryRequest asks for ML-KEM-1024", hrr["hrr"] and hrr["group"] == 0x0202, hrr)
        sh = [r for r in recs if r["title"] == "ServerHello"]
        check("after the retry, ServerHello carries an ML-KEM-1024 ciphertext",
              len(sh) == 1 and sh[0]["messages"][0]["info"]["share_len"] == 1568)

        # classical only: the server refuses with a clear-text alert
        rc, out, err = s_client(px.port, "-groups", "X25519", "-tls1_3")
        check("s_client X25519-only is refused", rc != 0 and b"200 OK" not in out)
        evs = px.events(until=closed(2))
        recs = records(evs, 2)
        t = titles(recs)
        check("X25519-only: proxy shows the ClientHello failing CNSA checks and the server's alert",
              t and t[0] == "ClientHello" and "Alert: handshake_failure" in t
              and not all(c["ok"] for c in recs[0]["checks"]), t)
        al = [r for r in recs if r["kind"] == "alert"]
        check("the alert is explained as clear text, fatal", al and not al[0]["encrypted"]
              and ["Level", "fatal"] in al[0]["fields"], al)

        # TLS 1.2 only
        rc, out, err = s_client(px.port, "-tls1_2")
        evs = px.events(until=closed(3))
        recs = records(evs, 3)
        check("TLS 1.2-only client: flagged and refused with protocol_version",
              recs and not recs[0]["checks"][0]["ok"] and "Alert: protocol_version" in titles(recs), titles(recs))
    finally:
        px.stop()


def test_server_side_keylog(srv_root):
    kl = os.path.join(TMP, "keys-server.txt")
    open(kl, "w").close()
    os.chmod(kl, 0o666)          # pqhttpd may run as nobody
    env = dict(os.environ, SSLKEYLOGFILE=kl)
    srv = Server(srv_root, env=env)
    px = Proxy(srv.port, keylog=kl)
    try:
        rc, _, err = pqget("https://localhost:%d/hello.txt" % px.port)
        evs = px.events(until=closed())
        t = titles(records(evs))
        check("key log written by pqhttpd (server side) also decrypts everything",
              rc == 0 and t[:9] == HANDSHAKE_DECRYPTED and t[9] == "HTTP request: GET /hello.txt HTTP/1.1", t)
    finally:
        px.stop()
        srv.stop()


def test_wrong_keylog(srv):
    kl = os.path.join(TMP, "keys-wrong.txt")
    # valid format, right client random never appears: all held records time out
    with open(kl, "w") as f:
        f.write("SERVER_HANDSHAKE_TRAFFIC_SECRET %s %s\n" % ("00" * 32, "11" * 48))
    px = Proxy(srv.port, keylog=kl, hold=0.5)
    try:
        rc, _, err = pqget("https://localhost:%d/hello.txt" % px.port)
        check("unrelated key log: pqget still succeeds (proxy never blocks traffic)", rc == 0, err)
        evs = px.events(until=closed())
        t = titles(records(evs))
        check("unrelated key log: records explained by inference after the hold time", t[:9] == HANDSHAKE_INFERRED, t)
    finally:
        px.stop()


def test_upstream_down():
    dead = free_port()
    px = Proxy(dead)
    try:
        s = socket.create_connection(("127.0.0.1", px.port), timeout=5)
        s.settimeout(5)
        data = s.recv(100)
        s.close()
        check("server down: client connection is closed", data == b"")
        evs = px.events(until=closed())
        c = [e for e in evs if e["type"] == "conn_close"]
        check("server down: close event explains why", c and "can't connect" in (c[0]["error"] or ""), c)
    finally:
        px.stop()


def test_not_tls(srv):
    px = Proxy(srv.port)
    try:
        s = socket.create_connection(("127.0.0.1", px.port), timeout=10)
        s.settimeout(10)
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        try:
            while s.recv(4096):
                pass
        except OSError:
            pass
        s.close()
        evs = px.events(until=closed())
        t = titles(records(evs))
        check("plain HTTP to the proxy: explained as 'Not TLS', relay keeps working",
              t and t[0] == "Not TLS", t)
        rc, _, _ = pqget("https://localhost:%d/hello.txt" % px.port)
        check("proxy still serves TLS clients after junk", rc == 0)
    finally:
        px.stop()


def test_half_close_and_abort(srv):
    px = Proxy(srv.port)
    try:
        # client sends the start of a ClientHello record and resets
        s = socket.create_connection(("127.0.0.1", px.port), timeout=5)
        s.sendall(b"\x16\x03\x01\x06\xc4" + b"\x01" * 100)
        time.sleep(0.2)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
        s.close()
        evs = px.events(until=closed())
        t = titles(records(evs))
        check("truncated record at close is reported as incomplete", "Incomplete record" in t, t)
        rc, _, _ = pqget("https://localhost:%d/hello.txt" % px.port)
        check("proxy still works after an aborted connection", rc == 0)
    finally:
        px.stop()


def test_ui_server(srv):
    px = Proxy(srv.port)
    try:
        pqget("https://localhost:%d/hello.txt" % px.port)
        px.events(until=closed())

        def get(path, host=None, method="GET"):
            c = http.client.HTTPConnection("127.0.0.1", px.ui_port, timeout=5)
            c.putrequest(method, path, skip_host=True)
            c.putheader("Host", host or "127.0.0.1:%d" % px.ui_port)
            c.endheaders()
            r = c.getresponse()
            body = r.read() if path != "/events" else r.read(4000)
            return r.status, dict(r.getheaders()), body

        st, h, body = get("/")
        check("UI: / serves the page with a CSP", st == 200 and b"app.js" in body
              and "default-src 'self'" in h.get("Content-Security-Policy", ""), h)
        st, h, body = get("/app.js")
        check("UI: app.js served as JavaScript", st == 200 and h["Content-Type"].startswith("text/javascript"))
        st, _, _ = get("/", host="evil.example:%d" % px.ui_port)
        check("UI: foreign Host header refused (DNS rebinding)", st == 403)
        st, _, _ = get("/", host="localhost:%d" % px.ui_port)
        check("UI: localhost Host accepted", st == 200)
        st, _, _ = get("/../pqproxy.py")
        check("UI: no file access outside the UI files", st == 404)
        st, _, _ = get("/", method="POST")
        check("UI: POST refused", st == 405)
        st, h, body = get("/trace.jsonl")
        lines = [json.loads(x) for x in body.decode().splitlines()]
        check("UI: /trace.jsonl has the session", st == 200 and lines[0]["type"] == "conn_open"
              and any(e.get("title") == "ClientHello" for e in lines))
        s = socket.create_connection(("127.0.0.1", px.ui_port), timeout=5)
        s.sendall(b"GET /events HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % px.ui_port)
        buf = b""
        end = time.time() + 5
        while b"event: live" not in buf and time.time() < end:
            buf += s.recv(65536)
        s.close()
        check("UI: /events streams hello, the history, then 'live'",
              b"event: hello" in buf and b"ClientHello" in buf and b"event: live" in buf)
    finally:
        px.stop()


def test_browser(srv):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        skip("browser UI renders the live session", "playwright not installed")
        return
    kl = os.path.join(TMP, "keys-ui.txt")
    px = Proxy(srv.port, keylog=kl)
    try:
        with sync_playwright() as p:
            b = p.chromium.launch(**({"executable_path": A.chromium} if A.chromium else {}))
            pg = b.new_page(viewport={"width": 1500, "height": 900})
            errs = []
            pg.on("pageerror", lambda e: errs.append(str(e)))
            pg.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
            pg.goto("http://127.0.0.1:%d/" % px.ui_port)
            pg.wait_for_function("document.getElementById('status').textContent === 'live'")
            pqget("https://localhost:%d/hello.txt" % px.port, env=dict(os.environ, SSLKEYLOGFILE=kl))
            n = len(px.events(until=closed()))
            n_steps = len([e for e in px.events() if e["type"] != "update"])
            pg.wait_for_function("PQ.state().steps === %d" % n_steps, timeout=10000)
            check("browser: all events arrive live", pg.evaluate("PQ.state().steps") == n_steps, n)
            pg.keyboard.press("Home")
            for _ in range(5):
                pg.keyboard.press("ArrowRight")
            pg.wait_for_timeout(2500)
            title = pg.inner_text(".card-title")
            check("browser: stepping to record 5 shows the decrypted Certificate card",
                  title == "Certificate", title)
            card = pg.inner_text("#card")
            check("browser: Certificate card shows ML-DSA-87 sizes and a passing checklist",
                  "2,592 B" in card and "4,627 B" in card and "Leaf is ML-DSA-87" in card, card[:400])
            pg.screenshot(path=os.path.join(TMP, "ui.png"))
            check("browser: no page errors", not errs, errs)
            b.close()
    finally:
        px.stop()


def test_ui_escapes_hostile_text():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        skip("UI escapes hostile text", "playwright not installed")
        return
    trace = os.path.join(TMP, "evil.jsonl")
    evil = '<img src=x onerror="window.PWNED=1">'
    evs = [{"type": "conn_open", "conn": 1, "t": 1, "client": evil, "server": evil, "keylog": False},
           {"type": "record", "id": "1.1", "conn": 1, "t": 2, "dir": "s2c", "kind": "handshake",
            "title": evil, "length": 10, "wire": 15, "count": 1, "bytes": 15, "encrypted": False,
            "decrypted": False, "inferred": False, "fields": [[evil, evil]], "explain": [evil],
            "checks": [{"ok": False, "label": evil, "detail": evil}],
            "bars": [{"label": evil, "bytes": 10, "kind": "dim"}], "messages": [], "http_head": evil}]
    with open(trace, "w") as f:
        for e in evs:
            f.write(json.dumps(e) + "\n")
    port = free_port()
    p = subprocess.Popen([sys.executable, PROXY, "--replay", trace, "--ui", "127.0.0.1:%d" % port],
                         stderr=subprocess.DEVNULL)
    try:
        wait_port(port)
        with sync_playwright() as pw:
            b = pw.chromium.launch(**({"executable_path": A.chromium} if A.chromium else {}))
            pg = b.new_page()
            pg.goto("http://127.0.0.1:%d/" % port)
            pg.wait_for_function("PQ.state().steps === 2")
            pg.keyboard.press("End")
            pg.wait_for_timeout(2500)
            check("replay mode serves a saved trace", pg.evaluate("PQ.state().steps") == 2)
            check("UI: hostile titles/fields are shown as text, never run",
                  pg.evaluate("window.PWNED === undefined") and pg.locator("#card img").count() == 0
                  and evil in pg.inner_text("#card"))
            b.close()
    finally:
        p.terminate()
        p.wait(5)


def test_video():
    # use a decrypted trace from earlier
    traces = sorted((os.path.join(TMP, f) for f in os.listdir(TMP) if f.startswith("trace-")),
                    key=os.path.getmtime)
    trace = None
    for t in traces:
        with open(t) as f:
            txt = f.read()
        if '"CertificateVerify"' in txt and '"decrypted":true' in txt:
            trace = t
            break
    if trace is None:
        skip("pqvideo", "no decrypted trace (needs enable-sslkeylog OpenSSL)")
        return
    r = subprocess.run([sys.executable, VIDEO, trace, "--script-only"], capture_output=True, text=True)
    s = r.stdout
    check("pqvideo --script-only narrates the real numbers",
          r.returncode == 0 and "1,568-byte ML-KEM-1024 public key" in s and "4,627" in s
          and "Code's on GitHub" in s, r.stderr[-300:] + s[:300])
    try:
        import playwright  # noqa: F401
    except ImportError:
        skip("pqvideo renders an mp4", "playwright not installed")
        return
    if not shutil.which("ffmpeg"):
        skip("pqvideo renders an mp4", "ffmpeg not installed")
        return
    out = os.path.join(TMP, "v.mp4")
    cmd = [sys.executable, VIDEO, trace, "-o", out, "--max-seconds", "12", "--jobs", "2"]
    if A.chromium:
        cmd += ["--chromium", A.chromium]
    if A.voice_dir:
        cmd += ["--voice-dir", A.voice_dir]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    check("pqvideo renders an mp4", r.returncode == 0 and os.path.exists(out), r.stderr[-500:])
    if r.returncode == 0:
        pr = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "stream=codec_name,width,height",
                             "-show_entries", "format=duration", "-of", "json", out],
                            capture_output=True, text=True)
        j = json.loads(pr.stdout)
        v = [s for s in j["streams"] if s["codec_name"] == "h264"]
        check("pqvideo: 1920x1080 H.264, 12 s", v and v[0]["width"] == 1920 and v[0]["height"] == 1080
              and abs(float(j["format"]["duration"]) - 12) < 0.2, j)
        check("pqvideo: writes captions (.srt)", os.path.getsize(out[:-4] + ".srt") > 0)


# ----------------------------------------------------------------------------

def setup():
    global TMP
    TMP = tempfile.mkdtemp(prefix="pqproxy-test-")
    os.chmod(TMP, 0o755)
    pki = os.path.join(TMP, "pki")
    os.mkdir(pki)
    subprocess.run([os.path.join(ROOT, "mkcert.sh"), "localhost"], cwd=pki,
                   env=dict(os.environ, OPENSSL=A.openssl), check=True, capture_output=True)
    subprocess.run([A.openssl, "x509", "-in", "cert.pem", "-outform", "DER", "-out", "cert.der"],
                   cwd=pki, check=True)
    www = os.path.join(TMP, "www")
    os.makedirs(os.path.join(www, "sub"))
    with open(os.path.join(www, "hello.txt"), "w") as f:
        f.write("hello, post-quantum world\n")
    with open(os.path.join(www, "sub", "index.html"), "w") as f:
        f.write("<p>sub</p>\n")
    with open(os.path.join(www, "big.bin"), "wb") as f:
        f.write(os.urandom(16 * 1024 * 1024))
    for dp, dn, fn in os.walk(TMP):
        os.chmod(dp, 0o755)
        for x in fn:
            os.chmod(os.path.join(dp, x), 0o644)
    return www


def keylog_supported():
    """Does this OpenSSL honour SSLKEYLOGFILE (enable-sslkeylog)?"""
    srv = Server(os.path.join(TMP, "www"))
    try:
        kl = os.path.join(TMP, "probe-keys.txt")
        pqget("https://localhost:%d/hello.txt" % srv.port, env=dict(os.environ, SSLKEYLOGFILE=kl))
        return os.path.exists(kl) and "CLIENT_TRAFFIC_SECRET_0" in open(kl).read()
    finally:
        srv.stop()


def main():
    global A
    ap = argparse.ArgumentParser()
    ap.add_argument("--client", required=True)
    ap.add_argument("--server", required=True)
    ap.add_argument("--openssl", required=True)
    ap.add_argument("--chromium", default=os.environ.get("PQVIDEO_CHROMIUM"))
    ap.add_argument("--voice-dir", default=os.environ.get("KOKORO_DIR"))
    ap.add_argument("--keep", action="store_true", help="keep the temp dir")
    A = ap.parse_args()
    A.client, A.server = os.path.abspath(A.client), os.path.abspath(A.server)
    www = setup()
    try:
        srv = Server(www)
        try:
            test_relay_without_keys(srv)
            if keylog_supported():
                test_keylog(srv, "client", client_env=True)
                test_big_transfer(srv)
                test_server_side_keylog(www)
            else:
                skip("decryption checks", "this OpenSSL ignores SSLKEYLOGFILE (build it with enable-sslkeylog)")
            test_wrong_keylog(srv)
            test_concurrency(srv)
            test_s_client(srv)
            test_upstream_down()
            test_not_tls(srv)
            test_half_close_and_abort(srv)
            test_ui_server(srv)
            test_browser(srv)
            test_ui_escapes_hostile_text()
            test_video()
        finally:
            srv.stop()
    finally:
        if A.keep:
            print("kept", TMP)
        else:
            shutil.rmtree(TMP, ignore_errors=True)
    failed = [n for n, ok in results if not ok]
    print("\n%d passed, %d failed, %d skipped" % (len(results) - len(failed), len(failed), len(skipped)))
    for n, why in skipped:
        print("  skipped: %s (%s)" % (n, why))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
