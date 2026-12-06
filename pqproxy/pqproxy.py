#!/usr/bin/env python3
"""pqproxy: a TCP relay that explains every TLS record between a client and
pqhttpd, live, as an animated diagram in your browser.

    pqproxy.py -l 9443 -u 127.0.0.1:8443            # relay :9443 -> pqhttpd
    pqget -C ca.pem https://localhost:9443/         # use the proxy's port
    open http://127.0.0.1:8080/                     # watch

It is a plain TCP relay: TLS stays end to end between the client and the
server, and the proxy can't read or change it.  It reads the clear-text record
headers and the clear-text ClientHello/ServerHello, and explains encrypted
records from their position and size.  With --keylog FILE (an SSLKEYLOGFILE
written by the client or the server) it decrypts them too, read-only.

Standard library only, except --keylog, which needs the `cryptography` package.
"""

import argparse
import asyncio
import json
import os
import signal
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import tlsparse  # noqa: E402

UI_DIR = os.path.join(HERE, "ui")
MAX_HISTORY = 100_000
CHUNK = 65536


def parse_hostport(s, default_host="127.0.0.1"):
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = rest.lstrip(":")
    elif s.count(":") == 1:
        host, port = s.split(":")
    elif s.isdigit():
        host, port = default_host, s
    else:
        raise argparse.ArgumentTypeError("expected HOST:PORT, got %r" % s)
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError("bad port in %r" % s)
    return host or default_host, int(port)


# ----------------------------------------------------------------------------
# Event hub: history, live subscribers, trace file, console
# ----------------------------------------------------------------------------

class Hub:
    def __init__(self, trace_path=None, quiet=False, color=None):
        self.history = []
        self.subs = set()
        self.trace = open(trace_path, "a", buffering=1, encoding="utf-8") if trace_path else None
        self.quiet = quiet
        self.color = sys.stderr.isatty() if color is None else color
        self.last = {}           # conn id -> last record event (for coalescing)
        self.counter = {}        # conn id -> record event counter
        self.dropped = 0

    def publish(self, ev):
        if len(self.history) >= MAX_HISTORY:
            self.dropped += 1
            if ev["type"] == "update":
                return
        else:
            self.history.append(ev)
        line = json.dumps(ev, separators=(",", ":"))
        if self.trace:
            self.trace.write(line + "\n")
        for q in list(self.subs):
            if q.qsize() > 20000:          # a stuck browser tab: drop it
                self.subs.discard(q)
                q.put_nowait(None)
            else:
                q.put_nowait(line)
        if not self.quiet:
            self.console(ev)

    def c(self, code, s):
        return "\x1b[%sm%s\x1b[0m" % (code, s) if self.color else s

    def console(self, ev):
        t = ev["type"]
        if t == "conn_open":
            msg = "#%d open   %s -> %s" % (ev["conn"], ev["client"], ev["server"])
            print(self.c("1;36", msg), file=sys.stderr)
        elif t == "conn_close":
            msg = "#%d close  by %s; %s client->server, %s server->client%s" % (
                ev["conn"], ev["closed_by"], tlsparse.fmt_bytes(ev["c2s_bytes"]),
                tlsparse.fmt_bytes(ev["s2c_bytes"]), ("; " + ev["error"]) if ev.get("error") else "")
            print(self.c("1;36", msg), file=sys.stderr)
        elif t == "record":
            arrow = "C -> S" if ev["dir"] == "c2s" else "C <- S"
            tag = "decrypted" if ev.get("decrypted") else ("encrypted" if ev.get("encrypted") else "clear")
            col = {"handshake": "36", "appdata": "32", "alert": "31", "close": "33",
                   "ccs": "2", "notice": "35"}.get(ev["kind"], "0")
            bad = [c["label"] for c in ev.get("checks", []) if not c["ok"]]
            msg = "#%d %s  %-9s %8s  %s%s" % (ev["conn"], arrow, tag, tlsparse.fmt_bytes(ev["wire"]),
                                             ev["title"], ("   NOT CNSA: " + ", ".join(bad)) if bad else "")
            print(self.c(col, msg), file=sys.stderr)

    # records -> events
    def record(self, conn_id, rec):
        last = self.last.get(conn_id)
        if (last is not None and rec["kind"] == "appdata" and last["kind"] == "appdata"
                and last["dir"] == rec["dir"] and not rec.get("http_start")
                and last.get("decrypted") == rec.get("decrypted")):
            last["count"] += 1
            last["bytes"] += rec["wire"]
            last["t_last"] = rec["t"]
            self.publish({"type": "update", "id": last["id"], "conn": conn_id,
                          "count": last["count"], "bytes": last["bytes"], "t_last": rec["t"]})
            return
        n = self.counter.get(conn_id, 0) + 1
        self.counter[conn_id] = n
        ev = {"type": "record", "id": "%d.%d" % (conn_id, n), "conn": conn_id,
              "count": 1, "bytes": rec["wire"], "t_last": rec["t"]}
        for k in ("t", "dir", "kind", "title", "length", "wire", "encrypted", "inferred",
                  "fields", "explain", "checks", "bars", "compare", "seq", "ctype", "http_head",
                  "inner_type", "inner_length", "decrypt_error"):
            if k in rec:
                ev[k] = rec[k]
        ev["decrypted"] = bool(rec.get("decrypted"))
        ev["messages"] = [{"name": m["name"], "length": m["length"], "info": m.get("info", {})}
                          for m in rec.get("messages", [])]
        self.last[conn_id] = ev
        self.publish(ev)


# ----------------------------------------------------------------------------
# The relay
# ----------------------------------------------------------------------------

class Relay:
    def __init__(self, args, hub):
        self.args = args
        self.hub = hub
        self.next_id = 0
        self.active = {}           # conn id -> ConnState
        self.keylog = None
        if args.keylog:
            import tlsdecrypt
            if not tlsdecrypt.HAVE_AEAD:
                raise SystemExit("pqproxy: --keylog needs the Python 'cryptography' package "
                                 "(pip install cryptography)")
            self.keylog = tlsdecrypt.KeyLog(args.keylog)
            self.tlsdecrypt = tlsdecrypt
        self.sem = asyncio.Semaphore(args.max_conns)

    def new_parser(self, cid):
        dec = self.tlsdecrypt.Decryptor(self.keylog) if self.keylog else None
        return tlsparse.Connection(cid, dec)

    async def handle(self, creader, cwriter):
        if self.sem.locked():
            cwriter.close()
            return
        async with self.sem:
            self.next_id += 1
            cid = self.next_id
            st = ConnState(cid, self.new_parser(cid))
            self.active[cid] = st
            peer = cwriter.get_extra_info("peername")
            client = "%s:%d" % (peer[0], peer[1]) if peer else "?"
            up = "%s:%d" % (self.args.upstream[0], self.args.upstream[1])
            self.hub.publish({"type": "conn_open", "conn": cid, "t": time.time(),
                              "client": client, "server": up,
                              "keylog": bool(self.keylog)})
            try:
                sreader, swriter = await asyncio.wait_for(
                    asyncio.open_connection(*self.args.upstream), timeout=self.args.timeout)
            except (OSError, asyncio.TimeoutError) as e:
                st.error = "can't connect to the server at %s: %s" % (
                    up, e.strerror if isinstance(e, OSError) and e.strerror else type(e).__name__)
                st.closed_by = "proxy"
                cwriter.close()
                self.finish(st)
                return
            try:
                await asyncio.gather(self.pump(st, creader, swriter, "c2s"),
                                     self.pump(st, sreader, cwriter, "s2c"))
            finally:
                for w in (cwriter, swriter):
                    try:
                        w.close()
                    except Exception:
                        pass
                self.finish(st)

    async def pump(self, st, reader, writer, direction):
        try:
            while True:
                data = await reader.read(CHUNK)
                if not data:
                    break
                writer.write(data)               # forward first, explain second
                st.bytes[direction] += len(data)
                self.parse(st, direction, data)
                await writer.drain()
            if st.closed_by is None:
                st.closed_by = "client" if direction == "c2s" else "server"
            if writer.can_write_eof():
                writer.write_eof()               # pass the half-close on
        except (ConnectionError, OSError) as e:
            if st.closed_by is None:
                st.closed_by = "client" if direction == "c2s" else "server"
                st.error = "connection reset (%s)" % type(e).__name__
            writer.close()
        # wait for the other direction to end as well
        st.done[direction] = True

    def parse(self, st, direction, data):
        try:
            recs = st.parser.feed(direction, data, time.time())
        except Exception as e:                   # never let a parser bug break the relay
            st.parser = None
            self.hub.publish({"type": "record", "id": "%d.err" % st.id, "conn": st.id,
                              "t": time.time(), "dir": direction, "kind": "notice",
                              "title": "Parser error", "length": 0, "wire": 0, "count": 1,
                              "bytes": 0, "encrypted": False, "decrypted": False,
                              "inferred": False, "fields": [], "checks": [], "bars": [],
                              "messages": [],
                              "explain": ["Internal parser error (%s: %s). The bytes are still "
                                          "relayed unchanged." % (type(e).__name__, e)]})
            return
        for r in recs:
            self.hub.record(st.id, r)

    def flush(self, st, force=False):
        """Emit records waiting for keys if their time is up (or force)."""
        if st.parser is None:
            return
        held = st.parser.oldest_held()
        if held is not None and (force or time.time() - held >= self.args.hold):
            for r in st.parser.give_up():
                self.hub.record(st.id, r)
        else:
            for r in st.parser.drain():
                self.hub.record(st.id, r)

    def finish(self, st):
        st.ended = time.time()

    def close_event(self, st):
        if st.parser is not None:
            for d in ("c2s", "s2c"):
                left = len(st.parser.d[d].buf)
                if left and not st.parser.d[d].dead:
                    self.hub.record(st.id, {
                        "t": time.time(), "dir": d, "kind": "notice",
                        "title": "Incomplete record", "length": left, "wire": left,
                        "encrypted": False, "inferred": False, "fields": [], "checks": [],
                        "bars": [], "messages": [],
                        "explain": ["The connection closed in the middle of a record: %s of it "
                                    "arrived. A truncated TLS record can't be authenticated, so "
                                    "the receiver discards it." % tlsparse.fmt_bytes(left)]})
        self.hub.publish({"type": "conn_close", "conn": st.id, "t": st.ended,
                          "closed_by": st.closed_by or "?", "error": st.error,
                          "c2s_bytes": st.bytes["c2s"], "s2c_bytes": st.bytes["s2c"]})
        self.hub.last.pop(st.id, None)

    async def ticker(self):
        """Release held records (key log) and announce closed connections in order."""
        while True:
            await asyncio.sleep(0.1)
            for cid, st in list(self.active.items()):
                ended = st.ended is not None
                # after close, the key log has hold seconds to catch up, then we give up
                self.flush(st, force=ended and time.time() - st.ended >= self.args.hold)
                if ended and (st.parser is None or st.parser.oldest_held() is None):
                    self.close_event(st)
                    del self.active[cid]


class ConnState:
    def __init__(self, cid, parser):
        self.id = cid
        self.parser = parser
        self.bytes = {"c2s": 0, "s2c": 0}
        self.done = {"c2s": False, "s2c": False}
        self.closed_by = None
        self.error = None
        self.ended = None


# ----------------------------------------------------------------------------
# Web UI server (localhost only by default): static files + Server-Sent Events
# ----------------------------------------------------------------------------

STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/favicon.svg": ("favicon.svg", "image/svg+xml")}


class UIServer:
    def __init__(self, hub, bind, info):
        self.hub = hub
        self.bind = bind
        self.info = info
        self.allowed_hosts = set()

    def set_port(self, port):
        names = {"localhost", "127.0.0.1", "[::1]", self.bind[0],
                 "[%s]" % self.bind[0] if ":" in self.bind[0] else self.bind[0]}
        extra = os.environ.get("PQPROXY_UI_HOSTS", "")
        names |= {h for h in extra.split(",") if h}
        self.allowed_hosts = {"%s:%d" % (n, port) for n in names} | names

    async def handle(self, reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                asyncio.TimeoutError, ConnectionError):
            writer.close()
            return
        try:
            lines = head.decode("latin-1").split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            hdrs = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
        except ValueError:
            return await self.respond(writer, 400, "text/plain", b"bad request\n")
        # DNS-rebinding guard: only answer to the names we're bound to
        if hdrs.get("host", "") not in self.allowed_hosts:
            return await self.respond(writer, 403, "text/plain",
                                      b"pqproxy UI: unexpected Host header\n")
        if method not in ("GET", "HEAD"):
            return await self.respond(writer, 405, "text/plain", b"method not allowed\n")
        path = target.split("?", 1)[0]
        if path == "/events":
            return await self.sse(writer)
        if path == "/trace.jsonl":
            body = "".join(json.dumps(e, separators=(",", ":")) + "\n"
                           for e in self.hub.history).encode()
            return await self.respond(writer, 200, "application/x-ndjson", body,
                                      extra="Content-Disposition: attachment; filename=\"pqproxy-trace.jsonl\"\r\n",
                                      head_only=method == "HEAD")
        if path in STATIC:
            fn, ctype = STATIC[path]
            with open(os.path.join(UI_DIR, fn), "rb") as f:
                body = f.read()
            return await self.respond(writer, 200, ctype, body, head_only=method == "HEAD")
        return await self.respond(writer, 404, "text/plain", b"not found\n")

    async def respond(self, writer, code, ctype, body, extra="", head_only=False):
        reason = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found",
                  405: "Method Not Allowed"}[code]
        hdr = ("HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n"
               "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
               "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'\r\n"
               "%sConnection: close\r\n\r\n" % (code, reason, ctype, len(body), extra))
        try:
            writer.write(hdr.encode() + (b"" if head_only else body))
            await writer.drain()
        except ConnectionError:
            pass
        writer.close()

    async def sse(self, writer):
        q = asyncio.Queue()
        backlog = list(self.hub.history)
        self.hub.subs.add(q)
        try:
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                         b"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n")
            writer.write(("event: hello\ndata: %s\n\n" % json.dumps(self.info)).encode())
            for i in range(0, len(backlog), 500):
                writer.write("".join("data: %s\n\n" % json.dumps(e, separators=(",", ":"))
                                     for e in backlog[i:i + 500]).encode())
                await writer.drain()
            writer.write(b"event: live\ndata: {}\n\n")
            while True:
                try:
                    line = await asyncio.wait_for(q.get(), timeout=15)
                except asyncio.TimeoutError:
                    writer.write(b": keep-alive\n\n")
                    await writer.drain()
                    continue
                if line is None:
                    break
                batch = [line]
                while not q.empty() and len(batch) < 500:
                    nxt = q.get_nowait()
                    if nxt is None:
                        break
                    batch.append(nxt)
                writer.write("".join("data: %s\n\n" % b for b in batch).encode())
                await writer.drain()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            self.hub.subs.discard(q)
            writer.close()


# ----------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Relay TCP to a TLS server and explain every TLS record, live, in a web page.")
    ap.add_argument("-l", "--listen", type=parse_hostport, default=("127.0.0.1", 9443),
                    help="[HOST:]PORT to accept clients on (default 127.0.0.1:9443)")
    ap.add_argument("-u", "--upstream", type=parse_hostport,
                    help="HOST:PORT of the real server, e.g. 127.0.0.1:8443")
    ap.add_argument("--ui", type=parse_hostport, default=("127.0.0.1", 8080),
                    help="[HOST:]PORT for the web page (default 127.0.0.1:8080)")
    ap.add_argument("--no-ui", action="store_true", help="don't serve the web page")
    ap.add_argument("--keylog", metavar="FILE",
                    help="SSLKEYLOGFILE written by the client or server: decrypt and explain "
                         "encrypted records (needs the 'cryptography' package)")
    ap.add_argument("--hold", type=float, default=3.0, metavar="SECS",
                    help="with --keylog, how long to wait for a record's keys to appear in the "
                         "key log before explaining it without decryption (default 3)")
    ap.add_argument("--trace", metavar="FILE",
                    help="append every event as a JSON line to FILE (input for pqvideo.py)")
    ap.add_argument("--replay", metavar="FILE",
                    help="don't relay; serve the web page for a saved trace file")
    ap.add_argument("-n", "--max-conns", type=int, default=64,
                    help="max concurrent connections (default 64)")
    ap.add_argument("--timeout", type=float, default=10.0,
                    help="seconds to wait when connecting to the server (default 10)")
    ap.add_argument("-q", "--quiet", action="store_true", help="no per-record lines on stderr")
    args = ap.parse_args(argv)
    if not args.replay and not args.upstream:
        ap.error("-u HOST:PORT is required (or --replay FILE)")
    if args.no_ui and args.replay:
        ap.error("--replay needs the web page")
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        pass


async def run(args):
    hub = Hub(trace_path=args.trace, quiet=args.quiet)
    info = {"version": 1, "mode": "replay" if args.replay else "live",
            "listen": "%s:%d" % args.listen,
            "upstream": ("%s:%d" % args.upstream) if args.upstream else None,
            "keylog": bool(args.keylog)}
    servers = []
    relay = None
    if args.replay:
        with open(args.replay, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    hub.history.append(json.loads(line))
    else:
        relay = Relay(args, hub)
        srv = await asyncio.start_server(relay.handle, args.listen[0], args.listen[1],
                                         reuse_address=True)
        servers.append(srv)
        print("pqproxy: relaying %s:%d -> %s:%d%s" % (
            args.listen[0], args.listen[1], args.upstream[0], args.upstream[1],
            " (decrypting with key log %s)" % args.keylog if args.keylog else ""),
            file=sys.stderr, flush=True)
    if not args.no_ui:
        ui = UIServer(hub, args.ui, info)
        usrv = await asyncio.start_server(ui.handle, args.ui[0], args.ui[1],
                                          reuse_address=True, limit=16384)
        port = usrv.sockets[0].getsockname()[1]
        ui.set_port(port)
        servers.append(usrv)
        host = args.ui[0] if ":" not in args.ui[0] else "[%s]" % args.ui[0]
        print("pqproxy: open http://%s:%d/ to watch" % (host, port), file=sys.stderr, flush=True)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:      # pragma: no cover
            pass
    tick = asyncio.create_task(relay.ticker()) if relay else None
    await stop.wait()
    for s in servers:
        s.close()
    if relay:
        # give held records and open connections a last chance to be written out
        for st in list(relay.active.values()):
            if st.ended is None:
                st.ended = time.time()
                st.closed_by = st.closed_by or "proxy shutdown"
            relay.flush(st, force=True)
            relay.close_event(st)
        tick.cancel()
    if hub.trace:
        hub.trace.close()


if __name__ == "__main__":
    main()
