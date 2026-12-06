#!/usr/bin/env python3
"""pqvideo: turn a pqproxy trace into a narrated explainer video.

    pqproxy.py -l 9443 -u 127.0.0.1:8443 --keylog keys.txt --trace demo.jsonl
    SSLKEYLOGFILE=keys.txt pqget -C ca.pem https://localhost:9443/
    pqvideo.py demo.jsonl -o pq.mp4

The frames come from the same web page as the live view (ui/index.html),
rendered frame by frame in headless Chromium, so the video looks exactly like
pqproxy.  Narration is built from what is actually in the trace (sizes,
algorithms, certificate names), spoken with Kokoro TTS when it is installed,
and always written as burned-in captions plus an .srt file.

Needs: python3 -m pip install playwright  (and a Chromium for it), ffmpeg.
Optional voice: python3 -m pip install kokoro-onnx soundfile, plus the model
files kokoro-v1.0.onnx and voices-v1.0.bin (--voice-dir).
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import wave

HERE = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HERE, "ui", "index.html")

LINKS = ["github.com/oneman/pqhttpd", "x.com/rawdod/status/2128910439824388411"]

# --------------------------------------------------------------------------
# Words for the voice.  Captions keep the written form.

SPOKEN = [
    (r"ML-KEM-1024", "M L KEM ten twenty-four"), (r"ML-KEM", "M L KEM"),
    (r"ML-DSA-87", "M L D S A eighty-seven"), (r"ML-DSA", "M L D S A"),
    (r"AES-256-GCM", "A E S two fifty-six G C M"), (r"SHA-384", "SHA three eighty-four"),
    (r"HMAC", "H-mac"), (r"HKDF", "H K D F"), (r"TLS 1\.3", "T L S one point three"),
    (r"CNSA 2\.0", "C N S A two point oh"), (r"X25519", "X twenty-five five nineteen"),
    (r"ECDSA", "E C D S A"), (r"P-384", "P three eighty-four"), (r"RSA", "R S A"),
    (r"pqhttpd", "P Q H T T P D"), (r"pqget", "P Q get"), (r"pqproxy", "P Q proxy"),
    (r"HTTP/1\.1", "H T T P one point one"), (r"HTTP", "H T T P"), (r"GET /", "get slash"),
    (r"ClientHello", "Client Hello"), (r"ServerHello", "Server Hello"),
    (r"HelloRetryRequest", "Hello Retry Request"),
    (r"EncryptedExtensions", "Encrypted Extensions"), (r"CertificateVerify", "Certificate Verify"),
    (r"ChangeCipherSpec", "Change Cipher Spec"), (r"close_notify", "close notify"),
    (r"\bKB\b", "kilobytes"), (r"\bB\b", "bytes"), (r"(\d) ?×", r"\1 times"),
    (r"→", "to"), (r"\bTCP\b", "T C P"), (r"\bOK\b", "okay"),
]


def spoken(text):
    for pat, rep in SPOKEN:
        text = re.sub(pat, rep, text)
    return text


def kb(n):
    return "%s B" % format(n, ",") if n < 10240 else "%.1f KB" % (n / 1024)


# --------------------------------------------------------------------------
# Trace -> script

def load_trace(path):
    events = []
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise SystemExit("pqvideo: %s line %d is not JSON: %s" % (path, ln, e))
    return events


def apply_updates(events):
    recs = {}
    out = []
    for e in events:
        if e.get("type") == "update":
            r = recs.get(e["id"])
            if r:
                r["count"], r["bytes"] = e["count"], e["bytes"]
            continue
        if e.get("type") == "record":
            recs[e["id"]] = e
        out.append(e)
    return out


def pick_conn(events, want):
    conns = [e["conn"] for e in events if e.get("type") == "conn_open"]
    if want is not None:
        if want not in conns:
            raise SystemExit("pqvideo: connection #%d is not in the trace (have %s)" % (
                want, ", ".join("#%d" % c for c in conns) or "none"))
        return want
    for c in conns:
        titles = [e.get("title", "") for e in events if e.get("type") == "record" and e["conn"] == c]
        if any(t.startswith("ClientHello") for t in titles) and any(
                t.startswith("ServerHello") for t in titles):
            return c
    raise SystemExit("pqvideo: no connection with a TLS handshake in the trace")


def msg_info(ev, name):
    for m in ev.get("messages", []):
        if m["name"] == name:
            return m.get("info", {})
    return None


def narrate_step(ev, ctx):
    """Caption text for one diagram step (the voice reads spoken(caption))."""
    t = ev["type"]
    if t == "conn_open":
        s = "pqget connects to pqhttpd through pqproxy, which copies every byte unchanged and explains it."
        if ev.get("keylog"):
            s += " It also has the client's key log, so it can decrypt what an eavesdropper can't."
        return s
    if t == "conn_close":
        return "Connection closed: %s up, %s down. Every connection does this full post-quantum handshake; there is no resumption." % (
            kb(ev["c2s_bytes"]), kb(ev["s2c_bytes"]))
    title = ev.get("title", "")
    who = "pqget" if ev["dir"] == "c2s" else "pqhttpd"
    k = ev.get("kind")
    if title.startswith("ClientHello"):
        info = msg_info(ev, "ClientHello") or {}
        shares = info.get("shares") or []
        bad = [c["label"] for c in ev.get("checks", []) if not c["ok"]]
        if bad:
            s = "The client opens with a ClientHello in clear text. It offers non-CNSA options too, which a CNSA 2.0 server refuses."
        else:
            s = ("pqget opens with a ClientHello, in clear text. It offers exactly one choice for everything: "
                 "TLS 1.3, AES-256-GCM, ML-KEM-1024 and ML-DSA-87.")
        if shares:
            g, n = shares[0]
            if g == 0x0202:
                s += " Its key share is a %s-byte ML-KEM-1024 public key. An X25519 key is 32 bytes." % format(n, ",")
        return s
    if title.startswith("HelloRetryRequest"):
        return "HelloRetryRequest: the server can't use the client's first key share, so it asks again for ML-KEM-1024."
    if title.startswith("ServerHello"):
        info = msg_info(ev, "ServerHello") or {}
        n = info.get("share_len") or 0
        return ("pqhttpd answers with a ServerHello. Its key share is a %s-byte ML-KEM ciphertext: it locked a fresh "
                "shared secret to the client's public key. Only the client can unlock it, and no known quantum "
                "algorithm can." % format(n, ","))
    if k == "ccs":
        if ctx.get("ccs_said"):
            return "The client's own ChangeCipherSpec, for the same reason."
        ctx["ccs_said"] = True
        return "A one-byte ChangeCipherSpec. It means nothing in TLS 1.3; it only keeps old middleboxes happy."
    if ev.get("decrypted"):
        if title.startswith("EncryptedExtensions"):
            ctx["enc_said"] = True
            return ("From here on everything is encrypted with AES-256-GCM. The key log lets the proxy look inside. "
                    "First, EncryptedExtensions: the server picks HTTP/1.1.")
        if title.startswith("Certificate") and not title.startswith("CertificateVerify"):
            certs = (msg_info(ev, "Certificate") or {}).get("certs") or []
            c = certs[0] if certs else {}
            if c.get("key_alg") == "ML-DSA-87" and c.get("sig_alg") == "ML-DSA-87":
                return ("The certificate. A %s ML-DSA-87 public key, signed with a %s ML-DSA-87 signature. "
                        "pqget checks that the whole chain, root included, is ML-DSA-87." % (
                            format(c["key_bytes"], ",") + " byte", format(c["sig_bytes"], ",") + " byte"))
            return "The server's certificate chain."
        if title.startswith("CertificateVerify"):
            info = msg_info(ev, "CertificateVerify") or {}
            return ("CertificateVerify: the server signs the whole handshake with its ML-DSA-87 key, %s bytes. "
                    "That signature is what stops a man in the middle, including this proxy." % format(info.get("sig_len", 0), ","))
        if title.startswith("Finished"):
            if ev["dir"] == "s2c":
                return "The server's Finished: an HMAC-SHA-384 over every message so far. Change one bit anywhere and it fails."
            return "The client's Finished. The handshake is done, and both sides switch to fresh application keys."
        if title.startswith("HTTP request"):
            first = title.split(": ", 1)[-1]
            ctx["reqs"] = ctx.get("reqs", 0) + 1
            if ctx["reqs"] > 1:
                return "Another request, %s, on the same connection: no new handshake needed." % first.split(" HTTP/")[0]
            return "Now the real request, %s, encrypted. On the wire it is indistinguishable from random bytes." % first.split(" HTTP/")[0]
        if title.startswith("HTTP response"):
            first = title.split(": ", 1)[-1]
            n = ev.get("count", 1)
            more = " in %d records" % n if n > 1 else ""
            return "And the response, %s, %s%s." % (first, kb(ev.get("bytes", ev["wire"])), more)
        if title.startswith("HTTP data"):
            return "More encrypted HTTP data, %s." % kb(ev.get("bytes", ev["wire"]))
    if k == "close":
        if ev["dir"] == "c2s":
            return "The client sends close_notify, an authenticated goodbye, so nobody can cut the data short unnoticed."
        return "The server says close_notify too."
    if k == "alert":
        return "%s sends an alert: %s." % (who, title.split(": ", 1)[-1])
    if ev.get("encrypted") and k == "handshake":
        n = ev["wire"]
        lead = ""
        if not ctx.get("enc_said"):
            ctx["enc_said"] = True
            lead = "From here on it's encrypted with AES-256-GCM, and the proxy only sees sizes. "
        if ev["dir"] == "c2s":
            return lead + "%s bytes from the client: its encrypted Finished." % n
        if 7000 <= n <= 40000:
            ctx["cert_seen"] = True
            return lead + "%s: almost certainly the ML-DSA-87 certificate, with its 2,592-byte key and 4,627-byte signature." % kb(n)
        if 4600 <= n < 7000:
            return lead + "%s: the CertificateVerify, a 4,627-byte ML-DSA-87 signature over the handshake." % kb(n)
        if n < 120:
            if ctx.get("cert_seen"):
                return lead + "%s bytes: most likely the server's Finished, an HMAC-SHA-384 over the handshake." % n
            return lead + "%s bytes: most likely EncryptedExtensions, the server's encrypted settings." % n
        return lead + "%s of encrypted handshake." % kb(n)
    if k == "appdata":
        n = ev.get("count", 1)
        return "Encrypted application data from the %s: %s%s. The proxy can't read it." % (
            "client" if ev["dir"] == "c2s" else "server", kb(ev.get("bytes", ev["wire"])),
            " in %d records" % n if n > 1 else "")
    return "%s: %s." % (title, kb(ev["wire"]))


def summary(events, conn):
    """Byte budget of the post-quantum parts, from the trace."""
    ch_share = sh_share = cert_key = cert_sig = cv_sig = 0
    hs_bytes = 0
    ncerts = 0
    for e in events:
        if e.get("type") != "record" or e["conn"] != conn:
            continue
        if e.get("kind") in ("handshake", "ccs"):
            hs_bytes += e["wire"]
        for m in e.get("messages", []):
            info = m.get("info", {})
            if m["name"] == "ClientHello":
                ch_share = sum(n for g, n in info.get("shares", []) if g == 0x0202)
            elif m["name"] == "ServerHello":
                sh_share = info.get("share_len") or 0
            elif m["name"] == "Certificate":
                for c in info.get("certs", []):
                    if "key_bytes" in c:
                        ncerts += 1
                        cert_key += c["key_bytes"]
                        cert_sig += c["sig_bytes"]
            elif m["name"] == "CertificateVerify":
                cv_sig = info.get("sig_len", 0)
    return dict(ch_share=ch_share, sh_share=sh_share, cert_key=cert_key, cert_sig=cert_sig,
                cv_sig=cv_sig, hs_bytes=hs_bytes, ncerts=ncerts)


def build_script(events, conn):
    """List of segments: dict(kind, caption, [id|overlay data])."""
    segs = []
    segs.append({"kind": "overlay", "data": {
        "kicker": "POST-QUANTUM TLS, PACKET BY PACKET",
        "title": "What pqget and pqhttpd actually send",
        "subtitle": "One real connection, captured by pqproxy and explained record by record.",
        "chips": [["TLS 1.3", "cy"], ["ML-KEM-1024", "mg"], ["ML-DSA-87", "yl"], ["AES-256-GCM", "vi"], ["CNSA 2.0", "li"]],
    }, "caption": "Here is what post-quantum TLS looks like on the wire: one real connection between pqget and "
                  "pqhttpd, captured by pqproxy, every packet explained."})
    ctx = {}
    for e in events:
        if e.get("conn") != conn or e.get("type") not in ("record", "conn_open", "conn_close"):
            continue
        sid = {"record": "r" + str(e.get("id")), "conn_open": "o%d" % conn, "conn_close": "c%d" % conn}[e["type"]]
        segs.append({"kind": "step", "id": sid, "caption": narrate_step(e, ctx)})
    s = summary(events, conn)
    rows, say = [], []
    if s["ch_share"] and s["sh_share"]:
        kex = s["ch_share"] + s["sh_share"]
        rows += [{"label": "ML-KEM-1024 key exchange (public key + ciphertext)", "bytes": kex, "kind": "pq"},
                 {"label": "vs X25519 key exchange (classical)", "bytes": 64, "kind": "dim", "ghost": True}]
        say.append("The post-quantum key exchange costs %s bytes, where X25519 needs 64." % format(kex, ","))
    if s["cert_key"] and s["cv_sig"]:
        auth = s["cert_key"] + s["cert_sig"] + s["cv_sig"]
        rows += [{"label": "ML-DSA-87 certificate key + signature + CertificateVerify", "bytes": auth, "kind": "sig"},
                 {"label": "vs ECDSA P-384 (classical, at most)", "bytes": 97 + 104 + 104, "kind": "dim", "ghost": True}]
        say.append("Post-quantum authentication adds about %s." % kb(auth).replace(".0 KB", " KB"))
    if s["hs_bytes"]:
        rows.append({"label": "whole handshake on the wire", "bytes": s["hs_bytes"], "kind": "enc"})
        say.append("The whole handshake is %s, once per connection." % kb(s["hs_bytes"]))
    if rows:
        say.append("That's the cost of a handshake built to resist quantum computers.")
        segs.append({"kind": "overlay", "data": {
            "kicker": "THE BYTE BILL", "title": "What post-quantum costs",
            "rows": rows,
            "note": "Classical sizes are for comparison only; pqhttpd and pqget never fall back to them."},
            "caption": " ".join(say)})
    segs.append({"kind": "overlay", "data": {
        "kicker": "TLS 1.3 · ML-KEM-1024 · ML-DSA-87 · AES-256-GCM",
        "title": "pqhttpd + pqget",
        "subtitle": "A post-quantum web server and client. No hybrids, no fallbacks.",
        "links": LINKS,
    }, "caption": "pqhttpd and pqget: post-quantum TLS with no classical fallback. "
                  "The proxy that made this video is in the repo too. Code's on GitHub."})
    return segs


# --------------------------------------------------------------------------
# Voice

class Voice:
    def __init__(self, voice_dir, voice, speed):
        from kokoro_onnx import Kokoro            # noqa: F401  (import errors are reported by caller)
        import numpy as np
        self.np = np
        model = os.path.join(voice_dir, "kokoro-v1.0.onnx")
        if not os.path.exists(model):
            model = os.path.join(voice_dir, "kokoro.onnx")
        voices = os.path.join(voice_dir, "voices-v1.0.bin")
        if not os.path.exists(voices):
            voices = os.path.join(voice_dir, "voices.bin")
        self.k = Kokoro(model, voices)
        self.voice = voice
        self.speed = speed

    def say(self, text):
        a, sr = self.k.create(spoken(text), voice=self.voice, speed=self.speed, lang="en-us")
        a = a.astype(self.np.float32)
        nz = self.np.where(self.np.abs(a) > 0.01)[0]
        if len(nz):
            a = a[max(0, nz[0] - 240):nz[-1] + 480]
        return a, sr


def silent_len(text):
    return max(2.5, len(text.split()) / 2.7)


# --------------------------------------------------------------------------
# Timeline, captions

def chunk_caption(text, maxc):
    words = text.split()
    out, cur = [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > maxc:
            out.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
        if cur.endswith((".", "?", "!", ":")) and len(cur) > maxc * 0.45:
            out.append(cur)
            cur = ""
    if cur:
        out.append(cur)
    return out


def srt_time(x):
    ms = int(round(x * 1000))
    return "%02d:%02d:%02d,%03d" % (ms // 3600000, ms // 60000 % 60, ms // 1000 % 60, ms % 1000)


def render_part(job):
    """Render frames [f0, f1) to an mp4 (video only).  Runs in its own process."""
    k, f0, f1, W, H, fps, chromium, page_opts, out, total = job
    from playwright.sync_api import sync_playwright
    cmd = ["ffmpeg", "-y", "-loglevel", "error", "-f", "image2pipe", "-framerate", str(fps),
           "-c:v", "png", "-i", "-", "-c:v", "libx264", "-preset", "medium", "-crf", "18",
           "-pix_fmt", "yuv420p", "-r", str(fps), out]
    with sync_playwright() as p:
        browser = p.chromium.launch(**({"executable_path": chromium} if chromium else {}))
        page = browser.new_page(viewport={"width": W, "height": H}, device_scale_factor=1.5)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto("file://" + UI + "?video=1")
        page.wait_for_function("window.PQ_READY === true")
        page.evaluate("document.fonts.ready")
        page.evaluate("(o) => PQ.video(o)", page_opts)
        ff = subprocess.Popen(cmd, stdin=subprocess.PIPE)
        try:
            for fi in range(f0, f1):
                page.evaluate("(t) => PQ.renderAt(t)", fi / fps)
                ff.stdin.write(page.screenshot(type="png", caret="hide"))
                if k == 0 and fi % (fps * 10) == 0:
                    print("pqvideo: rendering, part 1 at %.0f s (video is %.0f s)" % (fi / fps, total),
                          file=sys.stderr, flush=True)
        finally:
            ff.stdin.close()
            rc = ff.wait()
            browser.close()
    if errors:
        raise RuntimeError("page errors: %s" % "; ".join(errors))
    if rc != 0:
        raise RuntimeError("ffmpeg failed (%d)" % rc)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Render a pqproxy trace as a narrated explainer video.")
    ap.add_argument("trace", help="JSON-lines trace written by pqproxy --trace")
    ap.add_argument("-o", "--output", default="pqproxy.mp4", help="output .mp4 (default pqproxy.mp4)")
    ap.add_argument("--conn", type=int, help="connection number to show (default: the first with a handshake)")
    ap.add_argument("--portrait", action="store_true", help="1080x1920 instead of 1920x1080")
    ap.add_argument("--fps", type=int, default=30)
    ap.add_argument("--voice-dir", default=os.environ.get("KOKORO_DIR", ""),
                    help="directory with kokoro-v1.0.onnx and voices-v1.0.bin; without it the video is silent")
    ap.add_argument("--voice", default="af_heart", help="Kokoro voice (default af_heart)")
    ap.add_argument("--speed", type=float, default=1.15, help="speech speed (default 1.15)")
    ap.add_argument("--chromium", default=os.environ.get("PQVIDEO_CHROMIUM"),
                    help="Chromium executable for Playwright, if its own isn't installed")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1),
                    help="browser processes rendering in parallel (default: CPUs - 1)")
    ap.add_argument("--script-only", action="store_true", help="print the narration and exit")
    ap.add_argument("--max-seconds", type=float, help="stop after this many seconds (for tests)")
    args = ap.parse_args(argv)

    events = apply_updates(load_trace(args.trace))
    conn = pick_conn(events, args.conn)
    segs = build_script(events, conn)
    if args.script_only:
        for s in segs:
            print("[%s] %s" % (s.get("id", s["kind"]), s["caption"]))
        return 0
    if not shutil.which("ffmpeg"):
        raise SystemExit("pqvideo: ffmpeg not found")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise SystemExit("pqvideo: needs Playwright: python3 -m pip install playwright")

    voice = None
    if args.voice_dir:
        try:
            voice = Voice(args.voice_dir, args.voice, args.speed)
        except Exception as e:
            raise SystemExit("pqvideo: can't load Kokoro TTS from %s: %s" % (args.voice_dir, e))

    tmp = tempfile.mkdtemp(prefix="pqvideo-")
    try:
        # 1. audio + timings
        LEAD, GAP, TAIL = 0.5, 0.35, 1.6
        sr = 24000
        pieces = []
        t = 0.0
        timeline = []
        for i, s in enumerate(segs):
            if voice:
                a, sr = voice.say(s["caption"])
                d = len(a) / sr
            else:
                a, d = None, silent_len(s["caption"])
            pre = LEAD if s["kind"] == "overlay" else 0.75
            post = GAP + (TAIL if i == len(segs) - 1 else 0)
            if s["kind"] == "overlay" and i == len(segs) - 1:
                post += 1.5
            start = t
            timeline.append(dict(seg=s, start=start, speech=start + pre, speech_end=start + pre + d,
                                 dur=pre + d + post))
            pieces.append((start + pre, a))
            t += pre + d + post
        total = t
        if args.max_seconds:
            total = min(total, args.max_seconds)
        wav_path = os.path.join(tmp, "narration.wav")
        if voice:
            import numpy as np
            buf = np.zeros(int(total * sr) + sr, dtype=np.float32)
            for at, a in pieces:
                i0 = int(at * sr)
                if i0 >= len(buf):
                    continue
                n = min(len(a), len(buf) - i0)
                buf[i0:i0 + n] += a[:n]
            pcm = (np.clip(buf, -1, 1) * 32767).astype("<i2").tobytes()
            with wave.open(wav_path, "wb") as w:
                w.setnchannels(1)
                w.setsampwidth(2)
                w.setframerate(sr)
                w.writeframes(pcm)

        # 2. captions (burned in + .srt)
        maxc = 60 if args.portrait else 84
        caps = []
        for tl in timeline:
            chunks = chunk_caption(tl["seg"]["caption"], maxc)
            dur = tl["speech_end"] - tl["speech"]
            weights = [len(c) + 6 for c in chunks]
            tt = tl["speech"]
            for c, wgt in zip(chunks, weights):
                dd = dur * wgt / sum(weights)
                caps.append({"start": round(tt, 3), "end": round(tt + dd, 3), "text": c})
                tt += dd
        srt_path = os.path.splitext(args.output)[0] + ".srt"
        with open(srt_path, "w", encoding="utf-8") as f:
            for n, c in enumerate(caps, 1):
                f.write("%d\n%s --> %s\n%s\n\n" % (n, srt_time(c["start"]), srt_time(c["end"]), c["text"]))

        # 3. frames
        page_segments = []
        for tl in timeline:
            s = tl["seg"]
            if s["kind"] == "step":
                page_segments.append({"type": "step", "id": s["id"], "start": tl["start"], "dur": tl["dur"]})
            else:
                page_segments.append({"type": "overlay", "data": s["data"], "start": tl["start"],
                                      "dur": tl["dur"]})
        first_step = next((p["start"] for p in page_segments if p["type"] == "step"), 0)
        W, H = (720, 1280) if args.portrait else (1280, 720)
        nframes = int(round(total * args.fps))
        page_opts = {
            "events": events, "conn": conn, "segments": page_segments, "captions": caps,
            "portrait": args.portrait, "introAt": first_step - 0.2,
            "subtitle": "One real pqget → pqhttpd connection, explained record by record"}
        jobs = max(1, min(args.jobs, nframes // (args.fps * 5) or 1))
        bounds = [nframes * k // jobs for k in range(jobs + 1)]
        work = [(k, bounds[k], bounds[k + 1], W, H, args.fps, args.chromium, page_opts,
                 os.path.join(tmp, "part%03d.mp4" % k), total) for k in range(jobs)]
        if jobs == 1:
            render_part(work[0])
        else:
            import multiprocessing as mp
            with mp.get_context("spawn").Pool(jobs) as pool:
                for _ in pool.imap_unordered(render_part, work):
                    pass
        lst = os.path.join(tmp, "parts.txt")
        with open(lst, "w") as f:
            for w_ in work:
                f.write("file '%s'\n" % w_[8])
        cmd = ["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", lst]
        if voice:
            cmd += ["-i", wav_path, "-map", "0:v", "-map", "1:a", "-c:a", "aac", "-b:a", "160k",
                    "-t", "%.3f" % total]
        cmd += ["-c:v", "copy", "-movflags", "+faststart", args.output]
        subprocess.run(cmd, check=True)
        print("pqvideo: wrote %s (%.1f s, %s) and %s" % (args.output, total, "narrated" if voice else "silent",
                                                         srt_path), file=sys.stderr)
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
