# pqproxy: post-quantum TLS, explained packet by packet

pqproxy sits between a client and pqhttpd. It relays every byte unchanged, and
shows each TLS record live in your browser as an animated sequence diagram
with a plain-language explanation. `pqvideo.py` turns a captured session into
a narrated explainer video.

```
pqget ──► pqproxy :9443 ──► pqhttpd :8443
              │
              └─► http://127.0.0.1:8080/   (live diagram + explanations)
```

```sh
python3 pqproxy/pqproxy.py -l 9443 -u 127.0.0.1:8443
pqget -C ca.pem https://localhost:9443/        # same certificate, other port
# open http://127.0.0.1:8080/
```

The certificate still verifies, because TLS stays end to end between pqget and
pqhttpd. The proxy is a plain TCP relay. It can't read or change the
connection, which is the point: ML-DSA-87's CertificateVerify would expose any
attempt to sit in the middle.

## What it explains

Each record shows up as an arrow that draws itself from sender to receiver. The
card beside it shows:

- what the message is and why it exists
- where its bytes go, compared with the classical equivalent (an ML-KEM-1024
  key share is 1,568 B; an X25519 share is 32 B)
- a CNSA 2.0 checklist: TLS 1.3 only, AES-256-GCM/SHA-384 only, ML-KEM-1024
  only, and ML-DSA-87 only. Any other client, `openssl s_client` with
  default settings for example, shows red crosses.
- every parsed field

**Without keys**, which is what any eavesdropper sees, it parses the clear-text
ClientHello, ServerHello, HelloRetryRequest, ChangeCipherSpec and alerts. It
explains each encrypted record from its position and size, and marks it
"inferred".

**With `--keylog FILE`** (an `SSLKEYLOGFILE` written by the client or the
server), it also decrypts, read-only. You then see EncryptedExtensions, the
certificate chain (subject, issuer, validity, and the ML-DSA-87 key and
signature sizes), CertificateVerify, both Finished messages, the HTTP heads,
KeyUpdate and encrypted alerts. Records whose keys aren't in the log yet are
held for up to `--hold` seconds (default 3), then explained without them.
Records are always shown in the order they arrived.

Getting a key log:

| endpoint | how |
|---|---|
| pqget / pqhttpd | build them against an OpenSSL ≥ 3.5 configured with `enable-sslkeylog`, then set `SSLKEYLOGFILE=keys.txt` |
| `openssl s_client` | `-keylogfile keys.txt` |
| curl (OpenSSL ≥ 3.5) | `SSLKEYLOGFILE=keys.txt` |

A key log decrypts the whole session, so treat it like a private key and only
use it on test traffic.

## Options

| option | |
|---|---|
| `-l [HOST:]PORT` | where clients connect (default `127.0.0.1:9443`) |
| `-u HOST:PORT` | the real server |
| `--ui [HOST:]PORT` | the web page (default `127.0.0.1:8080`); `--no-ui` turns it off |
| `--keylog FILE` | decrypt using this key log (needs `pip install cryptography`) |
| `--hold SECS` | how long to wait for keys to appear in the key log (default 3) |
| `--trace FILE` | append every event as JSON lines (input for `pqvideo.py`) |
| `--replay FILE` | no relay: serve the page for a saved trace |
| `-n NUM` | max concurrent connections (default 64) |
| `-q` | no per-record lines on stderr |

In the page: <kbd>space</kbd> pauses, <kbd>←</kbd>/<kbd>→</kbd> step, and
<kbd>End</kbd> jumps to the newest record. You can choose a connection,
change the speed, save the trace, or open a saved one. When traffic arrives
faster than it can be explained, it plays faster to catch up. Big downloads
appear as one step ("×1,024 records").

The UI binds to localhost and only answers requests whose `Host` is
the address it's bound to, which blocks DNS rebinding. Everything that came
off the network is shown as text, never as HTML. To reach the UI under another
name, set `PQPROXY_UI_HOSTS=name1,name2`.

## The video

```sh
OPENSSL=/opt/openssl-3.5-keylog pqproxy/demo.sh demo     # capture one decrypted session
python3 pqproxy/pqvideo.py demo/trace.jsonl -o pq.mp4 --voice-dir ~/kokoro
python3 pqproxy/pqvideo.py demo/trace.jsonl -o pq-vertical.mp4 --portrait --voice-dir ~/kokoro
```

The frames are the live page itself, rendered frame by frame in headless
Chromium, so the video looks exactly like the tool. The narration is written
from the trace, so the algorithms, sizes and certificate details it reads out
are the real ones from that connection. It plays an intro, every record, a
"byte bill" summary, and an end card with the links. The voice is
[Kokoro](https://github.com/thewh1teagle/kokoro-onnx) (`pip install kokoro-onnx soundfile`, with
`kokoro-v1.0.onnx` and `voices-v1.0.bin` in `--voice-dir`). Without it the
video is silent. Captions are always burned in and also written to a `.srt`
file. `--script-only` prints the narration.

Needs `pip install playwright`, a Chromium for it (`--chromium PATH` if
Playwright's own isn't installed) and ffmpeg. `--jobs N` renders in parallel.

## Why Python

The proxy parses bytes that hostile peers control. Doing that in a
memory-safe language removes a whole class of bugs. It is a debugging and
teaching tool, not a production component, and asyncio is fast enough: in the
tests a 16 MB download goes through it, decrypted and explained, in about a
tenth of a second on localhost. It uses the standard library only, except
`cryptography` for `--keylog` (AES-GCM). The repository's test harnesses
are already Python.

## Tests

```sh
make OPENSSL=/opt/openssl-3.5-keylog test-proxy
```

- `tests/test_unit.py`: parser and decryptor tests on synthetic TLS. They
  cover byte-at-a-time feeding, messages split across records, HRR, alerts,
  non-TLS input, held records that keep arrival order, KeyUpdate, wrong keys,
  a key log that is rewritten while being read, HKDF-Expand-Label against the
  RFC 8448 vectors, and 3,000 iterations each of record and X.509 fuzzing.
- `tests/run_proxy_tests.py`: end to end against real pqhttpd, pqget and
  `openssl s_client`. It checks:
  - byte-identical relaying, including a 16 MB SHA-256-checked download
  - the exact sequence of records with and without keys, and that every
    byte is accounted for
  - the decrypted certificate's fingerprint against `cert.pem`
  - key logs written by the client and by the server
  - an unrelated key log
  - 30 parallel clients
  - HelloRetryRequest from a hybrid-first client, and X25519-only and
    TLS 1.2-only clients being refused, with the alert explained
  - the server being down, plain HTTP sent to the proxy, and an aborted
    connection
  - the UI server's Host check and SSE stream
  - the page in Chromium, including a trace full of `<img onerror>`
    payloads
  - a rendered video

  Decryption checks are skipped, and the skip is reported, if the OpenSSL
  ignores `SSLKEYLOGFILE`. Browser and video checks are skipped the same way
  without Playwright or ffmpeg.

## Limits

- The proxy relays TLS records, not TCP segments. A userspace proxy doesn't
  see SYNs, ACKs or segment boundaries, so it shows TLS records and the
  connection's open and close.
- Without a key log, the names of encrypted handshake messages are inferred
  from position and size. They are marked as such.
- Decryption covers TLS 1.3 with AES-GCM and ChaCha20-Poly1305 suites, which
  includes everything pqhttpd negotiates. It doesn't decrypt TLS 1.2, 0-RTT
  data or QUIC.
