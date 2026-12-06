# pqhttpd and pqget

Two small C programs for Linux:

- **pqhttpd** is a static-file HTTP/1.1 server that serves the current working
  directory.
- **pqget** is a matching HTTP/1.1 client, a tiny strict `curl`.

Both speak TLS 1.3 restricted to NSA's **CNSA 2.0** post-quantum suite, and
nothing else is negotiable. A peer that can't do ML-KEM-1024 and ML-DSA-87
doesn't get a connection.

| CNSA 2.0 requirement (NSA CNSA 2.0 FAQ; draft-becker-cnsa2-tls-profile) | pqhttpd | pqget |
|---|---|---|
| TLS 1.3 only, never 1.2 or lower | min = max = TLS 1.3 | same |
| Cipher suite TLS_AES_256_GCM_SHA384 {0x13,0x02}, nothing else | the only suite configured | same |
| Key establishment ML-KEM-1024 {0x0202}, nothing else (no hybrids) | the only group configured; HRR used if the client's first key share is different | the only group offered |
| Signatures ML-DSA-87 {0x0906}, nothing else | the only sigalg configured | the only sigalg offered |
| Certificates signed with ML-DSA-87 | own chain checked at startup, else it refuses to start | every certificate in the verified chain, root included, must have an ML-DSA-87 key and signature |
| No early data (0-RTT) | disabled; no tickets, no resumption | never resumes, so it never sends early data |
| Session MUST fail if any part isn't CNSA | checked in the handshake and again after it | checked again after the handshake, before a single HTTP byte is sent |

## Requirements

- Linux ≥ 5.6 (uses `openat2(2)`)
- OpenSSL ≥ 3.5 (tested with 3.5.10 LTS and 4.1.1). Ubuntu 24.04 and other
  distros that ship 3.0 need a newer OpenSSL, under a prefix.
- gcc or clang

## Build

```sh
make                                  # system OpenSSL, if it is >= 3.5
make OPENSSL=/opt/openssl-3.5         # OpenSSL installed under a prefix
```

The build fails at compile time if the headers are older than 3.5, and the
server refuses to start if the runtime library is older.

## Certificates

`mkcert.sh` makes a test PKI where everything is ML-DSA-87:

```sh
OPENSSL=/opt/openssl-3.5/bin/openssl ./mkcert.sh myhost.example
# -> ca.pem (give to clients), cert.pem, key.pem
```

For real use, get the certificate from your organisation's CNSA 2.0 PKI. The
profile also requires revocation information (CRL distribution points or
OCSP) in the certificate; that is a property of your PKI, not of this server.

## Run

```sh
cd /srv/www
pqhttpd -c /etc/pqhttpd/cert.pem -k /etc/pqhttpd/key.pem -p 8443
# as root, to bind 443, then drop to an unprivileged user:
sudo pqhttpd -c cert.pem -k key.pem -p 443 -u www-data
```

| option | |
|---|---|
| `-c FILE` | certificate chain (PEM), leaf first |
| `-k FILE` | ML-DSA-87 private key (PEM) |
| `-p PORT` | port (default 8443) |
| `-b ADDR` | bind address (default `::` dual-stack, falling back to `0.0.0.0` when IPv6 is off) |
| `-u USER` | drop to this user after binding and loading the key. **Required when started as root**; it refuses to run as root otherwise |
| `-n NUM` | max concurrent connections (default 64) |
| `-l` | directory listings when there is no `index.html` (off by default: 403) |
| `-d` | serve dotfiles (off by default: any path segment starting with `.` is 404, so `.git/`, `.env` etc. aren't exposed) |
| `-F` | FIPS-only: all crypto comes from the OpenSSL FIPS provider, or the server doesn't start |

Logs go to stderr, one line per handshake and per request.

## Clients

Browsers won't connect. They use hybrid X25519MLKEM768 and classical
certificates, which this profile forbids. Use **pqget** (below), or any client
built on OpenSSL ≥ 3.5 that offers ML-KEM-1024:

```sh
openssl s_client -connect host:8443 -CAfile ca.pem -groups MLKEM1024
curl --curves MLKEM1024 --cacert ca.pem https://host:8443/   # curl linked to OpenSSL >= 3.5
```

(Both were checked: OpenSSL 3.5.10 `s_client` and curl 8.23 built against it.)
Note that curl enforces only the key exchange you name. It would still accept
a classical certificate from a different server, which pqget won't.

## pqget, the client

```sh
pqget -C ca.pem https://host:8443/file.txt            # body to stdout
pqget -C ca.pem -o file.bin https://host:8443/big.bin  # atomic write to a file
pqget -C ca.pem -L -v https://host:8443/dir            # follow redirects, show TLS details
pqget -C ca.pem -I https://host:8443/                  # HEAD, print headers
```

| option | |
|---|---|
| `-C FILE` / `-P DIR` | trust anchors (default: the system store, which won't know your CNSA CA) |
| `-o FILE` | write to a temporary file, renamed to FILE only if every transfer succeeded; an existing FILE is never clobbered by a failed run |
| `-I` / `-i` | HEAD and print the header / include the header in the output |
| `-L` | follow redirects: https only, at most 10, dot segments resolved per RFC 3986 |
| `-f` | HTTP status ≥ 400 means no output and exit 4 |
| `-H 'Name: value'` | extra request field. CR/LF and control bytes are rejected, as are framing fields (Host, Content-Length, Transfer-Encoding, Connection…) |
| `-m SECS` | connect and per-read/write timeout (default 30) |
| `-F` | FIPS provider only |
| `-v` | connection, TLS, certificate and header details on stderr (escaped) |

Several URLs can be given; requests to the same host share one keep-alive
connection. If the server dropped an idle connection, pqget retries once on a
fresh one.

Exit status:

| code | meaning |
|---|---|
| 0 | success |
| 1 | usage or local error (bad URL, can't write output) |
| 2 | connection, TLS or certificate failure, including any server that isn't fully CNSA 2.0 |
| 3 | malformed or truncated HTTP response |
| 4 | HTTP error with `-f` |

**What it verifies:**
- The chain must lead to a trust anchor, in strict X.509 mode.
- The host name or IP address must match the certificate; there is no "insecure" switch.
- Every certificate in the chain, including the root, must be ML-DSA-87.
- After the handshake it re-checks the version, cipher suite, group, the server's
  handshake signature and ALPN.

The chain rule matters. Stock OpenSSL verification happily accepts an
ML-DSA-87 leaf signed by an ECDSA CA, and the tests prove pqget refuses it.

**How it reads responses** (RFC 9112, strictly):
- **Framing:** Content-Length, chunked (extensions and trailers allowed) or
  close-delimited. A close-delimited body counts only if the server ends it
  with a TLS close_notify, so truncation attacks are detected.
- **Rejected:** Transfer-Encoding together with Content-Length (smuggling),
  conflicting Content-Lengths, codings other than chunked, obs-fold in framing
  fields, NUL, bare CR, control bytes, malformed status lines, 101, heads over
  64 KB and more than 256 fields.
- **Interim responses:** 1xx responses are skipped, up to 10 of them.

## pqproxy, the explainer

`pqproxy/` holds a relay you put between a client and pqhttpd. It explains
every TLS record live in your browser as an animated diagram: the ML-KEM-1024
key shares, the ML-DSA-87 certificate and signature, and the encrypted
records. Given a key log, it decrypts them too. `pqproxy/pqvideo.py` turns a
captured session into a narrated video. See [pqproxy/README.md](pqproxy/README.md).

```sh
python3 pqproxy/pqproxy.py -l 9443 -u 127.0.0.1:8443   # then open http://127.0.0.1:8080/
pqget -C ca.pem https://localhost:9443/
```

## HTTP behaviour

Methods are GET, HEAD and OPTIONS. Other standard methods get 405 and unknown
ones get 501. Other features:

- persistent connections and pipelining (HTTP/1.1 by default, HTTP/1.0 with
  `Connection: keep-alive`), at most 1000 requests per connection
- origin-form, absolute-form and `OPTIONS *` request targets
- `If-Modified-Since` (all three HTTP date formats) and `If-None-Match: *`,
  which return 304
- `index.html` for directories, a 301 redirect to add the trailing slash
  (built from the normalised path, so it can't become an open redirect), and
  optional HTML listings that are escaped and sent with
  `Content-Security-Policy: default-src 'none'`
- `Content-Type` by extension (case-insensitive, last extension wins:
  html/htm, css, js/mjs, json, txt, md, csv, xml, svg, png, jpg/jpeg, gif,
  apng, bmp, webp, avif, ico, pdf, wasm, mp4, webm, ogv, mp3, m4a, ogg, opus,
  wav, woff/woff2, ttf, otf, zip, gz, tar, xhtml, jsonld, webmanifest;
  anything else is `application/octet-stream`), `X-Content-Type-Options:
  nosniff`, and `Last-Modified`
- subdirectories at any depth, with the same confinement and dotfile rules;
  only `index.html` (not `index.htm`) is used as a directory index

Not implemented, by design: request bodies (any `Content-Length > 0` gets 413
and any `Transfer-Encoding` gets 501, then the connection closes, so there's
nothing to smuggle), Range, ETag, compression, HTTP/2, virtual hosts and CGI.

Parsing is strict per RFC 9110/9112. The server returns 400 for any of these:
- obs-fold
- whitespace before `:`
- bare CR or NUL
- control characters
- a missing Host on HTTP/1.1, or more than one Host
- conflicting or invalid `Content-Length`
- a malformed request line

## Security design

- **Confinement:** every path is opened with `openat2(RESOLVE_BENEATH |
  RESOLVE_NO_MAGICLINKS)` relative to a handle on the starting directory. The
  kernel refuses `..`, absolute symlinks, relative symlinks that climb out, and
  `/proc` magic links. Before that, the request path is percent-decoded and
  normalised: it rejects `%2F`, `%00`, control bytes and `.`/`..` segments.
- Only regular files are opened for reading. Paths are stat'ed through `O_PATH`
  first, so FIFOs and device nodes are never opened (403). The file is then
  re-checked by device and inode against what was stat'ed.
- **Process isolation:** each connection runs in its own forked process, so a
  fault in one connection can't touch another.
- **Privileges:** it drops root (`setgroups`/`setgid`/`setuid`, verified
  irreversible) and sets `PR_SET_NO_NEW_PRIVS`. It's made non-dumpable with no
  core files, because it holds the private key.
- **Limits:** 10 s for the handshake, a 15 s read/write idle timeout, and a hard
  30 s to receive a request head. Heads are capped at 16 KB, the target at 8000
  bytes and fields at 100. Connections close with a lingering close.
- Log lines escape everything that isn't printable ASCII.
- Built with `-D_FORTIFY_SOURCE=3`, a stack protector, CET, PIE and full RELRO.

## Testing

```sh
make OPENSSL=/opt/openssl-3.5 test test-client   # release builds
make OPENSSL=/opt/openssl-3.5 test-asan          # both suites under ASan/UBSan
```

**Client suite** (`tests/run_client_tests.py`, 133 checks, or 131 without
`--fips-conf`):
- **Against pqhttpd:** downloads, redirects, keep-alive, atomic `-o`, `-f`,
  pipes, IP literals, FIPS mode and 30 parallel clients.
- **Policy, against `openssl s_server`** (an independent implementation)
  configured to break one rule at a time: TLS 1.2, X25519, P-384, both hybrids,
  ML-KEM-768, AES-128, ChaCha20, an ML-DSA-65 certificate, an ECDSA
  certificate, an ECDSA-signed ML-DSA-87 leaf, a wrong host name, a wrong IP,
  an expired certificate and an untrusted CA. Each is refused, and a compliant
  control server is accepted.
- **Responses, against `tests/mock_server`:** 69 checks, including
  truncation with and without close_notify, chunked edge cases,
  smuggling-style headers, 1xx handling, bad status lines, header limits,
  stale-connection retry, redirect loops and RFC 3986 resolution, and timeouts.

**Server suite:**

```sh
python3 tests/run_tests.py --server ./pqhttpd --openssl /opt/openssl-3.5/bin/openssl
```

This builds its own PKI and fixture tree and runs 213 end-to-end checks:
- the Content-Type of every known extension and its edge cases, and nested
  subdirectories (index, redirect, dotfiles, traversal)
- the TLS policy, including refusing TLS 1.2, X25519, P-384, every hybrid
  group, ML-KEM-512/768, AES-128, ChaCha20, ML-DSA-65 and classical sigalgs
- path traversal and symlink escapes
- malformed and smuggling-style requests
- pipelining, keep-alive, the 1000-request cap and conditional requests
- a 48 MB transfer checked with SHA-256
- 80 concurrent clients
- the 408, idle and 30 s timeouts
- refusing non-CNSA certificates at startup

Add `--quick` to skip the 60 s of timeout tests. `make asan` builds an
ASan/UBSan binary to run the same suite against.

`make fuzz` builds two libFuzzer harnesses:
- `tests/fuzz_parser.c` covers the server's request parser and path
  normaliser. It asserts that a normalised path never contains an empty, `.`
  or `..` segment, a leading `/`, a control byte or (by default) a dotfile,
  and that the Content-Type chosen for it is a header-safe `type/subtype`.
- `tests/fuzz_client.c` covers the client's whole response reader, URL parsing
  and redirect resolution. It asserts that body output never exceeds the input
  and that request targets are always clean.

## Compliance caveats

These are worth being clear about:

- **Profile status:** the profile this follows, draft-becker-cnsa2-tls-profile,
  is an NSA-authored Informational Internet-Draft, not an RFC. If it changes,
  re-check the table above.
- **Product validation:** National Security Systems need NIAP-validated and
  FIPS-validated products. These are small, tested programs, not validated
  products.
- **FIPS module:** `-F` makes all crypto come from the OpenSSL FIPS provider.
  The OpenSSL FIPS Provider has FIPS 140-3 certificate #5586 (November 2026),
  which covers ML-KEM and ML-DSA. For a validated configuration you must
  install exactly the provider version and build that the certificate's
  security policy lists. A FIPS provider you compiled yourself from another
  release is not validated.
- **PKI:** certificate issuance, revocation and key protection (for example
  an HSM) are outside these programs. pqget doesn't check revocation (CRL or
  OCSP) itself.
