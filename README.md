# pqhttpd

A small static-file HTTP/1.1 server for Linux, written in C, that serves the
current working directory over TLS 1.3 restricted to NSA's **CNSA 2.0**
post-quantum suite. Nothing else is negotiable: a client that can't do
ML-KEM-1024 and ML-DSA-87 doesn't get a connection.

| CNSA 2.0 requirement (NSA CNSA 2.0 FAQ; draft-becker-cnsa2-tls-profile) | pqhttpd |
|---|---|
| TLS 1.3 only, never 1.2 or lower | min = max = TLS 1.3 |
| Cipher suite TLS_AES_256_GCM_SHA384 {0x13,0x02}, nothing else | the only suite configured |
| Key establishment ML-KEM-1024 {0x0202}, nothing else (no hybrids) | the only group configured; HRR used if the client's first key share is different |
| Signatures ML-DSA-87 {0x0906}, nothing else | the only sigalg configured |
| Server certificate signed with ML-DSA-87 | checked at startup for the leaf and every chain cert, else refuses to start |
| No early data (0-RTT) | disabled; no session tickets, no resumption at all |
| Session MUST fail if any part isn't CNSA | it fails in the handshake, and after it the negotiated version, suite, group and signature are checked again |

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
certificates, which this profile forbids. You need a client built on
OpenSSL ≥ 3.5 that offers ML-KEM-1024:

```sh
openssl s_client -connect host:8443 -CAfile ca.pem -groups MLKEM1024
curl --curves MLKEM1024 --cacert ca.pem https://host:8443/   # curl linked to OpenSSL >= 3.5
```

(Both were checked: OpenSSL 3.5.10 `s_client` and curl 8.23 built against it.)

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
- `Content-Type` by extension, `X-Content-Type-Options: nosniff`, and
  `Last-Modified`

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
python3 tests/run_tests.py --server ./pqhttpd --openssl /opt/openssl-3.5/bin/openssl
```

This builds its own PKI and fixture tree and runs 133 end-to-end checks:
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

`tests/fuzz_parser.c` is a libFuzzer harness for the request parser and path
normaliser. Besides memory safety, it asserts that a normalised path never
contains an empty, `.` or `..` segment, a leading `/`, a control byte or (by
default) a dotfile.

## Compliance caveats

These are worth being clear about:

- **Profile status:** the profile this follows, draft-becker-cnsa2-tls-profile,
  is an NSA-authored Informational Internet-Draft, not an RFC. If it changes,
  re-check the table above.
- **Product validation:** National Security Systems need NIAP-validated and
  FIPS-validated products. This is a small, tested program, not a validated
  product.
- **FIPS module:** `-F` makes all crypto come from the OpenSSL FIPS provider.
  The OpenSSL FIPS Provider has FIPS 140-3 certificate #5586 (November 2026),
  which covers ML-KEM and ML-DSA. For a validated configuration you must
  install exactly the provider version and build that the certificate's
  security policy lists. A FIPS provider you compiled yourself from another
  release is not validated.
- **PKI:** certificate issuance, revocation and key protection (for example
  an HSM) are outside this program.
