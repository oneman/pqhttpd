#!/bin/sh
# Capture one real pqget -> pqhttpd connection through pqproxy, decrypted with
# a key log, and (optionally) render it as a video.
#
#   OPENSSL=/opt/openssl-3.5-keylog pqproxy/demo.sh [out-dir]
#
# OPENSSL is an OpenSSL >= 3.5 prefix built with `enable-sslkeylog`, and
# pqhttpd/pqget must be built against it (make OPENSSL=$OPENSSL), so that
# pqget writes the SSLKEYLOGFILE the proxy decrypts with.  Without it the
# capture still works, but encrypted records are explained from their sizes.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
out=${1:-pqproxy-demo}
OPENSSL=${OPENSSL:?set OPENSSL to the OpenSSL prefix pqhttpd and pqget were built with}
export LD_LIBRARY_PATH="$OPENSSL/lib:$OPENSSL/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

mkdir -p "$out/www" "$out/pki"
out=$(cd "$out" && pwd)
( cd "$out/pki" && OPENSSL="$OPENSSL/bin/openssl" "$root/mkcert.sh" localhost >/dev/null )
printf '<!doctype html>\n<title>pqhttpd</title>\n<h1>Hello, post-quantum world</h1>\n' > "$out/www/index.html"
rm -f "$out/keys.txt" "$out/trace.jsonl"

port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
SPORT=$(port); PPORT=$(port)
asroot=""; [ "$(id -u)" = 0 ] && { asroot="-u nobody"; chmod -R a+rX "$out"; }

( cd "$out/www" && exec "$root/pqhttpd" -c "$out/pki/cert.pem" -k "$out/pki/key.pem" \
    -b 127.0.0.1 -p "$SPORT" $asroot 2>"$out/pqhttpd.log" ) &
spid=$!
python3 "$here/pqproxy.py" -l "127.0.0.1:$PPORT" -u "127.0.0.1:$SPORT" --no-ui \
    --keylog "$out/keys.txt" --trace "$out/trace.jsonl" 2>"$out/pqproxy.log" &
ppid=$!
trap 'kill $spid $ppid 2>/dev/null || true' EXIT
sleep 1

SSLKEYLOGFILE="$out/keys.txt" "$root/pqget" -C "$out/pki/ca.pem" "https://localhost:$PPORT/" >/dev/null
sleep 1.5      # let the proxy write the close event
kill $ppid; wait $ppid 2>/dev/null || true
cat "$out/pqproxy.log"
echo
echo "trace: $out/trace.jsonl"
grep -q '"decrypted":true' "$out/trace.jsonl" || \
    echo "note: nothing was decrypted; is $OPENSSL built with enable-sslkeylog?"
echo "watch it:  python3 $here/pqproxy.py --replay $out/trace.jsonl   (then open http://127.0.0.1:8080/)"
echo "video:     python3 $here/pqvideo.py $out/trace.jsonl -o $out/pqproxy.mp4 [--voice-dir DIR]"
