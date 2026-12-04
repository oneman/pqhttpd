#!/bin/sh
# Create a test PKI for pqhttpd, everything ML-DSA-87 (CNSA 2.0):
#   ca.pem / ca.key       self-signed test CA (give ca.pem to clients)
#   cert.pem / key.pem    server certificate signed by the CA, and its key
#
# usage: ./mkcert.sh [hostname]        (default: localhost)
# Needs OpenSSL >= 3.5; set OPENSSL=/path/to/openssl to pick a binary.
# For production use a certificate from your organisation's CNSA 2.0 PKI.
set -eu

OPENSSL=${OPENSSL:-openssl}
HOST=${1:-localhost}
DAYS=${DAYS:-365}

case "$HOST" in
    *[!A-Za-z0-9.-]*|"") echo "mkcert.sh: invalid hostname: $HOST" >&2; exit 2 ;;
esac

if ! "$OPENSSL" list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA-87'; then
    echo "mkcert.sh: $OPENSSL does not support ML-DSA-87 (OpenSSL >= 3.5 needed)" >&2
    exit 1
fi

umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

cat > "$tmp/ca.ext" <<EOF
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

SAN="DNS:$HOST"
[ "$HOST" = localhost ] || SAN="$SAN, DNS:localhost"
SAN="$SAN, IP:127.0.0.1, IP:::1"

cat > "$tmp/srv.ext" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = $SAN
EOF

"$OPENSSL" genpkey -algorithm ML-DSA-87 -out ca.key
"$OPENSSL" req -new -key ca.key -subj "/CN=pqhttpd test CA" -out "$tmp/ca.csr"
"$OPENSSL" x509 -req -in "$tmp/ca.csr" -key ca.key -days "$DAYS" \
    -extfile "$tmp/ca.ext" -out ca.pem 2>/dev/null

"$OPENSSL" genpkey -algorithm ML-DSA-87 -out key.pem
"$OPENSSL" req -new -key key.pem -subj "/CN=$HOST" -out "$tmp/srv.csr"
"$OPENSSL" x509 -req -in "$tmp/srv.csr" -CA ca.pem -CAkey ca.key \
    -CAcreateserial -CAserial "$tmp/ca.srl" -days "$DAYS" \
    -extfile "$tmp/srv.ext" -out cert.pem 2>/dev/null

chmod 600 ca.key key.pem
chmod 644 ca.pem cert.pem
"$OPENSSL" verify -CAfile ca.pem cert.pem
echo "created ca.pem (trust anchor for clients), cert.pem and key.pem for $HOST"
