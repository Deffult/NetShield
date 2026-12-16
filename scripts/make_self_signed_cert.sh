#!/bin/sh
# Create a self-signed certificate for NetShield (testing / lab use). Browsers will warn: for real use install a certificate from your own CA.
# Usage: scripts/make_self_signed_cert.sh [hostname-or-ip ...]   (default: localhost 127.0.0.1)
set -eu
OUT="${NETSHIELD_CERT_DIR:-./certs}"
mkdir -p "$OUT"
[ $# -eq 0 ] && set -- localhost 127.0.0.1
SAN=""
for n in "$@"; do
  case "$n" in *[!0-9.]*) SAN="$SAN,DNS:$n" ;; *) SAN="$SAN,IP:$n" ;; esac
done
SAN="${SAN#,}"
umask 077
# A config file instead of `-addext`, which older OpenSSL and macOS LibreSSL do not support.
CFG="$(mktemp)"
trap 'rm -f "$CFG"' EXIT
cat > "$CFG" <<CONF
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = $1
[v3]
subjectAltName = $SAN
CONF
openssl req -x509 -newkey rsa:3072 -nodes -days 365 -sha256 -config "$CFG" -keyout "$OUT/netshield.key" -out "$OUT/netshield.crt"
echo "Created $OUT/netshield.crt and $OUT/netshield.key (valid 365 days, SAN: $SAN)"
echo "Start with:  NETSHIELD_TLS_CERT=$OUT/netshield.crt NETSHIELD_TLS_KEY=$OUT/netshield.key make run"