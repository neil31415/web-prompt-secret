#!/bin/sh
# Compare the certificate a host presents with a pin recorded out of band.
# Usage: check-unlock-fp.sh HOST PORT PINFILE
# PINFILE is the fingerprint file this tool writes (cert_sha256=AA:BB:...),
# or a single line that is the colon-separated SHA-256 fingerprint.
# Prints "match" or "mismatch". Does not print the certificate or the key.
set -eu

if [ "$#" -ne 3 ]; then
  echo "usage: check-unlock-fp.sh HOST PORT PINFILE" >&2
  exit 2
fi

HOST=$1
PORT=$2
PINFILE=$3

expected=$(awk -F= 'tolower($1)=="cert_sha256" { gsub(/[[:space:]]/, "", $2); print toupper($2); exit }' "$PINFILE")
if [ -z "$expected" ]; then
  expected=$(tr -d '[:space:]' < "$PINFILE" | tr '[:lower:]' '[:upper:]')
fi

got=$(openssl s_client -connect "${HOST}:${PORT}" -servername "$HOST" </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256 \
  | awk -F= '{ gsub(/[[:space:]]/, "", $2); print toupper($2) }')

if [ -n "$got" ] && [ "$got" = "$expected" ]; then
  echo match
  exit 0
fi
echo mismatch
exit 1
