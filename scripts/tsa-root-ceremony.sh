#!/usr/bin/env bash
#
# tsa-root-ceremony.sh — create the TSA's own root CA and its RFC 3161 signing certificate.
#
# Run by the operator, by hand. Nothing here is sent anywhere.
#
#   root:  ECDSA P-384, self-signed, 25 years. Its private key is written ENCRYPTED
#          (AES-256, passphrase prompted) to root.key.enc. Store root.key.enc and its
#          passphrase in your password manager (e.g. Bitwarden); after that, this machine
#          does not need it until the next TSA certificate is issued (about every 2 years).
#   TSA:   ECDSA P-256, 11-year certificate, EKU id-kp-timeStamping (critical).
#          The key is rotated every 2 years (re-run with --rotate); the long certificate
#          lifetime keeps old tokens verifiable with `openssl ts -verify` until then, and
#          `-attime <genTime>` verifies them after it.
#
# Usage:
#   scripts/tsa-root-ceremony.sh <output-dir>             # first run: new root + TSA cert
#   scripts/tsa-root-ceremony.sh <output-dir> --rotate    # new TSA key/cert under the existing root
#                                                          # (needs root.pem and root.key.enc in <output-dir>)
#
# Outputs in <output-dir>:
#   root.pem         root certificate (public; publish and pin by fingerprint)
#   root.key.enc     root private key, encrypted (password manager, then off this machine)
#   tsa-YYYYMMDD.key TSA private key, PKCS#8 PEM (goes into the Worker secret TSA_SIGNING_KEY)
#   tsa-YYYYMMDD.pem TSA certificate (public)
#   chain-YYYYMMDD.pem  TSA cert + root (goes into the Worker secret TSA_CERT_CHAIN)
#
set -euo pipefail

OUT="${1:?usage: $0 <output-dir> [--rotate]}"
MODE="${2:-new}"
ORG="infinitum nihil"
STAMP="$(date -u +%Y%m%d)"

command -v openssl >/dev/null || { echo "openssl not found" >&2; exit 1; }
mkdir -p "$OUT"
cd "$OUT"

if [[ "$MODE" == "new" ]]; then
  if [[ -e root.pem || -e root.key.enc ]]; then
    echo "refusing: $OUT already holds a root (root.pem/root.key.enc). Use --rotate, or choose a new directory." >&2
    exit 1
  fi
  echo "== Generating root key (ECDSA P-384). You will be asked for a passphrase to encrypt it."
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -aes-256-cbc -out root.key.enc
  echo "== Self-signing the root certificate (25 years). Enter the same passphrase."
  openssl req -x509 -new -key root.key.enc -sha384 -days 9131 \
    -subj "/O=${ORG}/CN=${ORG} Timestamp Root CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -out root.pem
elif [[ "$MODE" == "--rotate" ]]; then
  [[ -e root.pem && -e root.key.enc ]] || { echo "refusing: --rotate needs root.pem and root.key.enc in $OUT" >&2; exit 1; }
else
  echo "unknown option: $MODE" >&2; exit 1
fi

if [[ -e "tsa-${STAMP}.key" ]]; then
  echo "refusing: tsa-${STAMP}.key already exists; not overwriting a signing key." >&2
  exit 1
fi

echo "== Generating TSA signing key (ECDSA P-256, unencrypted PKCS#8: it goes into a Worker secret)."
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "tsa-${STAMP}.key"
openssl req -new -key "tsa-${STAMP}.key" -subj "/O=${ORG}/CN=${ORG} RFC 3161 TSA ${STAMP}" -out "tsa-${STAMP}.csr"
cat > "tsa-${STAMP}.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,timeStamping
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
echo "== Signing the TSA certificate with the root (11 years). Enter the root passphrase."
openssl x509 -req -in "tsa-${STAMP}.csr" -CA root.pem -CAkey root.key.enc -CAcreateserial \
  -days 4018 -sha384 -extfile "tsa-${STAMP}.ext" -out "tsa-${STAMP}.pem"
cat "tsa-${STAMP}.pem" root.pem > "chain-${STAMP}.pem"
rm -f "tsa-${STAMP}.csr" "tsa-${STAMP}.ext"

echo "== Checking the result"
openssl verify -CAfile root.pem -purpose timestampsign "tsa-${STAMP}.pem"
openssl x509 -in "tsa-${STAMP}.pem" -noout -ext extendedKeyUsage | grep -q "critical" \
  || { echo "ERROR: extendedKeyUsage is not critical" >&2; exit 1; }

echo
echo "Root SHA-256 fingerprint (publish this; verifiers pin it):"
openssl x509 -in root.pem -noout -fingerprint -sha256
echo "TSA certificate SHA-256 fingerprint:"
openssl x509 -in "tsa-${STAMP}.pem" -noout -fingerprint -sha256
echo
echo "Next:"
echo "  1. Store root.key.enc and its passphrase in Bitwarden."
echo "  2. Tell the TSA session the output directory; it installs tsa-${STAMP}.key and chain-${STAMP}.pem"
echo "     as Worker secrets at deploy time (no key material is printed)."
