# Cloudflare RFC 3161 Timestamp Authority

An [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) timestamp authority that runs entirely on
Cloudflare Workers: no servers, no containers.

**Looking for a production TSA?** Use [Sigstore's timestamp-authority](https://github.com/sigstore/timestamp-authority)
(cloud KMS signing, NTP clock monitoring, battle-tested), a commercial TSA, or a public one such as FreeTSA.
This project is for low-stakes, zero-ops use where a Workers-native service is convenient, and it says
plainly where it is weaker.

## What it does

- **RFC 3161 on the wire.** `POST` a DER `TimeStampReq` with `Content-Type: application/timestamp-query`
  to `/` or `/tsr`; get a DER `TimeStampResp`. Tokens are CMS SignedData, ECDSA P-256 / SHA-256, with
  SigningCertificateV2 (RFC 5816), random 128-bit serials, nonce echo, and a declared accuracy.
  Verify with stock OpenSSL.
- **Your own root.** A setup script creates a root CA and a TSA certificate (EKU `timeStamping`, critical).
  The root is not in public trust stores: verifiers pin its SHA-256 fingerprint, exactly as with FreeTSA.
  Nobody needs to buy a certificate.
- **Clock check.** Workers cannot send UDP, so NTP is out of reach. A cron trigger checks the Worker's clock
  every minute against NIST DAYTIME (TCP) and the TLS-authenticated `Date` headers of several large sites,
  each giving a 1-second interval; at least two must agree within the declared accuracy, and agreeing sources
  must outnumber disagreeing ones. If the check fails or is older than `CLOCK_MAX_AGE_S`, the TSA **refuses to
  sign** (`timeNotAvailable`) unless you set `CLOCK_FAIL_POLICY=annotate`.
- **Legacy JSON** (`POST /tsr` with a hex digest body) for clients from before 2026-11. Not RFC 3161; see
  [docs/LEGACY-JSON-TOKEN-FORMAT-2026-11-29.md](docs/LEGACY-JSON-TOKEN-FORMAT-2026-11-29.md).

## Where it is weaker than a server-based TSA

| | This Worker | Sigstore timestamp-authority |
|---|---|---|
| Signing key | Worker secret (readable by deployed code) | Cloud KMS / Tink |
| Clock | Workers clock, checked to **±1 s** over TCP/HTTPS | NTP-monitored, sub-second |
| Operations | none | a server you run |

Cloudflare publishes no clock-accuracy guarantee for Workers; the ±1 s figure is what the clock check can
actually verify. In the Workers runtime `Date.now()` does not advance while code runs: it returns the time of
the last I/O, so `genTime` typically reads a few milliseconds behind true time. A community measurement against
NIST's time.gov found Durable Object `Date.now()` about 0.5–25 ms behind
([Cloudflare Community, 2026-11-05](https://community.cloudflare.com/t/durable-object-date-now-receipt-behind-nist-https-server-send-timestamps/977577)),
well inside the declared ±1 s. Neither ECDSA P-256 nor Ed25519 is post-quantum.

## Deploy

```bash
npm install
# 1. Create your root and TSA certificate (keep root.key.enc + passphrase in your password manager)
scripts/tsa-root-ceremony.sh ~/tsa-ca
# 2. Install the TSA key and chain as secrets
npx wrangler secret put TSA_SIGNING_KEY  < ~/tsa-ca/tsa-YYYYMMDD.key
npx wrangler secret put TSA_CERT_CHAIN   < ~/tsa-ca/chain-YYYYMMDD.pem
# 3. Set your own policy OID in wrangler.jsonc (TSA_POLICY_OID; a 2.25.<uuid> OID needs no registration)
npx wrangler deploy
```

Settings (`wrangler.jsonc` vars): `TSA_POLICY_OID`, `TSA_ACCURACY_MS` (default 1000),
`CLOCK_FAIL_POLICY` (`refuse` | `annotate`), `CLOCK_MAX_AGE_S` (default 300),
`TIME_SOURCES` (comma list of `daytime://host` and `https://url`; defaults in `src/clock-check.ts`).

## Use

```bash
openssl ts -query -data file.pdf -sha256 -cert -out req.tsq
curl -s -H "Content-Type: application/timestamp-query" --data-binary @req.tsq https://YOUR-TSA/ -o resp.tsr
curl -s https://YOUR-TSA/certs/root.pem -o root.pem      # compare its fingerprint with /health, then pin it
openssl ts -verify -data file.pdf -in resp.tsr -CAfile root.pem
```

**Long-term verification.** TSA certificates are issued for 11 years and the signing key is rotated about
every 2 years (`scripts/tsa-root-ceremony.sh <dir> --rotate`); every certificate stays published. After a
certificate expires, verify as of the token's own time: `openssl ts -verify … -attime <genTime as Unix seconds>`.

## Endpoints

| Method | Path | |
|---|---|---|
| POST | `/`, `/tsr` (`application/timestamp-query`) | RFC 3161 |
| POST | `/tsr` (hex body) | legacy JSON |
| GET | `/certs/root.pem`, `/certs/tsa.pem`, `/certs/chain.pem` | certificates |
| GET | `/public-key` | legacy Ed25519 key |
| GET | `/health` | policy OID, accuracy, certificate fingerprints, last clock check |

## License

MIT

Built with love for all by infinitum nihil
