# Legacy JSON token format (tsa.infinitum-nihil.com, `POST /tsr` with a hex body)

Written 2026-11-29. Covers every JSON token issued since deployment 78ab7493 (2026-04-08).
This format is **not RFC 3161 on the wire**. It is kept so existing clients and stored tokens
stay checkable. New integrations should use the RFC 3161 DER interface instead.

## Signing key

- Algorithm: Ed25519 (RFC 8032). Not post-quantum.
- Public key: `GET https://tsa.infinitum-nihil.com/public-key` (PEM, SubjectPublicKeyInfo).
  The same key is returned in every response as `tsa_certificate` (base64 DER SPKI).
  Pin the key you fetched once; the embedded copy only shows the response is self-consistent.
- The key has not changed since 2026-04-08 and is not to be rotated or deleted without the
  operator's explicit decision. Until 2026-11 it was held in Workers KV; from 2026-11 it is a
  Worker secret (same key).

## Response

```json
{
  "status": "granted",
  "token": {
    "version": 1,
    "tsa_name": "Infinitum Nihil RFC 3161 TSA",
    "hash": "<the submitted hex digest, lower case from 2026-11>",
    "timestamp": "<ISO 8601 UTC, milliseconds>",
    "timestamp_ms": <same instant, Unix milliseconds>,
    "serial_number": "<hex string>"
  },
  "signature": "<base64 Ed25519 signature>",
  "signed_bytes_b64": "<base64 of exactly the bytes signed>",   // from 2026-11 only
  "algorithm": "Ed25519",
  "tsa_certificate": "<base64 DER SPKI of the Ed25519 public key>"
}
```

## Exactly which bytes are signed

The signature covers the UTF-8 bytes of JavaScript `JSON.stringify(token)` as the Worker built it:
the six `token` fields **in this order**, compact (no spaces), separators `,` and `:`:

```
{"version":1,"tsa_name":"Infinitum Nihil RFC 3161 TSA","hash":"…","timestamp":"…","timestamp_ms":…,"serial_number":"…"}
```

From 2026-11 the response also carries `signed_bytes_b64`, the signed bytes themselves, so a verifier
does not have to reproduce the serialisation. For older tokens, rebuild the string above from the stored
`token` (Python: `json.dumps(token_in_field_order, separators=(",", ":"), ensure_ascii=False)`).

Note for stores that re-serialise responses: Themis keeps `JSON.stringify(parsed response)`, which
preserves field order and values, so the rebuild above still yields the signed bytes.

## Changes in 2026-11 (all backward compatible)

| Field | Before | From 2026-11 |
|---|---|---|
| `serial_number` | Unix ms in hex (collided under concurrency) | 128 random bits, hex |
| `hash` | as submitted | lower-cased; only SHA-256/384/512 hex digests accepted |
| `signed_bytes_b64` | absent | present |
| `clock_check_warning` | absent | present only when the operator runs `CLOCK_FAIL_POLICY=annotate` and the clock check failed |
| HTTP `Content-Type` | `application/timestamp-reply` (wrong for JSON) | `application/json` |
| Clock | unchecked | signing refused (HTTP 503, `status: rejected`) when the clock check fails or is stale |

## Verifying outside our code

`scripts/verify-legacy-json-token.py <response.json> --pubkey public-key.pem [--hash <hex>]`
uses only the Python standard library and the `openssl` CLI. Exit 0 = verified.
