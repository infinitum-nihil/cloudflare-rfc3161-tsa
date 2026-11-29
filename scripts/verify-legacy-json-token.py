#!/usr/bin/env python3
"""
verify-legacy-json-token.py — check a legacy JSON token from tsa.infinitum-nihil.com outside the Worker.

Uses only the Python standard library plus the `openssl` command line (3.x), so the check does not
depend on any code of ours. The format is documented in docs/LEGACY-JSON-TOKEN-FORMAT-2026-11-29.md.

  verify-legacy-json-token.py <response.json> [--pubkey <pem-or-der>] [--hash <hex digest>]

<response.json> is the full JSON response: {"status", "token", "signature", "algorithm",
"tsa_certificate", and, for tokens issued from 2026-11, "signed_bytes_b64"}.

The signed bytes are:
  * signed_bytes_b64, decoded, when present (tokens from 2026-11 on); then they must also equal
  * the compact JSON serialisation of `token` with keys in this exact order:
    version, tsa_name, hash, timestamp, timestamp_ms, serial_number
    (JavaScript JSON.stringify of the object as the Worker built it; separators ',' and ':', no spaces).
For older tokens without signed_bytes_b64, the second form is the only one, and is reconstructed.

--pubkey pins the key to check against (recommended: the PEM from https://tsa.infinitum-nihil.com/public-key,
saved once). Without it, the key embedded in the response is used, and the script says so: that only proves
the response is self-consistent, not that our TSA issued it.
Exit code 0 = verified, 1 = not verified.
"""
import base64, json, os, subprocess, sys, tempfile

FIELD_ORDER = ["version", "tsa_name", "hash", "timestamp", "timestamp_ms", "serial_number"]

def fail(msg):
    print(f"NOT VERIFIED: {msg}")
    sys.exit(1)

def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__); sys.exit(1)
    path = args[0]
    pubkey_path = args[args.index("--pubkey") + 1] if "--pubkey" in args else None
    want_hash = args[args.index("--hash") + 1].lower() if "--hash" in args else None

    resp = json.load(open(path))
    if resp.get("status") != "granted":
        fail(f"status is {resp.get('status')!r}, not 'granted'")
    if resp.get("algorithm") != "Ed25519":
        fail(f"algorithm is {resp.get('algorithm')!r}, expected 'Ed25519'")
    token = resp["token"]
    if list(token.keys()) != FIELD_ORDER:
        fail(f"token fields are {list(token.keys())}, expected {FIELD_ORDER} in that order")
    reconstructed = json.dumps({k: token[k] for k in FIELD_ORDER}, separators=(",", ":"), ensure_ascii=False).encode()

    if "signed_bytes_b64" in resp:
        signed = base64.b64decode(resp["signed_bytes_b64"])
        if signed != reconstructed:
            fail("signed_bytes_b64 does not match the token fields it claims to cover")
    else:
        signed = reconstructed

    if want_hash and token["hash"].lower() != want_hash:
        fail(f"token covers hash {token['hash']}, not {want_hash}")

    with tempfile.TemporaryDirectory() as d:
        msg = os.path.join(d, "msg"); sig = os.path.join(d, "sig")
        open(msg, "wb").write(signed)
        open(sig, "wb").write(base64.b64decode(resp["signature"]))
        if pubkey_path:
            key, form = pubkey_path, ("PEM" if open(pubkey_path, "rb").read(5) == b"-----" else "DER")
        else:
            key = os.path.join(d, "pub.der"); form = "DER"
            open(key, "wb").write(base64.b64decode(resp["tsa_certificate"]))
            print("note: no --pubkey given; checking against the key embedded in the response (self-consistency only)")
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", key, "-keyform", form,
                            "-rawin", "-in", msg, "-sigfile", sig], capture_output=True, text=True)
        if r.returncode != 0:
            fail(f"Ed25519 signature check failed: {(r.stderr or r.stdout).strip()[:200]}")

    print(f"VERIFIED: hash {token['hash'][:16]}… signed at {token['timestamp']} (serial {token['serial_number']})")
    sys.exit(0)

if __name__ == "__main__":
    main()
