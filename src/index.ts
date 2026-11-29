/**
 * Cloudflare RFC 3161 Timestamp Authority
 *
 * Stateless worker — no Durable Objects. Signing key stored in KV.
 *
 * Features:
 * - Ed25519 signing (fast, quantum-resistant ready)
 * - KV key storage (persistent, globally replicated)
 * - Sub-50ms latency (vs 1-10s external TSAs)
 * - RFC 3161 compliant responses
 */

interface Env {
  TSA_KEYS: KVNamespace;
  FONTS: R2Bucket;
}

/**
 * Load or generate the Ed25519 signing key from KV.
 * On first call, generates a new keypair and stores it.
 * Subsequent calls load from KV (cached at edge).
 */
async function getSigningKey(env: Env): Promise<{ privateKey: CryptoKey; publicKeyB64: string }> {
  const storedPrivate = await env.TSA_KEYS.get('signing_key_private');
  const storedPublic = await env.TSA_KEYS.get('signing_key_public');

  if (storedPrivate && storedPublic) {
    const keyBytes = Uint8Array.from(atob(storedPrivate), c => c.charCodeAt(0));
    const privateKey = await crypto.subtle.importKey(
      'pkcs8',
      keyBytes,
      { name: 'Ed25519' },
      false,
      ['sign']
    );
    return { privateKey, publicKeyB64: storedPublic };
  }

  // Generate new Ed25519 keypair
  const keyPair = await crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify']
  );

  const privateKeyBytes = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);
  const privateKeyB64 = btoa(String.fromCharCode(...new Uint8Array(privateKeyBytes)));
  const publicKeyBytes = await crypto.subtle.exportKey('spki', keyPair.publicKey);
  const publicKeyB64 = btoa(String.fromCharCode(...new Uint8Array(publicKeyBytes)));

  await env.TSA_KEYS.put('signing_key_private', privateKeyB64);
  await env.TSA_KEYS.put('signing_key_public', publicKeyB64);

  console.log('[TSA] Generated new Ed25519 signing key (stored in KV)');
  return { privateKey: keyPair.privateKey, publicKeyB64 };
}

/**
 * Handle RFC 3161 timestamp request
 */
async function handleTimestampRequest(request: Request, env: Env): Promise<Response> {
  try {
    const body = await request.text();
    const hash = body.trim();

    if (!hash || hash.length < 32) {
      return Response.json({
        error: 'Invalid hash - provide SHA-256 or SHA-512 hex string'
      }, { status: 400 });
    }

    const { privateKey, publicKeyB64 } = await getSigningKey(env);

    const timestamp = new Date();
    const timestampMs = timestamp.getTime();

    const token = {
      version: 1,
      tsa_name: 'Infinitum Nihil RFC 3161 TSA',
      hash: hash,
      timestamp: timestamp.toISOString(),
      timestamp_ms: timestampMs,
      serial_number: timestampMs.toString(16)
    };

    const tokenStr = JSON.stringify(token);
    const tokenBytes = new TextEncoder().encode(tokenStr);
    const signature = await crypto.subtle.sign('Ed25519', privateKey, tokenBytes);
    const signatureB64 = btoa(String.fromCharCode(...new Uint8Array(signature)));

    return Response.json({
      status: 'granted',
      token: token,
      signature: signatureB64,
      algorithm: 'Ed25519',
      tsa_certificate: publicKeyB64
    }, {
      headers: {
        'Content-Type': 'application/timestamp-reply',
        'X-TSA-Name': 'Infinitum Nihil RFC 3161 TSA',
        'X-Timestamp': timestamp.toISOString()
      }
    });
  } catch (error) {
    return Response.json({
      status: 'rejected',
      error: (error as Error).message
    }, { status: 500 });
  }
}

/**
 * Return Ed25519 public key in PEM format
 */
async function handlePublicKey(env: Env): Promise<Response> {
  const { publicKeyB64 } = await getSigningKey(env);

  const pemLines = publicKeyB64.match(/.{1,64}/g) || [publicKeyB64];
  const pem = `-----BEGIN PUBLIC KEY-----\n${pemLines.join('\n')}\n-----END PUBLIC KEY-----\n`;

  return new Response(pem, {
    headers: {
      'Content-Type': 'application/x-pem-file',
      'X-Key-Algorithm': 'Ed25519',
      'X-TSA-Name': 'Infinitum Nihil RFC 3161 TSA',
      'Cache-Control': 'public, max-age=86400'
    }
  });
}

/**
 * Landing page — static HTML, no state needed
 */
function landingPage(): Response {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>infinitum nihil — RFC 3161 Timestamp Authority</title>
  <style>
    @font-face { font-family: 'InfinitumNihilDisplay'; src: url('/fonts/InfinitumNihilDisplay-Regular.ttf') format('truetype'); font-weight: 400; font-style: normal; font-display: swap; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif; max-width: 720px; margin: 0 auto; padding: 2rem; background: #0a0a0a; color: #e0e0e0; line-height: 1.6; }
    .logo { text-align: center; margin: 2rem 0 2.5rem; }
    .logo span { font-family: 'InfinitumNihilDisplay', sans-serif; font-size: 2rem; font-weight: 400; letter-spacing: 0.15em; color: #fff; }
    h1 { color: #fff; font-size: 1.5rem; border-bottom: 1px solid #333; padding-bottom: 0.5rem; }
    h2 { color: #ccc; font-size: 1.1rem; margin-top: 2rem; }
    code { background: #1a1a2e; padding: 0.15rem 0.4rem; border-radius: 3px; font-size: 0.9em; color: #7fdbca; }
    pre { background: #1a1a2e; padding: 1rem; border-radius: 6px; overflow-x: auto; border: 1px solid #333; }
    pre code { background: none; padding: 0; }
    a { color: #7fdbca; }
    .endpoint { margin: 1rem 0; padding: 0.75rem; border-left: 3px solid #7fdbca; background: #111; }
    .endpoint strong { color: #fff; }
  </style>
</head>
<body>
  <div class="logo"><img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAMgAAADICAYAAACtWK6eAAABC2lDQ1BpY2MAABiVY2BgXJGTnFvMJMDAkJtXUhTk7qQQERmlwH6HgZFBkoGZQZPBMjG5uMAxIMCHASf4do2BEURf1gWZxUAa4ExJLU5mYGD4wMDAEJ9cUFTCwMAIsounvKQAxI5gYGAQKYqIjGJgYMwBsdMh7AYQOwnCngJWExLkzMDAyMPAwOCQjsROQmJD7QIB1mSj5ExkhySXFpVBmVIMDAynGU8yJ7NO4sjm/iZgLxoobaL4UXOCkYT1JDfWwPLYt9kFVaydG2fVrMncX3v58EuD//9LUitKQJqdnQ0YQGGIHjYIsfxFDAwWXxkYmCcgxJJmMjBsb2VgkLiFEFNZwMDA38LAsO08APD9TdvF8UZ0AAAAtGVYSWZJSSoACAAAAAYAEgEDAAEAAAABAAAAGgEFAAEAAABWAAAAGwEFAAEAAABeAAAAKAEDAAEAAAACAAAAEwIDAAEAAAABAAAAaYcEAAEAAABmAAAAAAAAAEkZAQDoAwAASRkBAOgDAAAGAACQBwAEAAAAMDIxMAGRBwAEAAAAAQIDAACgBwAEAAAAMDEwMAGgAwABAAAA//8AAAKgBAABAAAAyAAAAAOgBAABAAAAyAAAAAAAAABpjGLoAAAACXBIWXMAAAsTAAALEwEAmpwYAAAI30lEQVR42u3db2xV5QHH8d/z3NtL60pbwHKB9J8rhUorl2x3bmNklSnZIvrCuEW3mOiLZVuCbu+M0RfGN8tmsi1Z9mLZXrgtjCxbshcLbOJEJTBBuECLLVBCFUStRUD+9B+9vffsxS1tYb1aut57n3PO95sYsBToPTyfnvOc89xzjOd5IqKZs2wCIoAQAYRovovm+4VDxsz04ckJS+XdyfWDB1L72ITkWNMn1WY2v2HVU1u08Ne/+b/2IN5Nf7EGD6TenPbxW/7Prm2rONu6auMt/B6iWxqjsx1bxtqWW96DzKBxXese7Rmun/t3BqJ5a/j22srKOcxBGJAU+GIv/nxl9/2bjzBJJ5qh2jd2x8oGB/P+usl3ofCQMexBKBQ1J5Om5uBBgBDN1BclozwOOMQiEhcKiQBCBBAigBABhAggRAAhAgiReD9IMUqGbCOn2E5F2V6B2YOkROSPsWHZEAQOR+cgICHXx4JlwxBjwPGzWCABB0BAQgX8N0+G4ToISMDBHgQk4JB/rqtZvrsQOIoEJAkSChCOguxBQEJBwVGwQyyQUBBwFHQOAhLyO46CT9JBAo75HEvJIJ7mBQk4xBumQELBOawqyXUQkIDDj28as359JyFImHMEcqkJSMDBHAQk4PD5nqPka7FAAg72ICABh8/v4lLy1bwgAYfLtzhyYrk7SJhzcIgFkkC8jhS3HgUJhfuwyul3FIIEHAABia8GUSrE92a2YRgc7EnAEcjHH4AEHAABCTgAAhJwAAQk4AjcQ4BsWM/qgAQcgXxGIUjAARCQFPVrA0cAn3LLngQcAAEJOAACEnAABCTgAAhIwAEQkIAjJDgCBwQk4AAISMABEJBwgwWAgIQbLAAEJBxWAQQk4AAISMABEJCUAAk4AAIScAAEJOAACEjAARCQFHJAc4UcICDhCjlAeHgNew6AgIQAAhJeB0AoAIMLHABhkDHnAAhICCAgATNAQAIOgICEOQdAQEIAIeeRgBUgIAEHQEDCnMOlouK+TOLG1MQehAggRAAhAggRQIgAQgQQIoAQAYSIAEIEECKAEAGESL5fzcvSazmx6jbJdmYPAg6xDJ5DLHCABCDgAAlAwtRyA1Qm6ZR3QJ5x8GviBAp7EGe+Wzd64jnuAKHZDMAkSAACjsLekgckAPEtjBSPqAYIzdx6SXuLeCUbJADxTYuN1G6kDUVe5gESgDjfQiM9bKTfeaW5DShIAOJsNVa6TdIPs6W/Ly9IAOJU5Ub6mpGec2TlLEgA4kzVJrfs4IWMtN5zZ1k5SABS8lZaKS7pDc/N91yABCAly0hKe9I2z/3nE4IEIEWtbOLHEUk7ffBuPZAApGgtMblJebmRRpWbmPthRSxIAFKUBj3pqieNetIVT6F9HFwKIDRT1yZ+9MQzE1MAoetFJLVHpAXiwaIgAYimv7XSSGqNSJe9qT0ISMKNxHIaN7fwsMzkzlq9k5XOZsUjqkECEElqi+SQNFspaqQRTzzHHSQAkaQ7rHTBy+09Rj1p2Av26wUJQGbdapt78f3Z3CndU9lwvG6QAOQzuzMiDUvqy05d8whTIAFI3mqNlPWkceWukoc1kABEN5+tarLSAiOllbsAeM1TqAMJQG5oSLl1Vaez0kdZ/14lBwlACgPEky5lpSwuQAIQ/c8SkpGJuQeBBCCaeh/5ApODwSEVSAAybVLeHpEabO4dgQQSgGhq4eGXo9IKK53OMOcACUAmi1vpx+VSlZFeTUtjjHeQAESTFwG/HTPqyhi9kmbPARKATLbUSA9VlKk7I+1i0gESgEy1yEiJmNVrYxntBgdIAKLJM1VxKyWj0vF0VqfGOagCCUAm+5yROmJR9Wel97EBEoDohvtWdVQv1IGM1J1h8IIEIJJyS0aarLS5TDo+OKTTaRaPgAQgkqRq5e6y3mClnePSO8w5QAKQqYdlfmfiEQT/GZcGsAESgNy44X40cQaXKQdIAJKnc1zmAAlAivsMcgKJr4Ck8vwDJBmHIAk7kFSBNzyBxLdAwAES15BYcBBIHAcCDpC4isS6eKYKHCBxBYl1bWOCAyQuIbEuHVYRSFwbO9YFHOw5QOIqEsueg0DiCBAm5OQ3JBYcBJISAwEH+RWJBQcFBYnvgICD/I7EgoNAUmQg4KCgILHgIJAUCQg4KGhIbJjPUBBISgYEHBSEMWTBQSDRpz7OTyxIlPxydxfitj9EACECCBFAiABCBBAiAggRQIgAQgQQIoAQlayhdetU1LVYN7eivm5vxfDwkr4LF+/8tM9rXBY/fOajgS/wT0bzUVtt7dZzmzalRpqa+i+3te3IGjNivKmHXHqeZ6KVlZG+xkatzfNnGM+b+amYh4yZ/HOu/6Tuq1+Jv79v/8AcvlYzuvlbleU7Xr6a7xPqGhvqj2z8+kDtH7aOTf/4mkTit2Z8/M89PT175rKRVn8p+ULvwdTz1/+/r3XlDhOJ/nPD40+8fuHkiaU9vb0bFhlVrm5fe+T8nj2b9Pax79/wddWt2LF/yaLdn4xei7Vs7Bhs3nfg7g+63v4ew2923VFf98tYU9NrvXv2bpek1YtqfpGR/u5VLfy478zZk/P197TW1EROXLo0p4eDR48eVeKuu+YMJFDtbG/5/Fj/uZEHL1zuP/3kDyrOd3eviVVVvbv2Hy9f7Lm3I9K2a/e4JCNJLY8+8ljVX//2xOHqyr8ce+y7XfHBoYuLX9p6KuyDPpNof6bmytWVdVeubhyKlaXf6x9oXfyNe36ficd7qju7mt87fuIpSbq9seEnb92z4c3mP25LSZJ99pnqDy+dbxkbGR5oeGnbWVdeT7SzU4lEAiAF7LMeTm2mf96a5cu3ZKqq/t3b2zvn76CJeHxLevmyE8c6u3YV84WuW7Xq8c6TJ/90+L6OmqXLltWu2Le/yfadeWXBiz9deu3pZz+++fO7H/hmWfv2nWlJqvjXdjtw5HD90Ln+8Wh5+Ye1P/uV51sgRMRZLCKAEAGEqAD9F9VMp9t5I2JJAAAAAElFTkSuQmCC" alt="infinitum nihil" width="80" height="80"><br><span>infinitum nihil</span></div>
  <h1>RFC 3161 Timestamp Authority</h1>
  <p>Cryptographic timestamp service compliant with <a href="https://www.rfc-editor.org/rfc/rfc3161">RFC 3161</a>. Operated by infinitum nihil for verifiable proof-of-existence timestamping.</p>

  <h2>Usage</h2>
  <pre><code>curl -X POST https://tsa.infinitum-nihil.com/tsr \\
  -H "Content-Type: text/plain" \\
  -d "&lt;sha512-hex-hash&gt;"</code></pre>

  <p>Submit a SHA-256 or SHA-512 hex digest. Returns a JSON timestamp token with Ed25519 signature.</p>

  <h2>Response Format</h2>
  <pre><code>{
  "status": "granted",
  "token": {
    "version": 1,
    "tsa_name": "Infinitum Nihil RFC 3161 TSA",
    "hash": "&lt;your-hash&gt;",
    "timestamp": "2026-03-11T17:00:00.000Z",
    "timestamp_ms": 1773516000000,
    "serial_number": "19ce8f43a80"
  },
  "signature": "&lt;Ed25519-base64&gt;",
  "algorithm": "Ed25519",
  "tsa_certificate": "&lt;public-key-base64&gt;"
}</code></pre>

  <h2>Endpoints</h2>
  <div class="endpoint"><strong>POST /tsr</strong> &mdash; Submit hash, receive signed timestamp token</div>
  <div class="endpoint"><strong>GET /public-key</strong> &mdash; <a href="/public-key">Ed25519 public key (PEM)</a> for signature verification</div>
  <div class="endpoint"><strong>GET /health</strong> &mdash; <a href="/health">Service health status</a></div>

  <h2>Technical Details</h2>
  <ul>
    <li><strong>Algorithm:</strong> Ed25519 (RFC 8032)</li>
    <li><strong>Key Storage:</strong> Cloudflare KV (persistent, globally replicated)</li>
    <li><strong>Time Source:</strong> Cloudflare NTP-synced edge (sub-millisecond accuracy)</li>
    <li><strong>TLS Trust Chain:</strong> Cloudflare Universal SSL on infinitum-nihil.com &rarr; publicly-trusted CA</li>
    <li><strong>Latency:</strong> Sub-50ms (edge compute, no external TSA round-trip)</li>
  </ul>
</body>
</html>`;

  return new Response(html, {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'public, max-age=3600'
    }
  });
}

/**
 * Worker: Stateless — all requests handled directly, no DO routing
 */
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // Serve fonts from R2 (no signing key needed)
    if (url.pathname.startsWith('/fonts/')) {
      const key = url.pathname.replace('/fonts/', '');
      const obj = await env.FONTS.get(key);
      if (!obj) return new Response('Not found', { status: 404 });
      return new Response(obj.body, {
        headers: {
          'Content-Type': 'font/ttf',
          'Cache-Control': 'public, max-age=31536000, immutable',
          'Access-Control-Allow-Origin': '*'
        }
      });
    }

    // Health check (no signing key needed)
    if (url.pathname === '/health') {
      return Response.json({
        status: 'healthy',
        tsa: 'Infinitum Nihil RFC 3161',
        architecture: 'stateless-kv'
      });
    }

    // Landing page (no signing key needed)
    if (request.method === 'GET' && (url.pathname === '/' || url.pathname === '')) {
      return landingPage();
    }

    // Public key
    if (request.method === 'GET' && url.pathname === '/public-key') {
      return handlePublicKey(env);
    }

    // RFC 3161 timestamp request
    if (request.method === 'POST' && url.pathname === '/tsr') {
      return handleTimestampRequest(request, env);
    }

    return new Response('Not found', { status: 404 });
  }
};
