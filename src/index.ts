/**
 * Cloudflare RFC 3161 Timestamp Authority
 *
 * Two request formats on one Worker:
 *  1. RFC 3161 DER (standard): POST / or /tsr with Content-Type: application/timestamp-query.
 *     ECDSA P-256 TSA certificate issued by the operator's own root; verify with `openssl ts -verify`.
 *  2. Legacy JSON (pre-2026-11 clients): POST /tsr with a hex digest body. Ed25519 signature over
 *     the exact bytes returned in `signed_bytes_b64`. Not RFC 3161 on the wire; kept for continuity.
 *
 * Stateless: no Durable Objects. Keys come from Worker secrets; the legacy Ed25519 key falls back
 * to KV (where it lived until 2026-11) if its secrets are not set, and says so in logs and /health.
 */
import { handleDerRequest, derRejection, type DerTsaConfig } from './der-tsa';
import { CLOCK_STATUS_KEY, DEFAULT_TIME_SOURCES, clockGateReason, readClockStatus, resetClockCache, runClockCheck } from './clock-check';

interface Env {
  TSA_KEYS: KVNamespace;
  FONTS: R2Bucket;
  // Legacy JSON path (Ed25519), Worker secrets: base64 PKCS#8 private key and base64 SPKI public key.
  LEGACY_ED25519_PKCS8_B64?: string;
  LEGACY_ED25519_SPKI_B64?: string;
  // DER path, Worker secrets.
  TSA_SIGNING_KEY?: string;   // ECDSA P-256 PKCS#8 PEM
  TSA_CERT_CHAIN?: string;    // TSA cert PEM, then root PEM
  // DER path, wrangler vars.
  TSA_POLICY_OID?: string;
  TSA_ACCURACY_MS?: string;
  // Clock check, wrangler vars.
  CLOCK_FAIL_POLICY?: string;   // 'refuse' (default) or 'annotate'
  CLOCK_MAX_AGE_S?: string;     // default 300
  TIME_SOURCES?: string;        // comma-separated; default DEFAULT_TIME_SOURCES
}

function timeSources(env: Env): string[] {
  return (env.TIME_SOURCES ? env.TIME_SOURCES.split(',') : DEFAULT_TIME_SOURCES).map(s => s.trim()).filter(Boolean);
}

function accuracyMs(env: Env): number {
  const n = Number(env.TSA_ACCURACY_MS ?? '1000');
  return Number.isFinite(n) && n > 0 ? n : 1000;
}

/**
 * Clock gate shared by both request formats. Returns null to proceed, or a reason to refuse.
 * With CLOCK_FAIL_POLICY=annotate it never refuses; the caller marks the response instead.
 */
async function clockGate(env: Env): Promise<{ refuse: string | null; warning: string | null }> {
  let reason: string | null;
  try {
    let status = await readClockStatus(env.TSA_KEYS);
    if (!status) {
      // First request after a fresh deploy, before the cron has run: check inline once
      // rather than refusing for up to a minute.
      console.log('[TSA] no clock status yet; running the clock check inline');
      status = await runClockCheck(timeSources(env), accuracyMs(env));
      await env.TSA_KEYS.put(CLOCK_STATUS_KEY, JSON.stringify(status));
      resetClockCache();
    }
    reason = clockGateReason(status, Number(env.CLOCK_MAX_AGE_S ?? '300') || 300);
  } catch (e) {
    reason = `clock status unreadable: ${(e as Error).message}`;
  }
  if (!reason) return { refuse: null, warning: null };
  if ((env.CLOCK_FAIL_POLICY ?? 'refuse') === 'annotate') {
    console.warn(`[TSA] clock gate failed, signing anyway (CLOCK_FAIL_POLICY=annotate): ${reason}`);
    return { refuse: null, warning: reason };
  }
  console.error(`[TSA] refusing to sign: ${reason}`);
  return { refuse: reason, warning: null };
}

const TSA_NAME = 'Infinitum Nihil RFC 3161 TSA';

type LegacyKeySource = 'secret' | 'kv';

/**
 * Load the legacy Ed25519 signing key. Never generates a new one: a new key would silently
 * break verification continuity for every token already issued, so a missing key is an error.
 */
async function getLegacySigningKey(env: Env): Promise<{ privateKey: CryptoKey; publicKeyB64: string; source: LegacyKeySource }> {
  let privB64 = env.LEGACY_ED25519_PKCS8_B64;
  let pubB64 = env.LEGACY_ED25519_SPKI_B64;
  let source: LegacyKeySource = 'secret';
  if (!privB64 || !pubB64) {
    privB64 = (await env.TSA_KEYS.get('signing_key_private')) ?? undefined;
    pubB64 = (await env.TSA_KEYS.get('signing_key_public')) ?? undefined;
    source = 'kv';
    console.warn('[TSA][JSON] legacy Ed25519 key loaded from KV: LEGACY_ED25519_* secrets are not set');
  }
  if (!privB64 || !pubB64) {
    throw new Error('legacy Ed25519 signing key not found in secrets or KV; refusing to generate a new one');
  }
  const keyBytes = Uint8Array.from(atob(privB64), c => c.charCodeAt(0));
  const privateKey = await crypto.subtle.importKey('pkcs8', keyBytes, { name: 'Ed25519' }, false, ['sign']);
  return { privateKey, publicKeyB64: pubB64, source };
}

function toB64(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

function randomSerialHex(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), x => x.toString(16).padStart(2, '0')).join('');
}

/**
 * Legacy JSON timestamp. Field names and types are unchanged for existing clients.
 * Changes (2026-11): serial_number is 128 random bits (was the ms timestamp, which collided);
 * `signed_bytes_b64` added: the signature covers exactly these bytes.
 */
async function handleLegacyJsonRequest(request: Request, env: Env): Promise<Response> {
  try {
    const hash = (await request.text()).trim().toLowerCase();
    if (!/^([0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})$/.test(hash)) {
      console.warn(`[TSA][JSON] rejected: body is not a SHA-256/384/512 hex digest (length ${hash.length})`);
      return Response.json({
        status: 'rejected',
        error: 'Invalid hash - provide a SHA-256, SHA-384 or SHA-512 hex digest'
      }, { status: 400 });
    }

    const gate = await clockGate(env);
    if (gate.refuse) {
      return Response.json({ status: 'rejected', error: `clock check: ${gate.refuse}` }, { status: 503 });
    }

    const { privateKey, publicKeyB64 } = await getLegacySigningKey(env);

    const timestamp = new Date();
    const token = {
      version: 1,
      tsa_name: TSA_NAME,
      hash,
      timestamp: timestamp.toISOString(),
      timestamp_ms: timestamp.getTime(),
      serial_number: randomSerialHex()
    };

    const tokenBytes = new TextEncoder().encode(JSON.stringify(token));
    const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, tokenBytes));

    return Response.json({
      status: 'granted',
      token,
      signature: toB64(signature),
      signed_bytes_b64: toB64(tokenBytes),
      algorithm: 'Ed25519',
      tsa_certificate: publicKeyB64,
      ...(gate.warning ? { clock_check_warning: gate.warning } : {})
    }, {
      headers: {
        'X-TSA-Name': TSA_NAME,
        'X-Timestamp': timestamp.toISOString()
      }
    });
  } catch (error) {
    console.error(`[TSA][JSON] failed: ${(error as Error).stack || (error as Error).message}`);
    return Response.json({
      status: 'rejected',
      error: (error as Error).message
    }, { status: 500 });
  }
}

function derConfig(env: Env): DerTsaConfig | null {
  if (!env.TSA_SIGNING_KEY || !env.TSA_CERT_CHAIN || !env.TSA_POLICY_OID) return null;
  return {
    signingKeyPkcs8Pem: env.TSA_SIGNING_KEY,
    certChainPem: env.TSA_CERT_CHAIN,
    policyOid: env.TSA_POLICY_OID,
    accuracyMs: accuracyMs(env),
  };
}

async function handleDerHttp(request: Request, env: Env): Promise<Response> {
  const body = new Uint8Array(await request.arrayBuffer());
  const headers: Record<string, string> = { 'Content-Type': 'application/timestamp-reply' };
  const gate = await clockGate(env);
  if (gate.refuse) {
    return new Response(derRejection('timeNotAvailable', `clock check: ${gate.refuse}`), { headers });
  }
  if (gate.warning) headers['X-TSA-Clock-Check-Warning'] = gate.warning;
  const reply = await handleDerRequest(body, derConfig(env), new Date());
  return new Response(reply, { headers });
}

/** Serve one certificate from the configured chain: index 0 = TSA cert, last = root. */
async function handleCert(env: Env, which: 'tsa' | 'root' | 'chain'): Promise<Response> {
  const chain = env.TSA_CERT_CHAIN;
  if (!chain) return new Response('DER timestamping is not configured', { status: 503 });
  const blocks = [...chain.matchAll(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)].map(m => m[0]);
  if (blocks.length === 0) {
    console.error('[TSA] TSA_CERT_CHAIN secret holds no certificate');
    return new Response('certificate chain misconfigured', { status: 500 });
  }
  const pem = which === 'chain' ? blocks.join('\n') : which === 'tsa' ? blocks[0] : blocks[blocks.length - 1];
  return new Response(pem + '\n', {
    headers: { 'Content-Type': 'application/x-pem-file', 'Cache-Control': 'public, max-age=3600' }
  });
}

async function certFingerprints(env: Env): Promise<Record<string, string> | null> {
  const chain = env.TSA_CERT_CHAIN;
  if (!chain) return null;
  const ders = [...chain.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)]
    .map(m => Uint8Array.from(atob(m[1].replace(/\s+/g, '')), c => c.charCodeAt(0)));
  const fp = async (d: Uint8Array) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', d)), x => x.toString(16).padStart(2, '0').toUpperCase()).join(':');
  return { tsa_sha256: await fp(ders[0]), root_sha256: await fp(ders[ders.length - 1]) };
}

/**
 * Return the legacy Ed25519 public key in PEM format (verifies every JSON token since 2026-04-08)
 */
async function handlePublicKey(env: Env): Promise<Response> {
  const { publicKeyB64 } = await getLegacySigningKey(env);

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
  <div class="logo"><img src="data:image/png;base64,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" alt="infinitum nihil" width="80" height="80"><br><span>infinitum nihil</span></div>
  <h1>RFC 3161 Timestamp Authority</h1>
  <p>Cryptographic timestamp service compliant with <a href="https://www.rfc-editor.org/rfc/rfc3161">RFC 3161</a>. Operated by infinitum nihil for verifiable proof-of-existence timestamping.</p>

  <h2>RFC 3161 (standard)</h2>
  <pre><code>openssl ts -query -data file.pdf -sha256 -cert -out req.tsq
curl -s -H "Content-Type: application/timestamp-query" \\
  --data-binary @req.tsq https://tsa.infinitum-nihil.com/ -o resp.tsr
curl -s https://tsa.infinitum-nihil.com/certs/root.pem -o root.pem   # check its fingerprint (see /health)
openssl ts -verify -data file.pdf -in resp.tsr -CAfile root.pem</code></pre>
  <p>Accepts SHA-256, SHA-384 and SHA-512 message imprints. Tokens are CMS SignedData, ECDSA P-256 / SHA-256,
  issued under the infinitum nihil root. The root is not in public trust stores: pin it by its SHA-256 fingerprint, as with FreeTSA.</p>

  <h2>Legacy JSON (pre-2026-11 clients)</h2>
  <pre><code>curl -X POST https://tsa.infinitum-nihil.com/tsr -d "&lt;sha256|sha384|sha512 hex digest&gt;"</code></pre>
  <p>Returns JSON with an Ed25519 signature over the exact bytes in <code>signed_bytes_b64</code>. Not RFC 3161 on the wire.
  Verify with the public key at <a href="/public-key">/public-key</a>.</p>

  <h2>Endpoints</h2>
  <div class="endpoint"><strong>POST /</strong> or <strong>/tsr</strong> with <code>application/timestamp-query</code> &mdash; RFC 3161 TimeStampReq &rarr; TimeStampResp</div>
  <div class="endpoint"><strong>POST /tsr</strong> (hex body) &mdash; legacy JSON token</div>
  <div class="endpoint"><strong>GET /certs/root.pem</strong>, <strong>/certs/tsa.pem</strong>, <strong>/certs/chain.pem</strong> &mdash; certificates for verification</div>
  <div class="endpoint"><strong>GET /public-key</strong> &mdash; legacy Ed25519 public key (PEM)</div>
  <div class="endpoint"><strong>GET /health</strong> &mdash; status, policy OID, declared accuracy, certificate fingerprints</div>

  <h2>Technical details</h2>
  <ul>
    <li><strong>RFC 3161 signing:</strong> ECDSA P-256 with SHA-256; SigningCertificateV2 (RFC 5816); random 128-bit serials</li>
    <li><strong>Legacy signing:</strong> Ed25519 (RFC 8032). Neither algorithm is post-quantum.</li>
    <li><strong>Keys:</strong> Worker secrets. The root key is held offline by the operator.</li>
    <li><strong>Time source:</strong> the Cloudflare Workers clock. Declared accuracy is &plusmn;1 s; Cloudflare publishes no clock-accuracy guarantee, and this has not been independently measured.</li>
    <li><strong>Independence:</strong> this TSA is operated by infinitum nihil. Use it alongside independent TSAs, not instead of them.</li>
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

    // Health check: reports configuration, never key material
    if (url.pathname === '/health') {
      const der = derConfig(env);
      return Response.json({
        status: 'healthy',
        tsa: 'Infinitum Nihil RFC 3161',
        architecture: 'stateless',
        der: der ? { configured: true, policy_oid: der.policyOid, accuracy_ms: der.accuracyMs, certificates: await certFingerprints(env) }
                 : { configured: false },
        legacy_json: { key_source: env.LEGACY_ED25519_PKCS8_B64 && env.LEGACY_ED25519_SPKI_B64 ? 'secret' : 'kv' },
        clock: {
          policy: env.CLOCK_FAIL_POLICY ?? 'refuse',
          gate: clockGateReason(await readClockStatus(env.TSA_KEYS).catch(() => null), Number(env.CLOCK_MAX_AGE_S ?? '300') || 300) ?? 'ok',
          last_check: await readClockStatus(env.TSA_KEYS).catch(() => null)
        }
      });
    }

    // Landing page (no signing key needed)
    if (request.method === 'GET' && (url.pathname === '/' || url.pathname === '')) {
      return landingPage();
    }

    // Legacy Ed25519 public key (verifies JSON tokens)
    if (request.method === 'GET' && url.pathname === '/public-key') {
      return handlePublicKey(env);
    }

    // DER certificates, for pinning and for `openssl ts -verify`
    if (request.method === 'GET' && url.pathname === '/certs/tsa.pem') return handleCert(env, 'tsa');
    if (request.method === 'GET' && url.pathname === '/certs/root.pem') return handleCert(env, 'root');
    if (request.method === 'GET' && url.pathname === '/certs/chain.pem') return handleCert(env, 'chain');

    // RFC 3161 DER request: selected by Content-Type, on / or /tsr
    const contentType = (request.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase();
    if (request.method === 'POST' && (url.pathname === '/' || url.pathname === '/tsr') && contentType === 'application/timestamp-query') {
      return handleDerHttp(request, env);
    }

    // Legacy JSON timestamp request
    if (request.method === 'POST' && url.pathname === '/tsr') {
      return handleLegacyJsonRequest(request, env);
    }

    return new Response('Not found', { status: 404 });
  },

  /** Cron (every minute): check this Worker's clock against independent sources, store the result. */
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    const status = await runClockCheck(timeSources(env), accuracyMs(env));
    ctx.waitUntil(
      env.TSA_KEYS.put(CLOCK_STATUS_KEY, JSON.stringify(status))
        .catch(e => console.error(`[clock] could not store clock status in KV: ${(e as Error).message}`))
    );
  }
};
