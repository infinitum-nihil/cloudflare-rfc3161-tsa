/**
 * RFC 3161 Time-Stamp Protocol, DER wire format.
 *
 * Request:  application/timestamp-query  (DER TimeStampReq)
 * Response: application/timestamp-reply  (DER TimeStampResp, token = CMS SignedData over TSTInfo)
 *
 * Signing: ECDSA P-256 / SHA-256, TSA certificate with EKU id-kp-timeStamping (critical),
 * issued by the operator's own root. Signed attributes carry SigningCertificateV2 (RFC 5816),
 * as RFC 3161 section 2.4.1 requires.
 *
 * Every rejection is logged with its reason; nothing here fails silently.
 */
import { AsnConvert, OctetString } from '@peculiar/asn1-schema';
import { AlgorithmIdentifier, Certificate, GeneralName } from '@peculiar/asn1-x509';
import {
  Attribute, CertificateChoices, CertificateSet, ContentInfo, DigestAlgorithmIdentifiers,
  EncapsulatedContent, EncapsulatedContentInfo, IssuerAndSerialNumber, SignedData,
  SignerIdentifier, SignerInfo, SignerInfos, id_signedData,
} from '@peculiar/asn1-cms';
import {
  Accuracy, PKIFreeText, PKIStatus, PKIStatusInfo, TSTInfo, TimeStampReq, TimeStampResp,
  TimeStampToken, id_ct_tstInfo,
} from '@peculiar/asn1-tsp';
import { ESSCertIDv2, SigningCertificateV2, id_aa_signingCertificateV2 } from '@peculiar/asn1-ess';

export interface DerTsaConfig {
  signingKeyPkcs8Pem: string;   // ECDSA P-256 private key, PKCS#8 PEM (Worker secret)
  certChainPem: string;         // TSA certificate first, then issuing root (Worker secret)
  policyOid: string;            // TSA policy OID (wrangler var)
  accuracyMs: number;           // declared accuracy of genTime (wrangler var)
}

const OID = {
  sha256: '2.16.840.1.101.3.4.2.1',
  sha384: '2.16.840.1.101.3.4.2.2',
  sha512: '2.16.840.1.101.3.4.2.3',
  ecdsaWithSha256: '1.2.840.10045.4.3.2',
  contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4',
  signingTime: '1.2.840.113549.1.9.5',
};

// Accepted message-imprint algorithms and their digest lengths (bytes).
const IMPRINT_ALGS: Record<string, number> = { [OID.sha256]: 32, [OID.sha384]: 48, [OID.sha512]: 64 };

// PKIFailureInfo bit positions, RFC 3161 section 2.4.2.
const FAIL_BIT = {
  badAlg: 0, badRequest: 2, badDataFormat: 5, timeNotAvailable: 14,
  unacceptedPolicy: 15, unacceptedExtension: 16, systemFailure: 25,
} as const;
type FailReason = keyof typeof FAIL_BIT;

export class TsaRejection extends Error {
  constructor(public reason: FailReason, message: string) { super(message); }
}

// ── small DER helpers ────────────────────────────────────────────────────────

function pemBlocks(pem: string, label: string): Uint8Array[] {
  const re = new RegExp(`-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`, 'g');
  const out: Uint8Array[] = [];
  for (const m of pem.matchAll(re)) out.push(Uint8Array.from(atob(m[1].replace(/\s+/g, '')), c => c.charCodeAt(0)));
  return out;
}

function derLength(n: number): number[] {
  if (n < 0x80) return [n];
  const bytes: number[] = [];
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return [0x80 | bytes.length, ...bytes];
}

function derTlv(tag: number, body: Uint8Array): Uint8Array {
  return Uint8Array.from([tag, ...derLength(body.length), ...body]);
}

function derUnsignedInteger(bytes: Uint8Array): Uint8Array {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  let v = bytes.subarray(i);
  if (v[0] & 0x80) v = Uint8Array.from([0, ...v]);
  return derTlv(0x02, v);
}

/** WebCrypto ECDSA returns r||s (IEEE P1363); CMS needs DER ECDSA-Sig-Value. */
function p1363ToDer(sig: Uint8Array): Uint8Array {
  const half = sig.length / 2;
  const body = new Uint8Array([...derUnsignedInteger(sig.subarray(0, half)), ...derUnsignedInteger(sig.subarray(half))]);
  return derTlv(0x30, body);
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

/** DER encoding of SignedAttributes as SET OF Attribute, members sorted (X.690 11.6). */
function encodeSignedAttrsSet(attrs: Attribute[]): Uint8Array {
  const encoded = attrs.map(a => new Uint8Array(AsnConvert.serialize(a))).sort(compareBytes);
  const body = new Uint8Array(encoded.reduce((n, e) => n + e.length, 0));
  let p = 0;
  for (const e of encoded) { body.set(e, p); p += e.length; }
  return derTlv(0x31, body);
}

function failInfoBitString(bit: number): Uint8Array {
  // BIT STRING with only `bit` set, minimal length, unused-bits byte first.
  const byteLen = Math.floor(bit / 8) + 1;
  const bytes = new Uint8Array(byteLen);
  bytes[Math.floor(bit / 8)] = 0x80 >> (bit % 8);
  const unused = 7 - (bit % 8);
  return derTlv(0x03, Uint8Array.from([unused, ...bytes]));
}

const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));

// ── signer material (parsed once per isolate) ────────────────────────────────

interface Signer {
  key: CryptoKey;
  certDer: Uint8Array[];        // [tsaCert, ...chain]
  tsaCert: Certificate;
  tsaCertHash: Uint8Array;
}
let signerCache: { source: string; signer: Promise<Signer> } | null = null;

async function loadSigner(cfg: DerTsaConfig): Promise<Signer> {
  const source = cfg.signingKeyPkcs8Pem + cfg.certChainPem;
  if (signerCache?.source === source) return signerCache.signer;
  const signer = (async () => {
    const [keyDer] = pemBlocks(cfg.signingKeyPkcs8Pem, 'PRIVATE KEY');
    if (!keyDer) throw new Error('TSA signing key secret holds no PKCS#8 PRIVATE KEY block');
    const certDer = pemBlocks(cfg.certChainPem, 'CERTIFICATE');
    if (certDer.length === 0) throw new Error('TSA certificate chain secret holds no CERTIFICATE block');
    const key = await crypto.subtle.importKey('pkcs8', keyDer, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const tsaCert = AsnConvert.parse(certDer[0], Certificate);
    return { key, certDer, tsaCert, tsaCertHash: await sha256(certDer[0]) };
  })();
  signerCache = { source, signer };
  signer.catch(() => { if (signerCache?.signer === signer) signerCache = null; });
  return signer;
}

// ── request handling ─────────────────────────────────────────────────────────

function parseRequest(der: Uint8Array, cfg: DerTsaConfig): TimeStampReq {
  let req: TimeStampReq;
  try { req = AsnConvert.parse(der, TimeStampReq); }
  catch (e) { throw new TsaRejection('badDataFormat', `TimeStampReq not parseable: ${(e as Error).message}`); }
  if (req.version !== 1) throw new TsaRejection('badRequest', `unsupported TimeStampReq version ${req.version}`);
  const alg = req.messageImprint.hashAlgorithm.algorithm;
  const want = IMPRINT_ALGS[alg];
  if (!want) throw new TsaRejection('badAlg', `message imprint algorithm ${alg} not accepted (SHA-256/384/512 only)`);
  const got = req.messageImprint.hashedMessage.byteLength;
  if (got !== want) throw new TsaRejection('badDataFormat', `message imprint is ${got} bytes, ${alg} needs ${want}`);
  if (req.reqPolicy && req.reqPolicy !== cfg.policyOid) {
    throw new TsaRejection('unacceptedPolicy', `requested policy ${req.reqPolicy} is not ${cfg.policyOid}`);
  }
  if (req.extensions && req.extensions.length > 0) {
    throw new TsaRejection('unacceptedExtension', 'request extensions are not supported');
  }
  return req;
}

function randomSerial(): ArrayBuffer {
  // 128 random bits, top bit cleared so the INTEGER stays positive without padding.
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[0] &= 0x7f;
  if (b[0] === 0) b[0] = 0x01;
  return b.buffer;
}

async function buildToken(req: TimeStampReq, cfg: DerTsaConfig, signer: Signer, genTime: Date): Promise<ContentInfo> {
  const millis = Math.max(1, Math.round(cfg.accuracyMs));
  const accuracy = new Accuracy();
  if (Math.floor(millis / 1000) > 0) accuracy.seconds = Math.floor(millis / 1000);
  if (millis % 1000 > 0) accuracy.millis = millis % 1000;
  const tstInfo = new TSTInfo({
    version: 1,
    policy: cfg.policyOid,
    messageImprint: req.messageImprint,
    serialNumber: randomSerial(),
    genTime,
    accuracy,
    ordering: false,
    nonce: req.nonce,
    tsa: new GeneralName({ directoryName: signer.tsaCert.tbsCertificate.subject }),
  });
  const tstDer = new Uint8Array(AsnConvert.serialize(tstInfo));

  const sha256Alg = new AlgorithmIdentifier({ algorithm: OID.sha256 });
  // issuerSerial is optional (RFC 5035) and omitted: @peculiar/asn1-ess 3.1.0 types
  // IssuerSerial.serialNumber as a JS number, which cannot hold a 20-byte certificate serial.
  // Verifiers bind the signer by certHash (SHA-256 of the TSA certificate).
  const essCert = new ESSCertIDv2({ certHash: new OctetString(signer.tsaCertHash) });
  const attrs = [
    new Attribute({ attrType: OID.contentType, attrValues: [derTlv(0x06, oidBody(id_ct_tstInfo)).buffer as ArrayBuffer] }),
    new Attribute({ attrType: OID.signingTime, attrValues: [derUtcTime(genTime).buffer as ArrayBuffer] }),
    new Attribute({ attrType: OID.messageDigest, attrValues: [AsnConvert.serialize(new OctetString(await sha256(tstDer)))] }),
    new Attribute({ attrType: id_aa_signingCertificateV2, attrValues: [AsnConvert.serialize(new SigningCertificateV2({ certs: [essCert] }))] }),
  ];
  const signedAttrsDer = encodeSignedAttrsSet(attrs);
  const rawSig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signer.key, signedAttrsDer));

  const signerInfo = new SignerInfo({
    version: 1,
    sid: new SignerIdentifier({
      issuerAndSerialNumber: new IssuerAndSerialNumber({
        issuer: signer.tsaCert.tbsCertificate.issuer,
        serialNumber: signer.tsaCert.tbsCertificate.serialNumber,
      }),
    }),
    digestAlgorithm: sha256Alg,
    signedAttrs: attrs,
    signatureAlgorithm: new AlgorithmIdentifier({ algorithm: OID.ecdsaWithSha256 }),
    signature: new OctetString(p1363ToDer(rawSig)),
  });

  const signedData = new SignedData({
    version: 3,
    digestAlgorithms: new DigestAlgorithmIdentifiers([sha256Alg]),
    encapContentInfo: new EncapsulatedContentInfo({
      eContentType: id_ct_tstInfo,
      eContent: new EncapsulatedContent({ single: new OctetString(tstDer) }),
    }),
    certificates: req.certReq
      ? new CertificateSet(signer.certDer.map(d => new CertificateChoices({ certificate: AsnConvert.parse(d, Certificate) })))
      : undefined,
    signerInfos: new SignerInfos([signerInfo]),
  });

  return new TimeStampToken({ contentType: id_signedData, content: AsnConvert.serialize(signedData) });
}

// The library has no standalone OBJECT IDENTIFIER type to serialize, so encode it here.
function oidBody(oid: string): Uint8Array {
  const parts = oid.split('.').map(Number);
  const out: number[] = [parts[0] * 40 + parts[1]];
  for (const v of parts.slice(2)) {
    const stack = [v & 0x7f];
    let n = v >>> 7;
    while (n > 0) { stack.unshift((n & 0x7f) | 0x80); n >>>= 7; }
    out.push(...stack);
  }
  return Uint8Array.from(out);
}
function derUtcTime(d: Date): Uint8Array {
  const p = (n: number) => String(n).padStart(2, '0');
  const s = `${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return derTlv(0x17, new TextEncoder().encode(s));
}

function rejectionResponse(reason: FailReason, text: string): Uint8Array {
  const statusInfo = new PKIStatusInfo({ status: PKIStatus.rejection, statusString: new PKIFreeText([text]) });
  const resp = new TimeStampResp({ status: statusInfo });
  // Insert failInfo by hand: the library's PKIFailureInfo flag values do not match RFC 3161 bit positions.
  const respDer = new Uint8Array(AsnConvert.serialize(resp));
  return insertFailInfo(respDer, failInfoBitString(FAIL_BIT[reason]));
}

/** Rebuild TimeStampResp { PKIStatusInfo { status, statusString, failInfo } } with failInfo appended. */
function insertFailInfo(respDer: Uint8Array, failInfo: Uint8Array): Uint8Array {
  const readTlv = (b: Uint8Array, at: number) => {
    let p = at + 1; let len = b[p++];
    if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = (len << 8) | b[p++]; }
    return { start: p, end: p + len, outerStart: at };
  };
  const resp = readTlv(respDer, 0);
  const status = readTlv(respDer, resp.start);
  const statusBody = respDer.subarray(status.start, status.end);
  const newStatus = derTlv(0x30, Uint8Array.from([...statusBody, ...failInfo]));
  const rest = respDer.subarray(status.end, resp.end);
  return derTlv(0x30, Uint8Array.from([...newStatus, ...rest]));
}

/** A DER rejection for callers outside this module (e.g. the clock gate: timeNotAvailable). */
export function derRejection(reason: FailReason, text: string): Uint8Array {
  return rejectionResponse(reason, text);
}

/**
 * Handle a DER TimeStampReq body. Always returns a DER TimeStampResp (granted or rejection),
 * per RFC 3161 section 2.4.2, with HTTP 200 as section 3.4 expects for protocol-level rejections.
 */
export async function handleDerRequest(body: Uint8Array, cfg: DerTsaConfig | null, now: Date): Promise<Uint8Array> {
  if (!cfg) {
    console.error('[TSA][DER] rejected: systemFailure: DER signing is not configured (missing TSA_SIGNING_KEY / TSA_CERT_CHAIN secrets)');
    return rejectionResponse('systemFailure', 'DER timestamping is not configured on this TSA');
  }
  try {
    const req = parseRequest(body, cfg);
    const signer = await loadSigner(cfg);
    const token = await buildToken(req, cfg, signer, now);
    const resp = new TimeStampResp({ status: new PKIStatusInfo({ status: PKIStatus.granted }), timeStampToken: token });
    return new Uint8Array(AsnConvert.serialize(resp));
  } catch (e) {
    if (e instanceof TsaRejection) {
      console.warn(`[TSA][DER] rejected: ${e.reason}: ${e.message}`);
      return rejectionResponse(e.reason, e.message);
    }
    console.error(`[TSA][DER] systemFailure: ${(e as Error).stack || (e as Error).message}`);
    return rejectionResponse('systemFailure', 'internal error while issuing the timestamp');
  }
}
