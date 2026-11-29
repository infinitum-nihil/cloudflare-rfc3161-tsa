/**
 * Clock check: is this Worker's clock within the declared accuracy of real time?
 *
 * Workers cannot send UDP, so NTP/NTS/Roughtime are out of reach. Instead, a cron trigger
 * (every minute) asks several independent TCP/HTTPS sources for the time, each with 1-second
 * resolution, and turns each answer into an interval of possible offsets for our clock:
 *
 *   local time before the request t0, after the reply t1, server says S (whole seconds)
 *   => true time at the server's moment lies in [lo, hi] (1 s wide; see checkSource for each
 *      protocol's rounding) and our clock read it in [t0, t1]
 *   => offset (true - local) lies in [lo - t1, hi - t0]
 *
 * A source AGREES if its interval overlaps [-accuracy, +accuracy], and DISAGREES if it lies
 * entirely outside. The check passes when at least 2 sources agree and agreeing sources
 * outnumber disagreeing ones. Unreachable or refusing sources count as neither.
 *
 * The result is stored in KV; every timestamp request reads it (cached per isolate for 30 s)
 * and the TSA refuses to sign when the last check failed or is older than CLOCK_MAX_AGE_S,
 * unless CLOCK_FAIL_POLICY is 'annotate'. Every source failure is logged; nothing fails silently.
 */
import { connect } from 'cloudflare:sockets';

export interface ClockSourceResult {
  source: string;
  ok: boolean;
  offset_min_ms?: number;
  offset_max_ms?: number;
  rtt_ms?: number;
  verdict: 'agree' | 'disagree' | 'no-answer';
  error?: string;
}

export interface ClockStatus {
  checked_at: string;          // ISO, this Worker's clock
  passed: boolean;
  accuracy_ms: number;
  agree: number;
  disagree: number;
  sources: ClockSourceResult[];
}

export const CLOCK_STATUS_KEY = 'clock_status';

// Defaults. NIST DAYTIME servers listed by NIST as "All services available";
// HTTPS sources are large, independently operated sites outside Cloudflare.
export const DEFAULT_TIME_SOURCES = [
  'daytime://time-a-wwv.nist.gov',
  'daytime://time-b-wwv.nist.gov',
  'https://www.google.com/',
  'https://www.microsoft.com/',
  'https://www.apple.com/',
];

const SOURCE_TIMEOUT_MS = 5000;

function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  return Promise.race([
    p,
    new Promise<T>((_, reject) => setTimeout(() => reject(new Error(`${what} timed out after ${ms} ms`)), ms)),
  ]);
}

/** NIST DAYTIME (RFC 867 + NIST format): "JJJJJ YR-MO-DA HH:MM:SS TT L H msADV UTC(NIST) OTM" */
async function queryDaytime(host: string): Promise<{ serverMs: number; t0: number; t1: number }> {
  const t0 = Date.now();
  const socket = connect({ hostname: host, port: 13 });
  const reader = socket.readable.getReader();
  let text = '';
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      text += new TextDecoder().decode(value);
      if (text.includes('*')) break; // NIST line ends with the on-time marker '*'
    }
  } finally {
    socket.close().catch(e => console.warn(`[clock] closing ${host}: ${(e as Error).message}`));
  }
  const t1 = Date.now();
  const m = text.match(/\d{5} (\d{2})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2}) \d{2} \d (\d) /);
  if (!m) throw new Error(`unrecognised DAYTIME reply: ${JSON.stringify(text.trim().slice(0, 80))}`);
  if (m[7] !== '0') throw new Error(`NIST server reports health ${m[7]} (not 0 = healthy)`);
  const serverMs = Date.UTC(2000 + Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  return { serverMs, t0, t1 };
}

/** HTTPS Date header (RFC 9110 HTTP-date, 1-second resolution), authenticated by TLS. */
async function queryHttpsDate(url: string): Promise<{ serverMs: number; t0: number; t1: number }> {
  const t0 = Date.now();
  const res = await fetch(url, { method: 'HEAD', redirect: 'manual', cf: { cacheTtl: 0 } } as RequestInit);
  const t1 = Date.now();
  res.body?.cancel().catch(() => {});
  const date = res.headers.get('Date');
  if (!date) throw new Error(`no Date header (HTTP ${res.status})`);
  const serverMs = Date.parse(date);
  if (Number.isNaN(serverMs)) throw new Error(`unparseable Date header ${JSON.stringify(date)}`);
  return { serverMs, t0, t1 };
}

async function checkSource(source: string, accuracyMs: number): Promise<ClockSourceResult> {
  try {
    const daytime = source.startsWith('daytime://');
    const r = daytime
      ? await withTimeout(queryDaytime(source.slice('daytime://'.length)), SOURCE_TIMEOUT_MS, source)
      : await withTimeout(queryHttpsDate(source), SOURCE_TIMEOUT_MS, source);
    // HTTP Date truncates: true time at the server's moment is in [S, S+1000).
    // NIST DAYTIME labels the on-time marker's arrival (NIST SP 250-59; the marker is sent msADV early
    // to arrive on time). The Internet servers reply at once with the upcoming second, so the true
    // time is in [S-1000, S]. Observed 2026-11-29: with [S, S+1000) NIST disagreed with three
    // TLS-authenticated HTTPS sources by ~1 s; with [S-1000, S] all five agree.
    const lo = daytime ? r.serverMs - 1000 : r.serverMs;
    const hi = daytime ? r.serverMs : r.serverMs + 1000;
    const min = lo - r.t1;
    const max = hi - r.t0;
    const verdict = max < -accuracyMs || min > accuracyMs ? 'disagree' : 'agree';
    return { source, ok: true, offset_min_ms: min, offset_max_ms: max, rtt_ms: r.t1 - r.t0, verdict };
  } catch (e) {
    const error = (e as Error).message;
    console.warn(`[clock] source ${source} gave no answer: ${error}`);
    return { source, ok: false, verdict: 'no-answer', error };
  }
}

export async function runClockCheck(sources: string[], accuracyMs: number): Promise<ClockStatus> {
  const results = await Promise.all(sources.map(s => checkSource(s, accuracyMs)));
  const agree = results.filter(r => r.verdict === 'agree').length;
  const disagree = results.filter(r => r.verdict === 'disagree').length;
  const passed = agree >= 2 && agree > disagree;
  const status: ClockStatus = { checked_at: new Date().toISOString(), passed, accuracy_ms: accuracyMs, agree, disagree, sources: results };
  const line = `[clock] check ${passed ? 'PASSED' : 'FAILED'}: ${agree} agree, ${disagree} disagree, ${results.length - agree - disagree} no answer (accuracy ±${accuracyMs} ms)`;
  if (passed) console.log(line); else console.error(line);
  return status;
}

// ── request-time gate ────────────────────────────────────────────────────────

let cached: { at: number; status: ClockStatus | null } | null = null;

export function resetClockCache(): void { cached = null; }

export async function readClockStatus(kv: KVNamespace): Promise<ClockStatus | null> {
  if (cached && Date.now() - cached.at < 30_000) return cached.status;
  const status = await kv.get<ClockStatus>(CLOCK_STATUS_KEY, 'json');
  cached = { at: Date.now(), status };
  return status;
}

/** Returns null when signing may proceed, or the reason it must not. */
export function clockGateReason(status: ClockStatus | null, maxAgeS: number): string | null {
  if (!status) return 'no clock check has run yet';
  const ageS = (Date.now() - Date.parse(status.checked_at)) / 1000;
  if (ageS > maxAgeS) return `last clock check is ${Math.round(ageS)} s old (limit ${maxAgeS} s)`;
  if (!status.passed) return `last clock check failed (${status.agree} agree, ${status.disagree} disagree)`;
  return null;
}
