// Ordered relay-CA fallback for the live-network RFC 3161 tests.
//
// FreeTSA is a best-effort third party (no availability guarantee). A live test
// that hard-codes it goes red whenever FreeTSA is down, which says nothing about
// our code. This helper tries the relay CAs in order (freetsa, digicert,
// sectigo; all three are in RELAY_CAS and have pinned roots) and classifies
// each failure:
//
//   UPSTREAM class -> a visible `SKIP-UPSTREAM <ca>: <reason>` diagnostic, then
//     the next CA. Upstream non-2xx passed through by the relay (403/5xx), the
//     relay's 504 timeout, an upstream PKIStatus rejection (e.g. 2).
//   OUR class -> rethrow at once, no fallback past it. Relay rejections
//     400/404/405/413/415/429, wrong Content-Type, imprint mismatch, malformed
//     DER, granted-but-no-token, any parse/verify error on a 200, and anything
//     unrecognised (unknown defaults to OUR so nothing is masked).
//
// All CAs failing upstream-class FAILS the test with every diagnostic attached;
// it is never a skip.
import { anchorRfc3161 } from "../hub/anchor-client.mjs";

export const FALLBACK_CAS = ["freetsa", "digicert", "sectigo"];

// Relay statuses that mean OUR request was wrong (never upstream's fault).
const OUR_STATUSES = new Set([400, 404, 405, 413, 415, 429]);
// Statuses the relay passes through from the upstream TSA, plus its own 504.
function isUpstreamStatus(status) {
  return status === 403 || status === 504 || (status >= 500 && status <= 599);
}

// -> { upstream: boolean, reason: string }
export function classifyAnchorError(err) {
  const msg = String(err?.message ?? err);
  const http = /^anchor relay HTTP (\d{3}) \(/.exec(msg);
  if (http) {
    const status = Number(http[1]);
    if (OUR_STATUSES.has(status)) return { upstream: false, reason: msg };
    if (isUpstreamStatus(status)) return { upstream: true, reason: `HTTP ${status}` };
    return { upstream: false, reason: msg };
  }
  // Upstream TSA answered HTTP 200 but refused the request (PKIStatus other than 0/1).
  // Only status 2 (rejection) counts: the client's DER read of a malformed
  // body can surface a garbage "status" byte (e.g. 114), which is OUR failure.
  const pki = /^anchor relay \S+ rejected the TSQ: PKIStatus (\d+)/.exec(msg);
  if (pki && pki[1] === "2") {
    return { upstream: true, reason: msg.replace(/^anchor relay /, "") };
  }
  // Wrong content-type, imprint mismatch, no token, DER parse errors, fetch
  // throws, unknown-CA, anything else: ours.
  return { upstream: false, reason: msg };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// t: node:test TestContext (t.diagnostic). Options pass through to anchorRfc3161
// (fetchImpl/relayBase/timeoutMs). spacingMs: pause before each fallback
// attempt, to stay inside the relay's 4/min/IP rate limit (it sends
// Retry-After: 15).
export async function anchorWithFallback(t, hashHex, { cas = FALLBACK_CAS, spacingMs = 16_000, anchorImpl = anchorRfc3161, ...opts } = {}) {
  const skips = [];
  for (let i = 0; i < cas.length; i++) {
    const ca = cas[i];
    if (i > 0 && spacingMs > 0) await sleep(spacingMs);
    try {
      return await anchorImpl(hashHex, { ...opts, ca });
    } catch (err) {
      const { upstream, reason } = classifyAnchorError(err);
      if (!upstream) throw err;
      const line = `SKIP-UPSTREAM ${ca}: ${reason}`;
      skips.push(line);
      t?.diagnostic?.(line);
      console.error(line);
    }
  }
  throw new Error(`all relay CAs failed upstream-class (${cas.join(", ")}): ${skips.join(" | ")}`);
}
