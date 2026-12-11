// Offline proof of the live-test relay-CA fallback (test-support/live-tsa.mjs)
// against a stub relay: zero network, spacingMs 0.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { anchorWithFallback, classifyAnchorError } from "./live-tsa.mjs";
import { extractMessageImprintHex } from "../hub/vendored/ocg/kernels/_rfc3161.mjs";
import { derSeq, derInt } from "../hub/vendored/ocg/kernels/_anchor-testutil.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = JSON.parse(readFileSync(
  join(HERE, "..", "hub", "vendored", "ocg", "kernels", "fixtures", "anchor-binding.fixture.json"), "utf8",
));
const TOKEN_B64 = FIXTURE.artifact.anchor_bindings.find((b) => b.type === "rfc3161-tst").proof;
const TOKEN_DER = Buffer.from(TOKEN_B64, "base64");
const HASH = extractMessageImprintHex(TOKEN_B64);
const GRANTED = derSeq(derSeq(derInt(0)), TOKEN_DER);

const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const ok = (body, ct = "application/timestamp-reply") => ({ ok: true, status: 200, headers: { get: () => ct }, arrayBuffer: async () => ab(body) });
const http = (status) => ({ ok: false, status, headers: { get: () => null }, arrayBuffer: async () => new ArrayBuffer(0) });

// routes: { freetsa: response|fn, digicert: ..., sectigo: ... }; records the CA order called.
function stub(routes) {
  const calls = [];
  const fetchImpl = async (url) => {
    const ca = url.split("/").pop();
    calls.push(ca);
    const r = routes[ca];
    if (!r) throw new Error(`stub: no route for ${ca}`);
    return typeof r === "function" ? r() : r;
  };
  return { fetchImpl, calls };
}
const fakeT = () => { const lines = []; return { lines, diagnostic: (l) => lines.push(l) }; };
const run = (t, routes) => { const s = stub(routes); return { s, p: anchorWithFallback(t, HASH, { fetchImpl: s.fetchImpl, spacingMs: 0 }) }; };

test("freetsa 500 + digicert 200 -> passes on digicert with one SKIP-UPSTREAM line", async () => {
  const t = fakeT();
  const { s, p } = run(t, { freetsa: http(500), digicert: ok(GRANTED) });
  const anchor = await p;
  assert.equal(anchor.ca, "digicert");
  assert.deepEqual(s.calls, ["freetsa", "digicert"]);
  assert.deepEqual(t.lines, ["SKIP-UPSTREAM freetsa: HTTP 500"]);
});

test("freetsa 200 -> first CA answers, no diagnostics, no fallback", async () => {
  const t = fakeT();
  const { s, p } = run(t, { freetsa: ok(GRANTED) });
  assert.equal((await p).ca, "freetsa");
  assert.deepEqual(s.calls, ["freetsa"]);
  assert.deepEqual(t.lines, []);
});

test("upstream PKIStatus 2 rejection and relay 504 are upstream-class and fall through to sectigo", async () => {
  const t = fakeT();
  const rejected = derSeq(derSeq(derInt(2)));
  const { s, p } = run(t, { freetsa: ok(rejected), digicert: http(504), sectigo: ok(GRANTED) });
  assert.equal((await p).ca, "sectigo");
  assert.deepEqual(s.calls, ["freetsa", "digicert", "sectigo"]);
  assert.equal(t.lines.length, 2);
  assert.match(t.lines[0], /^SKIP-UPSTREAM freetsa: .*PKIStatus 2/);
  assert.equal(t.lines[1], "SKIP-UPSTREAM digicert: HTTP 504");
});

for (const status of [400, 404, 405, 413, 415, 429]) {
  test(`relay ${status} is OUR class -> fails immediately, no fallback`, async () => {
    const t = fakeT();
    const { s, p } = run(t, { freetsa: http(status), digicert: ok(GRANTED) });
    await assert.rejects(p, new RegExp(`HTTP ${status}`));
    assert.deepEqual(s.calls, ["freetsa"]);
    assert.deepEqual(t.lines, []);
  });
}

test("all three CAs 5xx -> fails with every diagnostic", async () => {
  const t = fakeT();
  const { s, p } = run(t, { freetsa: http(500), digicert: http(502), sectigo: http(503) });
  await assert.rejects(p, /all relay CAs failed upstream-class/);
  assert.deepEqual(s.calls, ["freetsa", "digicert", "sectigo"]);
  assert.equal(t.lines.length, 3);
});

test("a 200 with malformed DER fails immediately", async () => {
  const t = fakeT();
  const { s, p } = run(t, { freetsa: ok(Buffer.from("not der at all")), digicert: ok(GRANTED) });
  await assert.rejects(p);
  assert.deepEqual(s.calls, ["freetsa"]);
  assert.deepEqual(t.lines, []);
});

test("a 200 with the wrong content-type fails immediately", async () => {
  const { s, p } = run(fakeT(), { freetsa: ok(GRANTED, "text/plain"), digicert: ok(GRANTED) });
  await assert.rejects(p, /unexpected Content-Type/);
  assert.deepEqual(s.calls, ["freetsa"]);
});

test("granted status but no token fails immediately", async () => {
  const { s, p } = run(fakeT(), { freetsa: ok(derSeq(derSeq(derInt(0)))), digicert: ok(GRANTED) });
  await assert.rejects(p, /no timeStampToken/);
  assert.deepEqual(s.calls, ["freetsa"]);
});

test("imprint mismatch fails immediately", async () => {
  const s = stub({ freetsa: ok(GRANTED), digicert: ok(GRANTED) });
  await assert.rejects(anchorWithFallback(fakeT(), "ab".repeat(32), { fetchImpl: s.fetchImpl, spacingMs: 0 }), /different digest/);
  assert.deepEqual(s.calls, ["freetsa"]);
});

test("classifyAnchorError: unknown shapes default to OUR class (nothing masked)", () => {
  assert.equal(classifyAnchorError(new Error("ECONNREFUSED")).upstream, false);
  assert.equal(classifyAnchorError(new Error("anchor relay HTTP 302 (freetsa)")).upstream, false);
  assert.equal(classifyAnchorError(new Error("anchor relay HTTP 403 (freetsa)")).upstream, true);
});
