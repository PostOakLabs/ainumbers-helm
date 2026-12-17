// Proves the browser-side, Buffer-free DER reader parses a REAL RFC 3161
// TimeStampToken from the shipped Anchor Suite relay (same live-network
// precedent as hub/anchor-client.test.mjs) — not just a hand-built fixture.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { anchorWithFallback } from "../../test-support/live-tsa.mjs";
import { parseRfc3161MessageImprint } from "../vendored/der.mjs";
import { liveTest } from "../../test-support/live.mjs";

// The token comes from the first relay CA that answers (freetsa, digicert,
// sectigo; SKIP-UPSTREAM diagnostic for each upstream failure).
liveTest("parseRfc3161MessageImprint binds a live relay token to the digest it was requested for", { timeout: 120_000 }, async (t) => {
  const hash = createHash("sha256").update(`helm-u3-der-fixture-${Date.now()}`).digest("hex");
  const anchor = await anchorWithFallback(t, hash);
  const { hashedMessageHex, genTime, policyOid } = parseRfc3161MessageImprint(anchor.der);
  assert.equal(hashedMessageHex, hash);
  assert.match(genTime, /^\d{14}(?:\.\d+)?Z$/);
  assert.ok(policyOid.length > 0);
});

test("parseRfc3161MessageImprint throws on non-DER input rather than silently mis-parsing", () => {
  assert.throws(() => parseRfc3161MessageImprint(Buffer.from("not cms der").toString("base64")));
});
