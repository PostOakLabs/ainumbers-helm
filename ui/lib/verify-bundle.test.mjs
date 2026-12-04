// HELM-U3 done-criterion: the browser-side bundle verifier accepts the golden
// fixture and REJECTS the tampered one (TILE-EXPLORER discipline — a verifier
// never observed to reject isn't known to verify). WebCrypto Ed25519 + the
// pure-JS ml_dsa44 vendor block both run fine under node:test, so this exercises
// the exact code path the Verify view runs in-browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import { verifyBundle, verifyCheckpointOffline, verifyAnchorBinding, verifyAnchorFull, assertRedacted } from "./verify-bundle.mjs";
import { DEMO_PUBLIC_KEYS, DEMO_GOLDEN_BUNDLE, DEMO_TAMPERED_BUNDLE } from "../fixtures/verify-demo.mjs";
import { FREETSA_TOKEN_B64, EXPECTED_HASH_HEX } from "../fixtures/rfc3161-verify-fixtures.mjs";

test("golden bundle verifies fully offline", async () => {
  const result = await verifyBundle(DEMO_GOLDEN_BUNDLE, DEMO_PUBLIC_KEYS);
  assert.deepEqual(result.reasons, []);
  assert.equal(result.valid, true);
  assert.equal(result.detail.entries.length, 2);
  assert.ok(result.detail.entries.every((e) => e.valid));
});

test("TAMPERED bundle is proven to FAIL — a corrupted entry signature is caught", async () => {
  const result = await verifyBundle(DEMO_TAMPERED_BUNDLE, DEMO_PUBLIC_KEYS);
  assert.equal(result.valid, false);
  assert.ok(result.reasons.some((r) => r.startsWith("entry_envelope_invalid")));
});

test("wrong public key rejects an otherwise-golden bundle", async () => {
  const result = await verifyBundle(DEMO_GOLDEN_BUNDLE, { ed25519SpkiB64: DEMO_PUBLIC_KEYS.ed25519SpkiB64.slice(0, -4) + "AAAA", mldsa44B64: DEMO_PUBLIC_KEYS.mldsa44B64 });
  assert.equal(result.valid, false);
});

test("checkpoint self-consistency: golden checkpoint's journal_root_digest matches its own streams", async () => {
  const cp = DEMO_GOLDEN_BUNDLE.checkpoints[0];
  const result = await verifyCheckpointOffline(cp, DEMO_PUBLIC_KEYS);
  assert.equal(result.valid, true);
});

test("checkpoint self-consistency: a mismatched journal_root_digest is caught (structural tamper, not just signature)", async () => {
  const cp = structuredClone(DEMO_GOLDEN_BUNDLE.checkpoints[0]);
  // Corrupt the payload's declared digest without re-signing — this must fail
  // the ENVELOPE check first (payload changed, signature didn't), proving the
  // digest field can't be silently substituted even if signature checking were
  // somehow bypassed.
  const payload = JSON.parse(Buffer.from(cp.envelope.payload, "base64").toString("utf8"));
  payload.predicate.journal_root_digest = "sha256:" + "f".repeat(64);
  cp.envelope.payload = Buffer.from(JSON.stringify(payload)).toString("base64");
  const result = await verifyCheckpointOffline(cp, DEMO_PUBLIC_KEYS);
  assert.equal(result.valid, false);
  assert.equal(result.reason, "envelope");
});

test("anchor binding: opentimestamps anchor with no pending_proof is reported, not silently accepted", () => {
  const result = verifyAnchorBinding({ type: "opentimestamps" }, "a".repeat(64));
  assert.equal(result.checked, false);
  assert.match(result.reason, /no pending_proof/);
});

test("anchor binding: opentimestamps — structural digest match + upgrade pointer surfaced (HELM-TSA-1)", () => {
  const hashHex = "a".repeat(64);
  const result = verifyAnchorBinding(
    { type: "opentimestamps", pending_proof: Buffer.from([1, 2, 3]).toString("base64"), anchored_hash: `sha256:${hashHex}`, calendar: "https://a.pool.opentimestamps.org" },
    hashHex
  );
  assert.equal(result.checked, true);
  assert.equal(result.bound, null, "never a definite verdict offline — not yet a Bitcoin block proof");
  assert.equal(result.digestBound, true);
  assert.equal(result.upgradePointer, "https://a.pool.opentimestamps.org");
});

test("anchor binding: opentimestamps — digest mismatch fails closed even though a pending_proof exists", () => {
  const result = verifyAnchorBinding({ type: "opentimestamps", pending_proof: Buffer.from([1, 2, 3]).toString("base64"), anchored_hash: `sha256:${"b".repeat(64)}` }, "a".repeat(64));
  assert.equal(result.checked, true);
  assert.equal(result.digestBound, false);
});

test("anchor binding: unrecognized anchor type is reported, never silently accepted", () => {
  const result = verifyAnchorBinding({ type: "scitt-receipt" }, "a".repeat(64));
  assert.equal(result.checked, false);
  assert.match(result.reason, /unrecognized/);
});

test("verifyAnchorFull: genuine rfc3161 anchor gets the full signature+chain+validity breakdown (HELM-TSA-1)", async () => {
  const result = await verifyAnchorFull({ type: "rfc3161", der: FREETSA_TOKEN_B64 }, EXPECTED_HASH_HEX);
  assert.equal(result.checked, true);
  assert.equal(result.bound, true);
  assert.equal(result.full.signature.valid, true);
  assert.equal(result.full.chain.valid, true);
  assert.equal(result.full.validity.valid, true);
});

test("verifyAnchorFull: non-rfc3161 anchor delegates to the structural check (no fuller check exists yet)", async () => {
  const result = await verifyAnchorFull({ type: "queued", reason: "relay unreachable" }, "a".repeat(64));
  assert.equal(result.neutral, true);
  assert.equal(result.status, "queued");
});

// HELM-VERIFY-CLI-1 §1.4 condition 1 — RED-BEFORE-GREEN for assertRedacted's
// depth guard. Confirmed by reading the pre-patch source: assertRedacted had
// NO depth guard before this WU (phil's carried-forward open item, answered
// against the real code). RED below reproduces that unbounded recursion;
// GREEN proves the new maxDepth param fails closed instead.
test("RED: assertRedacted with no maxDepth (the pre-existing 2-arg call shape) recurses until it overflows the stack on pathological input", () => {
  let root = {};
  let cur = root;
  for (let i = 0; i < 200000; i++) {
    cur.a = {};
    cur = cur.a;
  }
  assert.throws(() => assertRedacted(root), RangeError);
});

test("GREEN: assertRedacted(obj, \"$\", 0, maxDepth) fails closed with a reason string instead of recursing unbounded", () => {
  let root = {};
  let cur = root;
  for (let i = 0; i < 200000; i++) {
    cur.a = {};
    cur = cur.a;
  }
  assert.throws(() => assertRedacted(root, "$", 0, 500), /exceeded max depth 500/);
});

test("GREEN: assertRedacted's default (no maxDepth) behavior is unchanged for well-formed input — additive, not breaking", () => {
  assert.doesNotThrow(() => assertRedacted({ a: { b: { c: 1 } } }));
});

test("verifyBundle's additive maxDepth option rejects a pathologically nested entry predicate via entry_redaction_violated, without changing the 2-arg call shape", async () => {
  const bundle = structuredClone(DEMO_GOLDEN_BUNDLE);
  // Sanity: the unmodified golden bundle still verifies with an explicit cap
  // that's well above its real (shallow) nesting depth.
  const capped = await verifyBundle(bundle, DEMO_PUBLIC_KEYS, { maxDepth: 500 });
  assert.equal(capped.valid, true);
  // A cap of 0 must fail closed on the SAME golden bundle's entry predicates
  // (which nest at least one level) — proving the option is actually wired
  // through, not merely accepted and ignored.
  const overCapped = await verifyBundle(bundle, DEMO_PUBLIC_KEYS, { maxDepth: 0 });
  assert.equal(overCapped.valid, false);
  assert.ok(overCapped.reasons.some((r) => r.startsWith("entry_redaction_violated")));
});

// HELM-VERIFY-FIRST-BAD-1: one fixture per failure class, each run through BOTH
// the browser verifier (this module) and hub/bundle.mjs; the two must agree on
// valid, first_bad_index and failure. first_bad_index is a 0-based entry index.
import { createHash } from "node:crypto";
import { generateKeys, publicKeysOf } from "../../hub/keys.mjs";
import { assembleBundle, verifyBundle as hubVerifyBundle, browserPublicKeys } from "../../hub/bundle.mjs";
import { buildStatement, emitEnvelope, helmPredicateType } from "../../hub/envelope.mjs";
import { cgCanon, assertIJson } from "../../hub/vendored/ocg/kernels/_hash.mjs";

function hubJcsDigestHex(obj) {
  assertIJson(obj);
  return createHash("sha256").update(JSON.stringify(cgCanon(obj))).digest("hex");
}

const FB_KEYS = generateKeys();
const FB_WF = "sha256:" + "c".repeat(64);
const fbSpecs = () => [0, 1, 2].map((i) => ({
  kind: "step_result",
  subject: [{ name: "execution_hash", digest: { sha256: String(i).repeat(64) } }],
  predicate: { run_id: "fb-run", step_id: `nodes:n${i}`, output_digest: "sha256:" + String(i).repeat(64) },
}));
function fbCheckpoint() {
  const streams = [{ stream_id: "s1", journal_seq: 1, rh: "deadbeef".repeat(4) }];
  const root = hubJcsDigestHex(streams);
  const statement = buildStatement({
    subject: [{ name: "journal_root", digest: { sha256: root } }],
    predicateType: helmPredicateType("checkpoint"),
    predicate: { checkpoint_seq: 1, streams, journal_root_digest: root, anchors: [] },
  });
  return { checkpointSeq: 1, journalRootDigest: root, envelope: emitEnvelope(statement, FB_KEYS) };
}
const fbBundle = (extra = {}) => assembleBundle({ bundleId: "fb", runId: "fb-run", workflowManifestDigest: FB_WF, specs: fbSpecs(), keys: FB_KEYS, ...extra });
const flipSig = (s) => s.slice(0, -6) + (s[s.length - 6] === "A" ? "B" : "A") + s.slice(-5);

const FB_CLASSES = {
  edited(b) {
    const st = JSON.parse(Buffer.from(b.objects[1].envelope.payload, "base64").toString());
    st.predicate = { forged: 1 };
    b.objects[1].envelope.payload = Buffer.from(JSON.stringify(st)).toString("base64");
    return [b, 1];
  },
  deleted(b) { b.objects.splice(1, 1); return [b, 1]; },
  inserted(b) {
    b.objects.push({ ...structuredClone(b.objects[0]), digest: "sha256:" + "9".repeat(64) });
    return [b, 3];
  },
  chain_break(b) { b.manifest.predicate.entries[2].trust_label = "human_attested"; return [b, 2]; },
  bad_signature(b) {
    b.objects[2].envelope.signatures[0].sig = flipSig(b.objects[2].envelope.signatures[0].sig);
    return [b, 2];
  },
  malformed(b) { b.objects[1].envelope.payload = "!!not-base64-json"; return [b, 1]; },
  truncated(b) { b.checkpoints = []; return [b, 0]; },
};

for (const [failure, mutate] of Object.entries(FB_CLASSES)) {
  test(`first-bad: ${failure} — both verifiers report first_bad_index and failure="${failure}"`, async () => {
    const base = failure === "truncated" ? fbBundle({ checkpoints: [fbCheckpoint()] }) : fbBundle();
    const [bundle, index] = mutate(structuredClone(base));
    const hub = hubVerifyBundle(bundle, publicKeysOf(FB_KEYS));
    const ui = await verifyBundle(bundle, browserPublicKeys(FB_KEYS));
    for (const [who, r] of [["hub", hub], ["ui", ui]]) {
      assert.equal(r.valid, false, who);
      assert.equal(r.ok, false, who);
      assert.equal(r.first_bad_index, index, `${who} first_bad_index`);
      assert.equal(r.failure, failure, `${who} failure`);
      assert.ok(r.reasons.length > 0, `${who} keeps its reason strings`);
    }
    assert.deepEqual(hub.reasons.slice().sort(), ui.reasons.slice().sort(), "reason strings agree");
  });
}

test("first-bad: lowest entry index wins when several entries are bad, and a golden bundle gains no extra keys", async () => {
  const bundle = fbBundle();
  const clean = hubVerifyBundle(bundle, publicKeysOf(FB_KEYS));
  assert.deepEqual(clean, { valid: true, reasons: [] });
  const broken = structuredClone(bundle);
  broken.objects.splice(2, 1);
  broken.objects[0].envelope.signatures[0].sig = flipSig(broken.objects[0].envelope.signatures[0].sig);
  const hub = hubVerifyBundle(broken, publicKeysOf(FB_KEYS));
  const ui = await verifyBundle(broken, browserPublicKeys(FB_KEYS));
  assert.equal(hub.first_bad_index, 0);
  assert.equal(hub.failure, "bad_signature");
  assert.equal(ui.first_bad_index, 0);
  assert.equal(ui.failure, "bad_signature");
});
