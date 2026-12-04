// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Post Oak Labs, Inc.
// Evidence bundle assembler (HELM-H7, SPEC.md §26.7): packages a run's §26.4
// objects + checkpoints + anchors into a self-contained, offline-verifiable
// archive. Every entry is signed (§26.2 DSSE/in-toto), labeled with EXACTLY
// one §26.6 trust label (never collapsed), and the archive is redacted by
// default before export.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { assertIJson } from "./vendored/ocg/kernels/_hash.mjs";
import { recordCanonV1 } from "./record-canon-v1.mjs"; // helm record canonicalization v1 (frozen) — HELM-CANON-SPLIT-1
import { buildStatement, emitEnvelope, verifyEnvelope, helmPredicateType } from "./envelope.mjs";
import { validate } from "../scripts/lib/schema-validator.mjs";
import { verifyBundle as verifyBundleOffline, verifyAnchorBinding, firstBad, EVIDENCE_ENVELOPE_RECEIPT_KIND } from "../ui/lib/verify-bundle.mjs";
import { envelopeDigest as envelopeDigestOffline } from "../ui/lib/verify-envelope.mjs";
import { buildStandaloneVerifierHtml } from "../ui/lib/standalone-verifier.mjs";
import { buildAuditorHtml } from "../ui/lib/auditor-pdf.mjs";
import { buildZip } from "../ui/lib/zip-writer.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const MANIFEST_SCHEMA = JSON.parse(
  readFileSync(join(HERE, "..", "schema", "evidence_bundle_manifest.schema.json"), "utf8")
);
const PRESENTER_SCHEMA = JSON.parse(
  readFileSync(join(HERE, "..", "schema", "presenter.schema.json"), "utf8")
);

export const REDACTION_PROFILE = "default-v1";

// §26.4 object kind -> §26.6 trust label. A kernel-run step result (this
// module's own "step_result" kind, produced by kernel-runner.mjs) is
// kernel_verified by construction — the runner already proved reproduction
// before returning. Callers MAY override per-object when a kind legitimately
// needs a different label than its default (never to weaken §26.6's meaning,
// only e.g. a hash-only passthrough that never touched a kernel or a human).
const DEFAULT_TRUST_LABEL = {
  step_result: "kernel_verified",
  execution_state: "kernel_verified",
  connector_attestation: "connector_asserted",
  policy_decision: "hash_verified",
  review_task: "human_attested",
  review_decision: "human_attested",
  override: "human_attested",
  agent_delegation: "hash_verified",
  external_action_intent: "hash_verified",
  external_action_receipt: "external_ack_captured",
  disclosure_receipt: "hash_verified",
  // HELMCHECK-BUILD-1: a `helm check` recompute result is produced the same
  // way step_result is — a direct kernel-runner.mjs invocation that already
  // proved reproduction before returning — so it earns the same label.
  check_result: "kernel_verified",
  // HELM-WATCH-RECEIPT-1: a freshness receipt is a computed VIEW over
  // already-journaled entries (Q2 — never a parallel source of truth,
  // no kernel re-executed to produce it), so it earns hash_verified, not
  // kernel_verified — the same reasoning policy_decision already gets.
  freshness_receipt: "hash_verified",
  // HELM-ENVELOPE-INTEGRATION-1: an AINumbers Evidence Envelope v0.1 receipt is a
  // hash+signature integrity artifact (schema shape, Ed25519 signature, chain
  // link) with no live connector call and no human review folded in — the same
  // "unchanged relative to its stated preimage" claim hash_verified already means.
  [EVIDENCE_ENVELOPE_RECEIPT_KIND]: "hash_verified",
};

// Structural redaction backstop (§26.7 "no secret values, no raw credential
// material, no unredacted payloads"): objects entering a bundle are expected
// to already be digest-only summaries (e.g. connector_attestation carries
// payload_digest, never raw bytes) — this refuses known-dangerous field
// names outright so a mistake upstream can't leak through silently.
const FORBIDDEN_FIELD_NAMES = new Set([
  "access_token", "refresh_token", "id_token", "secret", "secretKey", "privateKey",
  "password", "api_key", "raw_payload", "payload_bytes", "payload_body",
]);

function assertRedacted(obj, path = "$") {
  if (Array.isArray(obj)) { obj.forEach((v, i) => assertRedacted(v, `${path}[${i}]`)); return; }
  if (obj && typeof obj === "object") {
    for (const [k, v] of Object.entries(obj)) {
      if (FORBIDDEN_FIELD_NAMES.has(k)) {
        throw new Error(`evidence bundle: default redaction violated — "${path}.${k}" looks like a secret/raw payload and must not be exported`);
      }
      assertRedacted(v, `${path}.${k}`);
    }
  }
}

function jcsDigestHex(obj) {
  assertIJson(obj);
  return createHash("sha256").update(recordCanonV1(obj)).digest("hex");
}

function sha256ref(hex) {
  return `sha256:${hex}`;
}

// digest of a signed envelope = digest of its statement (the same convention
// checkpoint.mjs uses for journal_root_digest) — a verifier can recompute it
// from the envelope alone, with zero network access.
function statementOf(envelope) {
  return JSON.parse(Buffer.from(envelope.payload, "base64").toString("utf8"));
}

function envelopeDigest(envelope) {
  return sha256ref(jcsDigestHex(statementOf(envelope)));
}

// Signs one §26.4 object into a DSSE envelope. spec: { kind, subject,
// predicate, trustLabel? }. subject follows §26.2 (digests of bound
// artifacts, e.g. [{ name, digest: { sha256 } }]).
export function sealBundleObject({ kind, subject, predicate, trustLabel }, keys) {
  assertRedacted(predicate);
  const label = trustLabel ?? DEFAULT_TRUST_LABEL[kind];
  if (!label) throw new Error(`evidence bundle: no default trust label for kind "${kind}" — pass trustLabel explicitly`);
  const statement = buildStatement({ subject, predicateType: helmPredicateType(kind), predicate });
  const envelope = emitEnvelope(statement, keys);
  return { kind, digest: envelopeDigest(envelope), trust_label: label, envelope };
}

// specs: array of { kind, subject, predicate, trustLabel? } (raw objects to
// seal) OR already-sealed { kind, digest, trust_label, envelope } (e.g. a
// checkpoint envelope reused as-is). checkpoints: array of checkpoint.mjs
// buildCheckpoint() results ({ checkpointSeq, journalRootDigest, envelope }).
export function assembleBundle({ bundleId, runId, workflowManifestDigest, specs, checkpoints = [], anchorsRef = [], keys, presenter }) {
  const sealed = specs.map((s) => (s.envelope && s.digest ? s : sealBundleObject(s, keys)));
  const entries = sealed.map(({ kind, digest, trust_label }) => ({ kind, digest, trust_label }));
  const checkpointsRef = checkpoints.map((cp) => envelopeDigest(cp.envelope));

  const manifestPredicate = {
    bundle_id: bundleId,
    run_id: runId,
    workflow_manifest_digest: workflowManifestDigest,
    entries,
    checkpoints_ref: checkpointsRef,
    anchors_ref: anchorsRef,
    redaction_profile: REDACTION_PROFILE,
  };
  const errs = validate(MANIFEST_SCHEMA, manifestPredicate);
  if (errs.length) throw new Error(`evidence bundle: manifest fails schema — ${errs.join("; ")}`);

  const manifestStatement = buildStatement({
    subject: [{ name: "workflow_manifest", digest: { sha256: workflowManifestDigest.replace(/^sha256:/, "") } }],
    predicateType: helmPredicateType("evidence_bundle_manifest"),
    predicate: manifestPredicate,
  });
  const manifestEnvelope = emitEnvelope(manifestStatement, keys);

  // presenter (HELM-P4-J2): deliberately NOT part of manifestPredicate — it
  // travels as an unsigned sibling field so co-brand swaps can never move
  // bundle.manifest.envelope's signed digest or affect verifyBundle().
  if (presenter !== undefined) {
    const presenterErrs = validate(PRESENTER_SCHEMA, presenter);
    if (presenterErrs.length) throw new Error(`evidence bundle: presenter fails schema — ${presenterErrs.join("; ")}`);
  }

  return {
    manifest: { predicate: manifestPredicate, envelope: manifestEnvelope },
    objects: sealed,
    checkpoints,
    ...(presenter !== undefined ? { presenter } : {}),
  };
}

// Zero-network, offline verification (§26.7 conformance requirement).
// Checks: manifest envelope + schema, every entry's object envelope verifies
// and its recomputed digest/kind/trust_label match the manifest exactly (no
// silent substitution), every checkpoint envelope verifies and is referenced,
// and the whole bundle passes the redaction backstop. Returns
// { valid, reasons[] } — never throws on a bad bundle (that's what a
// TAMPERED-BUNDLE fixture asserts against).
//
// HELM-VERIFY-FIRST-BAD-1: a failing bundle also carries { ok:false,
// first_bad_index, failure } — see firstBad() in ui/lib/verify-bundle.mjs
// (shared, so this verifier and the browser one agree on every fixture). A
// valid bundle still returns exactly { valid:true, reasons:[] }.
export function verifyBundle(bundle, publicKeys) {
  const reasons = [];
  const events = [];
  const flag = (failure, index, rank, reason) => {
    reasons.push(reason);
    events.push({ failure, index, rank });
  };
  const done = () => ({ valid: reasons.length === 0, reasons, ...firstBad(events) });
  const tryVerify = (envelope) => {
    try { return verifyEnvelope(envelope, publicKeys); } catch { return { valid: false }; }
  };

  const manifestResult = tryVerify(bundle.manifest.envelope);
  if (!manifestResult.valid) {
    flag("bad_signature", null, 0, "manifest_envelope_invalid");
    return done();
  }
  const predicate = manifestResult.statement.predicate;
  const schemaErrs = validate(MANIFEST_SCHEMA, predicate);
  if (schemaErrs.length) flag("malformed", null, 0, `manifest_schema_invalid: ${schemaErrs.join("; ")}`);
  if (jcsDigestHex(predicate) !== jcsDigestHex(bundle.manifest.predicate)) {
    let at = null;
    const signedEntries = predicate.entries ?? [];
    const copyEntries = bundle.manifest.predicate?.entries ?? [];
    for (let i = 0; i < Math.max(signedEntries.length, copyEntries.length); i++) {
      if (jcsDigestHex(signedEntries[i] ?? null) !== jcsDigestHex(copyEntries[i] ?? null)) { at = i; break; }
    }
    flag("chain_break", at, at ?? 0, "manifest_predicate_mismatch");
  }

  const objectsByDigest = new Map(bundle.objects.map((o) => [o.digest, o]));
  for (const [idx, entry] of predicate.entries.entries()) {
    const obj = objectsByDigest.get(entry.digest);
    if (!obj) { flag("deleted", idx, idx, `entry_object_missing:${entry.digest}`); continue; }
    if (obj.kind !== entry.kind) { flag("edited", idx, idx, `entry_kind_mismatch:${entry.digest}`); continue; }
    if (obj.trust_label !== entry.trust_label) { flag("edited", idx, idx, `entry_trust_label_mismatch:${entry.digest}`); continue; }
    const objResult = tryVerify(obj.envelope);
    if (!objResult.valid) {
      let cls;
      try {
        cls = envelopeDigest(obj.envelope) !== entry.digest ? "edited" : "bad_signature";
      } catch {
        cls = "malformed";
      }
      flag(cls, idx, idx, `entry_envelope_invalid:${entry.digest}`);
      continue;
    }
    if (envelopeDigest(obj.envelope) !== entry.digest) { flag("edited", idx, idx, `entry_digest_mismatch:${entry.digest}`); continue; }
    try {
      assertRedacted(objResult.statement.predicate);
    } catch {
      flag("malformed", idx, idx, `entry_redaction_violated:${entry.digest}`);
    }
  }

  const entryDigests = new Set(predicate.entries.map((e) => e.digest));
  for (const [j, o] of bundle.objects.entries()) {
    if (!entryDigests.has(o.digest)) flag("inserted", j, 1e6 + j, `object_not_in_manifest:${o.digest}`);
  }

  const checkpointDigests = new Set((bundle.checkpoints ?? []).map((cp) => envelopeDigest(cp.envelope)));
  for (const [k, ref] of predicate.checkpoints_ref.entries()) {
    if (!checkpointDigests.has(ref)) flag("truncated", k, 2e6 + k, `checkpoint_missing:${ref}`);
  }
  for (const [k, cp] of (bundle.checkpoints ?? []).entries()) {
    const cpResult = tryVerify(cp.envelope);
    if (!cpResult.valid) flag("bad_signature", k, 3e6 + k, `checkpoint_envelope_invalid:${envelopeDigest(cp.envelope)}`);
  }

  return done();
}

// Node KeyObject/Uint8Array keypair (loadOrCreateKeys() shape) -> the base64
// SPKI shape the WebCrypto-based offline verifier chain (ui/lib/verify-*.mjs,
// embedded in verify.html) expects — same conversion gen-verify-demo-fixture.mjs
// hand-does for the Verify view's built-in demo.
export function browserPublicKeys(keys) {
  return {
    ed25519SpkiB64: keys.ed25519.publicKey.export({ format: "der", type: "spki" }).toString("base64"),
    mldsa44B64: Buffer.from(keys.mldsa44.publicKey).toString("base64"),
  };
}

// HELM-P3-V9 (HELM-PHASE3-BUILD-SPEC.md §3 items 1+3): packages an assembled
// bundle into bundle.zip — the shareable, offline-verifiable artifact. Runs
// the SAME WebCrypto verify chain the embedded verify.html will run (Node
// 22.5+ ships globalThis.crypto.subtle, so this is the real code path, not a
// simulation) both to prove the bundle actually verifies before it ships and
// to source the auditor.html's per-object/per-checkpoint detail. keys: the
// Node keypair (loadOrCreateKeys() shape) that signed the bundle.
export async function exportBundleZip(bundle, keys, { generatedAt } = {}) {
  const publicKeys = browserPublicKeys(keys);
  const verifyResult = await verifyBundleOffline(bundle, publicKeys);
  const manifestDigest = await envelopeDigestOffline(bundle.manifest.envelope);

  const checkpointsWithBinding = verifyResult.detail.checkpoints.map((cp) => {
    if (!cp.predicate) return cp;
    const anchors = (cp.predicate.anchors ?? []).map((a) => ({
      ...a,
      binding: verifyAnchorBinding(a, cp.predicate.journal_root_digest),
    }));
    return { ...cp, predicate: { ...cp.predicate, anchors } };
  });

  const verifyHtml = buildStandaloneVerifierHtml({ bundle, publicKeys });
  const auditorHtml = buildAuditorHtml({
    bundle,
    entries: verifyResult.detail.entries,
    checkpoints: checkpointsWithBinding,
    manifestDigest,
    generatedAt,
  });
  const readme = `Helm evidence bundle — ${bundle.manifest.predicate.bundle_id}\n\n` +
    `bundle.json   — the raw signed evidence bundle (this IS the evidence; everything else here is a view onto it)\n` +
    `verify.html   — open this in any browser, fully offline, to re-verify the bundle from scratch\n` +
    `auditor.html  — human-readable audit record; print or "print to PDF" for paper records\n\n` +
    `Bundle verified ${verifyResult.valid ? "VALID" : "INVALID"} at export time` +
    (verifyResult.reasons.length ? `: ${verifyResult.reasons.join("; ")}\n` : ".\n");

  return {
    valid: verifyResult.valid,
    reasons: verifyResult.reasons,
    zip: buildZip([
      { name: "bundle.json", data: JSON.stringify(bundle, null, 2) },
      { name: "verify.html", data: verifyHtml },
      { name: "auditor.html", data: auditorHtml },
      { name: "README.txt", data: readme },
    ]),
  };
}

// AGENTGLUE-BUILD-3 (AGENT-GLUE-BUILD-SPEC.md §(c)): a sibling to
// exportBundleZip that exports ONE run, not the whole estate. A full bundle's
// checkpoint covers the WHOLE journal_root_digest — every stream, many runs'
// worth of state — so handing over exportBundleZip's output to answer "prove
// this one run happened" hands over far more evidence than the question
// needs. This re-assembles a subset bundle (this run's sealed objects + the
// smallest checkpoint that covers them) and signs a fresh manifest over just
// that subset — same self-verifying shape as a full bundle (verifyBundle
// never assumes completeness of the whole estate, only internal consistency
// of what's present), no second Merkle/inclusion-proof implementation.
//
// bundle: an assembleBundle() result (or anything with the same
// { objects, checkpoints, manifest } shape) to slice from. runId: the run to
// extract. keys: the Node keypair (loadOrCreateKeys() shape) — needed to sign
// the subset's own manifest, since it covers a different entry/checkpoint set
// than the source bundle's manifest and so is a genuinely different
// statement.
export async function exportRunProofZip(bundle, runId, keys, { generatedAt } = {}) {
  const runObjects = bundle.objects.filter((obj) => {
    try {
      return statementOf(obj.envelope).predicate.run_id === runId;
    } catch {
      return false;
    }
  });
  if (runObjects.length === 0) {
    throw new Error(`evidence bundle: no objects found for run "${runId}"`);
  }

  const checkpoints = bundle.checkpoints ?? [];
  if (checkpoints.length === 0) {
    throw new Error(`evidence bundle: no checkpoint available to prove run "${runId}" offline`);
  }
  // "smallest" = fewest streams shared with a recipient who only asked about
  // one run; every checkpoint the source bundle carries already covers this
  // run's contribution (the caller only attaches checkpoints taken at or
  // after the run completed), so the earliest by checkpoint_seq is both
  // sufficient and minimal.
  const coveringCheckpoint = checkpoints.reduce((min, cp) => (cp.checkpointSeq < min.checkpointSeq ? cp : min));

  const subsetBundle = assembleBundle({
    bundleId: `${bundle.manifest.predicate.bundle_id}--run-${runId}`,
    runId,
    workflowManifestDigest: bundle.manifest.predicate.workflow_manifest_digest,
    specs: runObjects,
    checkpoints: [coveringCheckpoint],
    keys,
  });

  const publicKeys = browserPublicKeys(keys);
  const verifyResult = await verifyBundleOffline(subsetBundle, publicKeys);
  const manifestDigest = await envelopeDigestOffline(subsetBundle.manifest.envelope);

  const checkpointsWithBinding = verifyResult.detail.checkpoints.map((cp) => {
    if (!cp.predicate) return cp;
    const anchors = (cp.predicate.anchors ?? []).map((a) => ({
      ...a,
      binding: verifyAnchorBinding(a, cp.predicate.journal_root_digest),
    }));
    return { ...cp, predicate: { ...cp.predicate, anchors } };
  });

  const verifyHtml = buildStandaloneVerifierHtml({ bundle: subsetBundle, publicKeys });
  const auditorHtml = buildAuditorHtml({
    bundle: subsetBundle,
    entries: verifyResult.detail.entries,
    checkpoints: checkpointsWithBinding,
    manifestDigest,
    generatedAt,
  });
  const readme = `Helm per-run anchor proof — run "${runId}"\n\n` +
    `THIS IS A PER-RUN PROOF, NOT THE FULL EVIDENCE BUNDLE. It contains only the sealed objects for ` +
    `this one run plus the one checkpoint (checkpoint_seq ${coveringCheckpoint.checkpointSeq}) that covers ` +
    `them — not every stream and every checkpoint in the estate. Do not mistake this for the complete journal.\n\n` +
    `bundle.json   — the raw signed subset bundle (this IS the evidence; everything else here is a view onto it)\n` +
    `verify.html   — open this in any browser, fully offline, to re-verify the subset bundle from scratch\n` +
    `auditor.html  — human-readable audit record; print or "print to PDF" for paper records\n\n` +
    `Bundle verified ${verifyResult.valid ? "VALID" : "INVALID"} at export time` +
    (verifyResult.reasons.length ? `: ${verifyResult.reasons.join("; ")}\n` : ".\n");

  return {
    valid: verifyResult.valid,
    reasons: verifyResult.reasons,
    runId,
    checkpointSeq: coveringCheckpoint.checkpointSeq,
    zip: buildZip([
      { name: "bundle.json", data: JSON.stringify(subsetBundle, null, 2) },
      { name: "verify.html", data: verifyHtml },
      { name: "auditor.html", data: auditorHtml },
      { name: "README.txt", data: readme },
    ]),
  };
}
