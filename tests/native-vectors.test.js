// The native backend against the Rust core's reference vectors
// (spec/conformance/vectors/core-operations-v1.json): every response and every error (reason and
// message) must be the core's, byte for byte. The tape of the core's randomness, encapsulations
// and signatures is replayed through the provider, so the outputs are reproducible.
//
// Plan 20 builds the native backend in steps. A case listed in COMPLETE must pass in full, with
// its tape used up in order. For the other cases, the steps not yet served natively are listed in
// PENDING, one entry per step, so both a regression and a step that starts to pass show up here.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { NativeCore, CoreError } from "../src/native/core.js";
import { providerInvalid } from "../src/native/errors.js";
import { NodeProvider } from "../src/native/provider.js";
import { isComposed } from "../src/native/composed.js";

// The pinned Rust core and its specification (no native library needed: helpers.js loads one).
const RUST = process.env.PQCA_RUST_DIR || join(dirname(fileURLToPath(import.meta.url)), "..", "rust");
const VECTORS = JSON.parse(readFileSync(join(RUST, "spec", "conformance", "vectors", "core-operations-v1.json"), "utf8"));

const COMPLETE = new Set(["field-mode-a", "field-mode-b", "log-fields", "subject-fields", "keys-and-requests", "wire-envelopes", "files"]);

// Steps not yet served natively, by case: the step numbers, and why.
const PENDING = {
  primitives: {
    "KMAC256 (node:crypto has none; the core serves it)": [18, 19, 20],
  },
};

const sha256 = (b) => crypto.createHash("sha256").update(b).digest("hex");

/** The node:crypto provider with the core's recorded randomness, encapsulations and signatures.
 * Strict: entries are used in order and must all be used. Otherwise an encapsulation or signature
 * is found by its key or message hash, so a step not yet served does not shift the rest. */
class TapedProvider extends NodeProvider {
  constructor(tape, strict) {
    super();
    this.random = tape.random.map((h) => Buffer.from(h, "hex"));
    this.encapsulations = [...tape.encapsulations];
    this.signatures = [...tape.signatures];
    this.strict = strict;
  }

  take(list, match, what) {
    const i = this.strict ? 0 : list.findIndex(match);
    if (i < 0 || i >= list.length || !match(list[i])) throw new Error(`tape: no ${what} for this call`);
    return list.splice(i, 1)[0];
  }

  randomBytes(n) {
    const r = this.random.shift();
    if (!r || r.length !== n) throw new Error("tape: randomness of another length");
    return r;
  }

  // Hybrids and composites are taped part by part: the provider splits them and calls these again.
  kemEncapsulate(algorithm, publicKey) {
    if (isComposed(algorithm)) return super.kemEncapsulate(algorithm, publicKey);
    this.require(algorithm);
    // A refused call recorded nothing: refuse the same public keys before replaying.
    super.kemEncapsulate(algorithm, publicKey);
    const h = sha256(publicKey);
    const e = this.take(this.encapsulations, (x) => x.algorithm === algorithm && x.public_key_sha256 === h, "encapsulation");
    return { ciphertext: Buffer.from(e.ciphertext, "hex"), sharedSecret: Buffer.from(e.shared_secret, "hex") };
  }

  sign(algorithm, privateKey, message, context) {
    if (isComposed(algorithm)) return super.sign(algorithm, privateKey, message, context);
    // A refused call recorded nothing: the providers refuse a context over 255 bytes (FIPS 204
    // and 205) before signing, so the replay does too.
    if (context.length > 255) throw providerInvalid();
    const h = sha256(message);
    const c = Buffer.from(context).toString("hex");
    const s = this.take(this.signatures, (x) => x.algorithm === algorithm && x.message_sha256 === h && x.context === c, "signature");
    return Buffer.from(s.signature, "hex");
  }

  used() {
    return this.random.length + this.encapsulations.length + this.signatures.length === 0;
  }
}

/** Replaces "$repeat:<hex byte>:<count>" with the Base64 of that many bytes, and "${name}" with
 * the handle identifier bound earlier. */
function prepare(v, vars) {
  if (typeof v === "string") {
    const rep = /^\$repeat:([0-9a-f]{2}):(\d+)$/.exec(v);
    if (rep) return Buffer.alloc(Number(rep[2]), parseInt(rep[1], 16)).toString("base64");
    const name = /^\$\{(\w+)\}$/.exec(v);
    if (name) return vars.get(name[1]) ?? v;
    return v;
  }
  if (Array.isArray(v)) return v.map((x) => prepare(x, vars));
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, prepare(x, vars)]));
  return v;
}

/** Whether `actual` matches `expected`, binding "${name}" and checking "$sha256:<hex>:<length>". */
function matches(expected, actual, vars) {
  if (typeof expected === "string") {
    const name = /^\$\{(\w+)\}$/.exec(expected);
    if (name) {
      if (typeof actual !== "string") return false;
      if (vars.has(name[1])) return vars.get(name[1]) === actual;
      vars.set(name[1], actual);
      return true;
    }
    const digest = /^\$sha256:([0-9a-f]{64}):(\d+)$/.exec(expected);
    if (digest) {
      if (typeof actual !== "string") return false;
      const bytes = Buffer.from(actual, "base64");
      return bytes.length === Number(digest[2]) && sha256(bytes) === digest[1];
    }
    return expected === actual;
  }
  if (Array.isArray(expected)) {
    return Array.isArray(actual) && expected.length === actual.length && expected.every((x, i) => matches(x, actual[i], vars));
  }
  if (expected && typeof expected === "object") {
    if (!actual || typeof actual !== "object" || Array.isArray(actual)) return false;
    const keys = Object.keys(expected);
    return keys.length === Object.keys(actual).length && keys.every((k) => k in actual && matches(expected[k], actual[k], vars));
  }
  return expected === actual;
}

/** Runs a case; returns the step numbers that did not give the core's answer, with what came. */
function runCase(c, strict) {
  const provider = new TapedProvider(c.tape, strict);
  const core = new NativeCore({ provider, counterIds: true });
  const vars = new Map();
  const failed = new Map();
  c.steps.forEach((step, i) => {
    const request = JSON.stringify(prepare(step.request, vars));
    let got;
    try {
      got = { response: JSON.parse(core.call(step.operation, request)) };
    } catch (e) {
      if (!(e instanceof CoreError)) {
        failed.set(i, `${step.operation}: ${e.message}`);
        return;
      }
      got = { error: { message: e.message, reason: e.reason } };
    }
    const ok = step.response ? got.response && matches(step.response, got.response, vars) : got.error && matches(step.error, got.error, vars);
    if (!ok) failed.set(i, `${step.operation}: got ${JSON.stringify(got).slice(0, 300)}`);
  });
  return { failed, used: provider.used() };
}

for (const c of VECTORS.cases) {
  test(`native backend, vectors: ${c.id}`, (t) => {
    const strict = COMPLETE.has(c.id);
    const { failed, used } = runCase(c, strict);
    const pending = new Set(Object.values(PENDING[c.id] ?? {}).flat());
    t.diagnostic(`${c.steps.length - failed.size} of ${c.steps.length} steps give the core's answer`);
    // PQCA_VECTORS_VERBOSE=1 lists each step that does not give the core's answer.
    if (process.env.PQCA_VECTORS_VERBOSE) for (const [i, m] of failed) t.diagnostic(`step ${i}: ${m}`);
    if (strict) {
      assert.deepEqual([...failed.entries()], []);
      assert.ok(used, "tape not used up");
      return;
    }
    if (!(c.id in PENDING)) return; // not started: progress only
    const unexpected = [...failed.entries()].filter(([i]) => !pending.has(i));
    assert.deepEqual(unexpected, [], "steps that should pass");
    const nowPassing = [...pending].filter((i) => !failed.has(i));
    assert.deepEqual(nowPassing, [], "steps listed as pending that now pass: remove them from PENDING");
  });
}
