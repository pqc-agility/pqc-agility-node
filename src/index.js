// PQC Agility for Node.js, over the library's C ABI (Blueprint Section 6.4).
//
// Four kinds of handle:
//   Engine       - runtime role of one service: protect and open fields, blind-index queries,
//                  messages; the library's adapters read keys and policies (io = rust).
//   Provisioning - provisioning or policy administration role: key versions, policies,
//                  transition actions, rotation jobs, audit checkpoints, the live CBOM.
//   Erasure      - retention-aware erasure (the erasure operator's database user).
//   Core         - the sans-I/O core (io = native): the application resolves keys itself and
//                  passes them in; no database, network or file access.
//
// Engine, Provisioning and Erasure reach databases and secrets stores, so every call runs on a
// worker thread and returns a Promise: the event loop is never blocked. Core computes only, and
// its calls return directly (files are streamed, asynchronously).
//
// Configuration: the deployment configuration object (spec/interfaces/schemas/
// deployment-config-v1.schema.json). Database credentials come from the environment
// ({env_prefix}_PASSWORD_FILE or {env_prefix}_PASSWORD), never from the configuration. Failures
// throw (or reject with) PqcaError, with a reason code and no secrets.
//
// Plaintext comes back as Buffer. JavaScript cannot wipe strings, so keep plaintext lifetimes
// short; request buffers this package builds are zeroed after each call, and the library wipes
// its own copies.

import { PqcaError } from "./errors.js";
import { lib, take, cstr } from "./ffi.js";
import { parseBackends, resolveBackends, nativeGap, CoreProvider, RoutedProvider, NodeProvider } from "./native/backends.js";
import { NativeCore } from "./native/core.js";
import { CoreError } from "./native/errors.js";
import { probe } from "./native/probe.js";

/** The deepest nesting of objects and arrays the core reads (interface contracts, Section 4.6). */
const MAX_DEPTH = 127;
const NO_JSON_FORM = "a value in the request has no JSON form";

/**
 * Checks a request against the adapter's refusals 3 and 4 (interface contracts, Section 4.6):
 * values with no JSON form the core accepts, and nesting past 127 levels. JSON.stringify would
 * otherwise change such values silently (NaN and Infinity become null, a Map becomes {}).
 * `undefined` in an object means an absent field, as JSON.stringify treats it.
 */
function check(v, depth) {
  // A value that writes itself (toJSON, such as Actor or Date) is checked as what it writes.
  if (v !== null && typeof v === "object" && typeof v.toJSON === "function") v = v.toJSON();
  switch (typeof v) {
    case "string":
      if (!v.isWellFormed()) throw new PqcaError("invalid_request", NO_JSON_FORM);
      return;
    case "number":
      if (!Number.isFinite(v)) throw new PqcaError("invalid_request", NO_JSON_FORM);
      return;
    case "boolean":
      return;
    case "object": {
      if (v === null) return;
      const array = Array.isArray(v);
      const proto = Object.getPrototypeOf(v);
      if (!array && proto !== Object.prototype && proto !== null) throw new PqcaError("invalid_request", NO_JSON_FORM);
      if (depth + 1 > MAX_DEPTH) throw new PqcaError("invalid_request", "the request is nested more than 127 levels");
      if (array) {
        for (const x of v) {
          if (x === undefined) throw new PqcaError("invalid_request", NO_JSON_FORM);
          check(x, depth + 1);
        }
      } else {
        for (const [k, x] of Object.entries(v)) {
          if (!k.isWellFormed()) throw new PqcaError("invalid_request", NO_JSON_FORM);
          if (x !== undefined) check(x, depth + 1);
        }
      }
      return;
    }
    default:
      // bigint, symbol, function, undefined
      throw new PqcaError("invalid_request", NO_JSON_FORM);
  }
}

/** A request (or configuration) as JSON, after the adapter's checks. */
function toJson(value) {
  check(value, 0);
  return JSON.stringify(value);
}

export { PqcaError };


/** Runs `f`, giving a CoreError of the native code as a PqcaError. */
function asPqca(f) {
  try {
    return f();
  } catch (e) {
    if (e instanceof CoreError) throw new PqcaError(e.reason, e.message);
    throw e;
  }
}

/** The backend settings of a configuration, checked, and the configuration for the Rust core. */
function nativeSettings(config) {
  return asPqca(() => parseBackends(config));
}

/** Who runs `a` natively here: node:crypto on this Node.js's OpenSSL. */
const NATIVE_PROVIDER = `node:crypto (OpenSSL ${process.versions.openssl})`;

/** The provider per algorithm, from a backend map and the core's providers (null: unknown). */
function providersOf(map, core) {
  const out = {};
  for (const [a, b] of map) {
    if (b === "native") out[a] = NATIVE_PROVIDER;
    else if (b === "core") out[a] = core?.[a] ?? "pqc-agility core";
  }
  return out;
}

let nativeLineWritten = false;

/** One line on standard error, once per process, when the native backend serves anything. */
function nativeStartupLine(map) {
  if (nativeLineWritten) return;
  nativeLineWritten = true;
  const count = (b) => [...map.values()].filter((x) => x === b).length;
  const none = count("none");
  const unserved = none ? `, ${none} not served (refused when used)` : "";
  try {
    process.stderr.write(
      `pqc-agility: native backend (preview): ${count("native")} algorithms run in ${NATIVE_PROVIDER}${unserved}; Core.backends() lists them\n`,
    );
  } catch {
    // A warning must never stop a Core from opening.
  }
}

/** The native library's version. */
export function version() {
  return lib.version();
}

/** Who acts, for audit and approvals (canonical lowercase UUIDs). */
export class Actor {
  constructor(actorId, correlationId, requestRef = null) {
    this.actorId = actorId;
    this.correlationId = correlationId;
    this.requestRef = requestRef;
    Object.freeze(this);
  }

  toJSON() {
    return { actor_id: this.actorId, correlation_id: this.correlationId, request_ref: this.requestRef };
  }
}

// ---- Internals

const b64 = (bytes) => {
  if (typeof bytes === "string") return Buffer.from(bytes, "utf8").toString("base64");
  if (ArrayBuffer.isView(bytes)) return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  throw new PqcaError("invalid_request", `a value to protect or a key must be a string, a Buffer or a Uint8Array (got ${bytes === null ? "null" : typeof bytes})`);
};
const unb64 = (text) => Buffer.from(text, "base64");
const opt = (v) => (v === undefined ? null : v);
const big = (v) => (v === undefined || v === null ? null : String(v));

function fail(code, errPtr) {
  const text = take(errPtr);
  if (text === null) return new PqcaError("internal", `call failed with status ${code}`);
  const e = JSON.parse(text);
  return new PqcaError(e.reason ?? "internal", e.message ?? "", e.correlation_id ?? null);
}

/** An operation name for an error message: shown only when it looks like one, so a secret
 * passed by mistake is never echoed. */
function shown(name) {
  return typeof name === "string" && /^[a-z_]{1,40}$/.test(name) ? name : "(name not shown)";
}

// Async calls run on Koffi's worker threads, which queue at most a fixed number of calls and
// throw beyond it. This package keeps at most MAX_IN_FLIGHT native calls queued and waits in
// JavaScript for the rest, so a burst of requests waits instead of failing.
const MAX_IN_FLIGHT = 128;
let inFlight = 0;
const waiting = [];

async function slot() {
  if (inFlight < MAX_IN_FLIGHT) {
    inFlight += 1;
    return;
  }
  await new Promise((resolve) => waiting.push(resolve));
}

function release() {
  const next = waiting.shift();
  if (next) next();
  else inFlight -= 1;
}

function runAsync(fn, args) {
  return new Promise((resolve, reject) => {
    fn.async(...args, (err, code) => (err ? reject(err) : resolve(code)));
  });
}

// Each handle kind's operations as the loaded library reports them, asked once per process.
const operations = new Map();

// Handles not closed by the application are closed when collected.
const finalizer = new FinalizationRegistry(({ kind, handle }) => lib[kind].close(handle));

class Handle {
  static kind = "";
  #handle = null;
  #token = {};

  /** @internal */
  _init(handle) {
    this.#handle = handle;
    finalizer.register(this, { kind: this.constructor.kind, handle }, this.#token);
  }

  /** @internal */
  static _openSync(config) {
    const kind = this.kind;
    const cfg = cstr(toJson(config));
    const out = [null];
    const err = [null];
    try {
      const code = lib[kind].open(cfg, out, err);
      if (code !== 0) throw fail(code, err[0]);
    } finally {
      cfg.fill(0);
    }
    return out[0];
  }

  /** @internal */
  static async _openAsync(config) {
    const kind = this.kind;
    if (kind === "engine" && config && typeof config === "object" && !("language_runtime" in config)) {
      // The engine records the runtime in the provider inventory (the CBOM's modules).
      config = { ...config, language_runtime: `Node.js ${process.versions.node}` };
    }
    const cfg = cstr(toJson(config));
    const out = [null];
    const err = [null];
    await slot();
    try {
      const code = await runAsync(lib[kind].open, [cfg, out, err]);
      if (code !== 0) throw fail(code, err[0]);
    } finally {
      cfg.fill(0);
      release();
    }
    return out[0];
  }

  #prepare(operation) {
    if (this.#handle === null) throw new PqcaError("closed", "the handle is closed");
    return this.#handle;
  }

  #known(operation, handle, sync) {
    const kind = this.constructor.kind;
    if (operation === "operations" || operations.has(kind)) {
      const known = operations.get(kind);
      if (operation !== "operations" && known && !known.has(operation)) {
        throw new PqcaError(
          "unsupported",
          `the native library ${version()} has no pqca_${kind} operation ${shown(operation)}`,
        );
      }
      return null;
    }
    // Not asked yet: ask (synchronously: one short call, no I/O) and check again.
    let known = null;
    try {
      known = new Set(this.#rawSync(handle, "operations", {}).operations);
    } catch (e) {
      if (!(e instanceof PqcaError) || e.reason !== "invalid_request") throw e;
    }
    operations.set(kind, known);
    return this.#known(operation, handle, sync);
  }

  #rawSync(handle, operation, request) {
    const kind = this.constructor.kind;
    const op = cstr(operation);
    const req = cstr(toJson(request));
    const resp = [null];
    const err = [null];
    try {
      const code = lib[kind].call(handle, op, req, resp, err);
      if (code !== 0) {
        take(resp[0]);
        throw fail(code, err[0]);
      }
      const text = take(resp[0]);
      return text ? JSON.parse(text) : {};
    } finally {
      req.fill(0);
    }
  }

  async #rawAsync(handle, operation, request) {
    const kind = this.constructor.kind;
    const op = cstr(operation);
    const req = cstr(toJson(request));
    const resp = [null];
    const err = [null];
    await slot();
    try {
      const code = await runAsync(lib[kind].call, [handle, op, req, resp, err]);
      if (code !== 0) {
        take(resp[0]);
        throw fail(code, err[0]);
      }
      const text = take(resp[0]);
      return text ? JSON.parse(text) : {};
    } finally {
      req.fill(0);
      release();
    }
  }

  /** Runs a named operation synchronously (Core). */
  callSync(operation, request) {
    const handle = this.#prepare(operation);
    this.#known(operation, handle, true);
    return this.#rawSync(handle, operation, request);
  }

  /** Runs a named operation on a worker thread; resolves to the response object. */
  async call(operation, request) {
    const handle = this.#prepare(operation);
    this.#known(operation, handle, false);
    return this.#rawAsync(handle, operation, request);
  }

  /** Releases the handle. Calls still running finish first; later calls fail with reason
   * `closed`. Closing twice does nothing. */
  close() {
    const handle = this.#handle;
    this.#handle = null;
    if (handle !== null) {
      finalizer.unregister(this.#token);
      lib[this.constructor.kind].close(handle);
    }
  }

  [Symbol.dispose]() {
    this.close();
  }

  async [Symbol.asyncDispose]() {
    this.close();
  }
}

// ---- Engine

/** The runtime engine of one service. Open it with `await Engine.open(config)`. */
export class Engine extends Handle {
  static kind = "engine";

  static async open(config) {
    if (nativeSettings(config).asksNative) {
      throw new PqcaError(
        "invalid_config",
        "the native backend (crypto.backend, crypto.algorithm_backends) runs with Core (io native) in this preview; Engine runs its cryptography in the Rust core",
      );
    }
    const s = nativeSettings(config);
    const e = new Engine();
    e._init(await Engine._openAsync(config));
    try {
      let core = null;
      try {
        core = (await e.call("providers", {})).providers;
      } catch (err) {
        if (!(err instanceof PqcaError) || err.reason !== "unsupported") throw err;
      }
      e.#coreProviders = core;
      e.#backends = asPqca(() =>
        resolveBackends(s, {
          core: (a) => core === null || Object.hasOwn(core, a),
          nativeGap: () => "Engine runs its cryptography in the Rust core in this preview",
          nativeValidated: false,
        }),
      );
    } catch (err) {
      e.close();
      throw err;
    }
    return e;
  }

  #backends = null;
  #coreProviders = null;

  /** Which backend runs each registry algorithm: `core`, or `none` where the core does not serve
   * it (Engine runs all of its cryptography in the Rust core in this preview). */
  backends() {
    return Object.fromEntries(this.#backends);
  }

  /** The Rust core's provider running each algorithm it serves (for example `aws-lc-rs`). */
  providers() {
    return providersOf(this.#backends, this.#coreProviders);
  }

  /** Encrypts and signs a field value; resolves to the stored form (ciphertext, signature,
   * blind index, key binding) for the application to write. */
  async protectField(table, column, recordPk, plaintext, options) {
    const { orgId, rowVersion } = checkOptions("protectField", options, ["orgId", "rowVersion"]);
    return this.call("protect_field", {
      table,
      column,
      record_pk: [...recordPk],
      row_version: opt(rowVersion),
      org_id: opt(orgId),
      plaintext_b64: b64(plaintext),
    });
  }

  /** Verifies, then decrypts a stored value of this record and column. */
  async openField(table, column, recordPk, value, options) {
    const { rowVersion } = checkOptions("openField", options, ["rowVersion"]);
    const r = await this.call("open_field", {
      table,
      column,
      record_pk: [...recordPk],
      row_version: opt(rowVersion),
      value,
    });
    return unb64(r.plaintext_b64);
  }

  /** Seals a file under the current version of `keyLabel`: reads `src` (an async iterable of
   * byte chunks, for example fs.createReadStream) and writes the sealed object to `dst` (a
   * Writable or a FileHandle). Resolves to `file_id` (a new UUIDv7: keep it with the object's
   * reference), `binding`, `file_signature_b64`, `chunk_count`, `plaintext_length` and
   * `object_length`. */
  async protectFile(src, dst, keyLabel, options) {
    const { orgId, chunkSize = 1024 * 1024 } = checkOptions("protectFile", options, ["orgId", "chunkSize"]);
    const start = { key_label: keyLabel };
    if (orgId !== undefined) start.org_id = orgId;
    return sealStream(this.#run, start, src, dst, chunkSize);
  }

  /** Opens a sealed file: `src` is a FileHandle, `dst` a Writable or FileHandle. The object's
   * key label must be `keyLabel` (binding_mismatch otherwise); with `fileId`, another file fails
   * with context_mismatch before anything is written. `mode`: "whole_file" (the default) checks
   * every chunk before writing any plaintext; "progressive" writes each chunk once it is
   * checked, so if this rejects, discard what was written. Resolves to the plaintext length. */
  async openFile(src, dst, keyLabel, options) {
    const { fileId, mode = "whole_file" } = checkOptions("openFile", options, ["fileId", "mode"]);
    return openStream(this.#run, { key_label: keyLabel }, src, dst, mode, fileId);
  }

  /** Writes `length` plaintext bytes from `offset` of the sealed file `src` to `dst`, reading
   * only the chunks that hold them; resolves to the number of bytes written. */
  async openFileRange(src, offset, length, dst, keyLabel, options) {
    const { fileId } = checkOptions("openFileRange", options, ["fileId"]);
    return openRange(this.#run, { key_label: keyLabel }, src, offset, length, dst, fileId);
  }

  #run = (operation, request) => this.call(operation, request);

  /** Blind indexes to search a column for `value`, one per usable key version. */
  async blindIndexQuery(table, column, value, options) {
    const { orgId } = checkOptions("blindIndexQuery", options, ["orgId"]);
    const r = await this.call("blind_index_query", { table, column, value, org_id: opt(orgId) });
    return [...r.blind_indexes];
  }

  /** Mode C: encrypts with the data subject's key and signs with the purpose key version. */
  async protectSubjectField(table, column, recordPk, plaintext, dataSubjectId, options) {
    const { orgId, rowVersion } = checkOptions("protectSubjectField", options, ["orgId", "rowVersion"]);
    return this.call("protect_subject_field", {
      table,
      column,
      record_pk: [...recordPk],
      row_version: opt(rowVersion),
      org_id: opt(orgId),
      data_subject_id: dataSubjectId,
      plaintext_b64: b64(plaintext),
    });
  }

  /** Mode C: verifies, then unwraps the subject key and decrypts. Fails with `key_not_found`
   * once the data subject's key for the label is erased. */
  async openSubjectField(table, column, recordPk, value, dataSubjectId, options) {
    const { rowVersion } = checkOptions("openSubjectField", options, ["rowVersion"]);
    const r = await this.call("open_subject_field", {
      table,
      column,
      record_pk: [...recordPk],
      row_version: opt(rowVersion),
      value,
      data_subject_id: dataSubjectId,
    });
    return unb64(r.plaintext_b64);
  }

  /** Seals an outbound message under the channel policy; resolves to the envelope JSON text. */
  async sealWire(channel, orgId, payload, opts) {
    const options = checkOptions("sealWire", opts, [
      "counterpartyId", "internalReceiverOrgId", "messageId", "endpoint", "sessionId", "streamId", "sequence",
    ]);
    const r = await this.call("seal_wire", {
      channel,
      org_id: orgId,
      counterparty_id: opt(options.counterpartyId),
      internal_receiver_org_id: opt(options.internalReceiverOrgId),
      message_id: opt(options.messageId),
      endpoint: opt(options.endpoint),
      session_id: opt(options.sessionId),
      stream_id: big(options.streamId),
      sequence: big(options.sequence),
      payload_b64: b64(payload),
    });
    return r.envelope;
  }

  /** Opens an inbound envelope; resolves to `sender_org_id`, `message_id`, `sequence` and
   * `payload` (Buffer). Replay state is recorded only on success. */
  async openWire(envelope, channel, orgId, options) {
    const { endpoint } = checkOptions("openWire", options, ["endpoint"]);
    const r = await this.call("open_wire", { envelope, channel, org_id: orgId, endpoint: opt(endpoint) });
    r.payload = unb64(r.payload_b64);
    delete r.payload_b64;
    return r;
  }

  /** This organization's public keys of a key version, to give to partners. */
  async publicKeys(keyLabel, keyVersion, options) {
    const { orgId } = checkOptions("publicKeys", options, ["orgId"]);
    return this.call("public_keys", { org_id: opt(orgId), key_label: keyLabel, key_version: keyVersion });
  }

  /** Drops cached records and keys of a counterparty. */
  async invalidateCounterparty(counterpartyId) {
    await this.call("invalidate_counterparty", { counterparty_id: counterpartyId });
  }

  /** Drops every cached wire record and key. */
  async clearWireCache() {
    await this.call("clear_wire_cache", {});
  }

  /** Drops cached keys at once: every key, or every version of `keyLabel` (of one organization
   * when `orgId` is given). Call it when your queue or notification says a key was revoked,
   * disabled or destroyed; the next use reloads the key and checks its status. */
  async invalidateKeys(options) {
    const { keyLabel, orgId } = checkOptions("invalidateKeys", options, ["keyLabel", "orgId"]);
    await this.call("invalidate_keys", { key_label: opt(keyLabel), org_id: opt(orgId) });
  }

  /** Failures since the engine opened: `since_datetime_epoch` (microseconds), `failures`, `by_reason` and `by_operation`.
   * Read them on your own schedule and export them to your monitoring. */
  async securityCounts() {
    return this.call("security_counts", {});
  }

  /** One batch of a rotation job; resolves to `rotated`, `failed`, `next_after` and `done`.
   * `layout` is as in the Python and PHP packages (`inline` or `sidecar`). */
  async rotateBatch(layout, table, column, targetVersion, options) {
    const { orgId, after, limit = 500, targetEnvPrefix } = checkOptions("rotateBatch", options, [
      "orgId", "after", "limit", "targetEnvPrefix",
    ]);
    return this.call("rotate_batch", {
      layout,
      target_env_prefix: opt(targetEnvPrefix),
      table,
      column,
      org_id: opt(orgId),
      target_version: targetVersion,
      after: after == null ? null : [...after],
      limit,
    });
  }

  /** One batch of the validation before cut-over; resolves to `{report, checks}`. Pass back
   * the previous batch's `report`; `checks` is set on the last batch, for
   * Provisioning.recordChecks. */
  async validateBatch(layout, table, column, targetVersion, options) {
    const { report, orgId, after, limit = 500, targetEnvPrefix } = checkOptions("validateBatch", options, [
      "report", "orgId", "after", "limit", "targetEnvPrefix",
    ]);
    return this.call("validate_batch", {
      layout,
      target_env_prefix: opt(targetEnvPrefix),
      table,
      column,
      org_id: opt(orgId),
      target_version: targetVersion,
      after: after == null ? null : [...after],
      limit,
      report: opt(report),
    });
  }

  /** Counts a Mode C column's values by stored format, through the whole column: `committed`,
   * `uncommitted` and `unverifiable` (record keys and reasons). Only signatures are checked.
   * Needs a native library released after `0.1.0-beta.5`. */
  async countSubjectValues(layout, table, column, options) {
    const { orgId, limit = 1000 } = checkOptions("countSubjectValues", options, ["orgId", "limit"]);
    const total = { committed: 0, uncommitted: 0, unverifiable: [] };
    let after = null;
    for (;;) {
      const page = await this.call("count_subject_values", {
        layout,
        table,
        column,
        org_id: opt(orgId),
        after,
        limit,
      });
      total.committed += page.committed;
      total.uncommitted += page.uncommitted;
      total.unverifiable.push(...page.unverifiable);
      if (page.done) return total;
      after = page.next_after;
    }
  }
}

// ---- Provisioning

/** The provisioning service (provisioning or policy administration credential). Open it with
 * `await Provisioning.open(config)`. */
export class Provisioning extends Handle {
  static kind = "provisioning";

  static async open(config) {
    const p = new Provisioning();
    p._init(await Provisioning._openAsync(config));
    return p;
  }

  /** Adds the next key version of a label (lock-step); resolves to its binding. */
  async addKeyVersion(keyLabel, actor, opts) {
    const options = checkOptions("addKeyVersion", opts, [
      "orgId", "encryptionAlgorithm", "kemAlgorithm", "dsAlgorithm", "blindIndexAlgorithm", "subjectKek",
    ]);
    return this.call("add_key_version", {
      org_id: opt(options.orgId),
      key_label: keyLabel,
      encryption_algorithm: options.encryptionAlgorithm ?? "AES-256-CTR",
      kem_algorithm: opt(options.kemAlgorithm),
      ds_algorithm: options.dsAlgorithm ?? "ML-DSA-65",
      blind_index_algorithm: opt(options.blindIndexAlgorithm),
      subject_kek: options.subjectKek ?? false,
      actor,
    });
  }

  /** Changes a key version's lifecycle status. */
  async changeKeyStatus(keyLabel, keyVersion, status, reason, actor, options) {
    const { orgId } = checkOptions("changeKeyStatus", options, ["orgId"]);
    await this.call("change_key_status", {
      org_id: opt(orgId),
      key_label: keyLabel,
      key_version: keyVersion,
      status,
      reason,
      actor,
    });
  }

  /** Registers a partner organization; resolves to its `counterparty_id`. */
  async registerCounterparty(partnerOrgId, displayName, actor, options) {
    const { orgId } = checkOptions("registerCounterparty", options, ["orgId"]);
    const r = await this.call("register_counterparty", {
      org_id: opt(orgId),
      partner_org_id: partnerOrgId,
      display_name: displayName,
      actor,
    });
    return r.counterparty_id;
  }

  /** Suspends, reactivates, or offboards a counterparty. */
  async setCounterpartyStatus(counterpartyId, status, reason, actor) {
    await this.call("set_counterparty_status", { counterparty_id: counterpartyId, status, reason, actor });
  }

  /** Registers a partner's public keys (`encryption` and/or `signature`, as Engine.publicKeys
   * returns them). */
  async importCounterpartyKeys(counterpartyId, keyLabel, keyVersion, actor, options) {
    const { encryption, signature } = checkOptions("importCounterpartyKeys", options, [
      "encryption", "signature",
    ]);
    await this.call("import_counterparty_keys", {
      counterparty_id: counterpartyId,
      key_label: keyLabel,
      key_version: keyVersion,
      encryption: opt(encryption),
      signature: opt(signature),
      actor,
    });
  }

  /** Inserts or updates a wire channel policy (snake_case keys as in the C ABI). */
  async upsertWireChannelPolicy(actor, policy) {
    await this.call("upsert_wire_channel_policy", { ...policy, actor });
  }

  /** Inserts or updates a field policy (snake_case keys as in the C ABI: `service_name`,
   * `table_name`, `column_name`, `key_label`, ...). */
  async upsertFieldPolicy(actor, policy) {
    await this.call("upsert_field_policy", { ...policy, actor });
  }

  /** Assigns a policy profile to a tenant (or as the default without `orgId`); resolves to the
   * assignment id. */
  async assignProfile(profileName, effectiveFrom, actor, options) {
    const { orgId } = checkOptions("assignProfile", options, ["orgId"]);
    const r = await this.call("assign_profile", {
      profile_name: profileName,
      effective_from: effectiveFrom,
      org_id: opt(orgId),
      actor,
    });
    return r.assignment_id;
  }

  /** Evaluates active key versions against their profiles; records transition actions and
   * closes those of key versions a rotation has cut over (`closed`). Policy administration. */
  async evaluatePolicy(asOf, actor) {
    return this.call("evaluate_policy", { as_of: asOf, actor });
  }

  /** Transition actions, oldest first: by default the open ones (proposed, approved, in
   * progress). Page with `after`, the last `action_id` seen; at most 500 a call. Needs a native
   * library released after `0.1.0-beta.5`, as does setActionState. */
  async listActions(options) {
    const { states, orgId, keyLabel, after, limit = 100 } = checkOptions("listActions", options, [
      "states", "orgId", "keyLabel", "after", "limit",
    ]);
    const request = { org_id: opt(orgId), key_label: opt(keyLabel), after: opt(after), limit };
    if (states != null) request.states = [...states];
    return (await this.call("list_actions", request)).actions;
  }

  /** Moves a transition action on: proposed to approved or dismissed; approved to in_progress,
   * done or dismissed; in_progress to done or dismissed. Needs the policy administration
   * credential; the database refuses the provisioning one (`store_refused`). */
  async setActionState(actionId, state, reason, actor) {
    await this.call("set_action_state", { action_id: actionId, state, reason, actor });
  }

  /** The live CBOM (CycloneDX 1.6) of the current keys, algorithms and crypto modules. Never
   * contains key material or secret-store references. */
  async exportCbom(options) {
    const { includeTenants = false, includeNodes = false } = checkOptions("exportCbom", options, [
      "includeTenants", "includeNodes",
    ]);
    return this.call("export_cbom", { include_tenants: includeTenants, include_nodes: includeNodes });
  }

  /** Plans a rotation job from one key version to the next; resolves to the job id. */
  async planRotation(keyLabel, fromVersion, toVersion, sourceReplicaRef, targetDatabaseRef, actor, options) {
    const { orgId } = checkOptions("planRotation", options, ["orgId"]);
    const r = await this.call("plan_rotation", {
      org_id: opt(orgId),
      key_label: keyLabel,
      from_version: fromVersion,
      to_version: toVersion,
      source_replica_ref: sourceReplicaRef,
      target_database_ref: targetDatabaseRef,
      actor,
    });
    return r.job_id;
  }

  /** Approves a planned job; refused (`same_actor`) for the person who planned it. */
  async approveRotation(jobId, actor) {
    await this.call("approve_rotation", { job_id: jobId, actor });
  }

  /** Starts an approved job (batches may run). */
  async startRotation(jobId, actor) {
    await this.call("start_rotation", { job_id: jobId, actor });
  }

  /** Cancels a job before cut-over. */
  async cancelRotation(jobId, actor) {
    await this.call("cancel_rotation", { job_id: jobId, actor });
  }

  /** Records the validation checks of one table (from Engine.validateBatch). */
  async recordChecks(jobId, tableName, checks, actor) {
    await this.call("record_checks", { job_id: jobId, table_name: tableName, checks, actor });
  }

  /** Ends validation; resolves to whether every recorded check passed. */
  async completeValidation(jobId, actor) {
    return Boolean((await this.call("complete_validation", { job_id: jobId, actor })).passed);
  }

  /** Cuts over after a passed validation: the old version stops being used. */
  async cutOver(jobId, reason, actor) {
    await this.call("cut_over", { job_id: jobId, reason, actor });
  }

  /** Verifies the audit hash chain; resolves to the number of events. */
  async verifyAuditChain() {
    return Number((await this.call("verify_audit_chain", {})).events);
  }

  /** Verifies the audit hash chain and checks it against signed checkpoints kept elsewhere;
   * `minCheckpoints` and `minCoveredEvents` reject unless that much was checked. Resolves to the
   * number of events. */
  async verifyAuditChainWith(checkpoints, options) {
    return (await this.#auditChain("verifyAuditChainWith", checkpoints, options)).events;
  }

  /** verifyAuditChainWith, resolving to the whole report: `events`, `checkpointsChecked`
   * (distinct checkpoints), `checkpointCoveredEvents` (events covered by the newest one),
   * `checkpointsSkipped` (ids signed by a disabled key) and, when copies were given without
   * includeStored, `storedNotInCopies` (stored checkpoint ids missing from the copies). */
  async verifyAuditChainReport(checkpoints, options) {
    return this.#auditChain("verifyAuditChainReport", checkpoints, options);
  }

  async #auditChain(method, checkpoints, options) {
    if (!Array.isArray(checkpoints)) {
      throw new PqcaError("invalid_request", `${method} needs a list of checkpoints (empty only with includeStored; the chain alone is verifyAuditChain)`);
    }
    const { includeStored = false, minCheckpoints, minCoveredEvents } = checkOptions(
      method, options, ["includeStored", "minCheckpoints", "minCoveredEvents"],
    );
    const r = await this.call("verify_audit_chain", {
      checkpoints: [...checkpoints],
      include_stored: includeStored,
      ...coverageRule(method, minCheckpoints, minCoveredEvents),
    });
    return { events: Number(r.events), ...coverageReport(r) };
  }

  /** Writes a signed checkpoint of the audit chain with `audit_checkpoints.signer`. */
  async writeCheckpoint() {
    return this.call("write_checkpoint", {});
  }

  /** The checkpoints stored in `audit_checkpoints`, oldest first. */
  async checkpoints() {
    return [...(await this.call("checkpoints", {})).checkpoints];
  }

  /** Generates an ML-DSA-65 checkpoint key file: `key_file` (the private key: keep it in a
   * secrets store) and the public key. */
  async generateCheckpointKey() {
    return this.call("generate_checkpoint_key", {});
  }
}

// ---- Erasure

/** Retention-aware erasure (the erasure operator's database user). Open it with
 * `await Erasure.open(config)`. */
export class Erasure extends Handle {
  static kind = "erasure";

  static async open(config) {
    const e = new Erasure();
    e._init(await Erasure._openAsync(config));
    return e;
  }

  /** Records a retention rule (no `keyLabel`: every label): keep `until` a date, or for `days`
   * after a `trigger`; resolves to the constraint id. */
  async setRetention(dataSubjectId, basisRef, actor, options) {
    const { orgId, keyLabel, until, trigger, days } = checkOptions("setRetention", options, [
      "orgId", "keyLabel", "until", "trigger", "days",
    ]);
    const rule = trigger == null ? { until: opt(until) } : { trigger, days: opt(days) };
    const r = await this.call("set_retention", {
      org_id: opt(orgId),
      data_subject_id: dataSubjectId,
      key_label: opt(keyLabel),
      basis_ref: basisRef,
      rule,
      actor,
    });
    return r.constraint_id;
  }

  /** Records that the application's trigger occurred; resolves to the constraints it dated. */
  async recordTrigger(dataSubjectId, triggerName, occurredOn, actor, options) {
    const { orgId } = checkOptions("recordTrigger", options, ["orgId"]);
    const r = await this.call("record_trigger", {
      org_id: opt(orgId),
      data_subject_id: dataSubjectId,
      trigger_name: triggerName,
      occurred_on: occurredOn,
      actor,
    });
    return Number(r.constraints);
  }

  /**
   * Releases the retention rule `basisRef` of the subject's label `keyLabel`; for a rule set
   * without a label, which covers every label of the subject, call releaseSubjectRetention.
   * Resolves to the number released.
   */
  async releaseRetention(dataSubjectId, keyLabel, basisRef, actor, options) {
    requireText("releaseRetention", "keyLabel", keyLabel);
    const { orgId } = checkOptions("releaseRetention", options, ["orgId"]);
    return this.#releaseRetention(dataSubjectId, keyLabel, basisRef, actor, orgId);
  }

  /**
   * Releases the retention rule `basisRef` set without a label (it covers every label of the
   * subject); resolves to the number released.
   */
  async releaseSubjectRetention(dataSubjectId, basisRef, actor, options) {
    noExtraArguments("releaseSubjectRetention", arguments.length, 4);
    const { orgId } = checkOptions("releaseSubjectRetention", options, ["orgId"]);
    return this.#releaseRetention(dataSubjectId, undefined, basisRef, actor, orgId);
  }

  async #releaseRetention(dataSubjectId, keyLabel, basisRef, actor, orgId) {
    const r = await this.call("release_retention", {
      org_id: opt(orgId),
      data_subject_id: dataSubjectId,
      key_label: opt(keyLabel),
      basis_ref: basisRef,
      actor,
    });
    return Number(r.released);
  }

  /**
   * Places a legal hold on a data subject: records it, with its own identifier, and holds every
   * key of the subject; erasure waits until every hold on the subject is released. Resolves to
   * `{ legalHoldId, keys }` (keys held).
   */
  async setLegalHold(dataSubjectId, reason, actor, options) {
    const { orgId } = checkOptions("setLegalHold", options, ["orgId"]);
    const r = await this.call("set_legal_hold", { org_id: opt(orgId), data_subject_id: dataSubjectId, reason, actor });
    return { legalHoldId: r.legal_hold_id, keys: Number(r.keys) };
  }

  /**
   * Releases the hold `legalHoldId` (from setLegalHold); to release every open hold of the
   * subject, call releaseAllLegalHolds. The keys stay held while another hold is open; otherwise a
   * waiting erasure runs at the next processDue. Resolves to `{ holdsReleased, keys }` (keys
   * released: 0 while another hold stays open).
   */
  async releaseLegalHold(dataSubjectId, legalHoldId, actor, options) {
    requireText("releaseLegalHold", "legalHoldId", legalHoldId);
    const { orgId } = checkOptions("releaseLegalHold", options, ["orgId"]);
    return this.#releaseHolds(dataSubjectId, legalHoldId, actor, orgId);
  }

  /**
   * Releases every open legal hold of the subject, including holds placed before the hold records
   * existed. Resolves to `{ holdsReleased, keys }`.
   */
  async releaseAllLegalHolds(dataSubjectId, actor, options) {
    noExtraArguments("releaseAllLegalHolds", arguments.length, 3);
    const { orgId } = checkOptions("releaseAllLegalHolds", options, ["orgId"]);
    return this.#releaseHolds(dataSubjectId, undefined, actor, orgId);
  }

  async #releaseHolds(dataSubjectId, legalHoldId, actor, orgId) {
    const r = await this.call("release_legal_hold", {
      org_id: opt(orgId),
      data_subject_id: dataSubjectId,
      legal_hold_id: opt(legalHoldId),
      actor,
    });
    return { holdsReleased: Number(r.holds_released), keys: Number(r.keys) };
  }

  /**
   * Requests erasure of the subject's key `keyLabel`; to erase every label, call
   * requestErasureAllLabels. Erases what nothing keeps, defers the rest.
   */
  async requestErasure(dataSubjectId, keyLabel, requestRef, today, actor, options) {
    requireText("requestErasure", "keyLabel", keyLabel);
    const { orgId, simulateFutureDate } = checkOptions("requestErasure", options, ["orgId", "simulateFutureDate"]);
    return this.#requestErasure(dataSubjectId, keyLabel, requestRef, today, actor, orgId, simulateFutureDate);
  }

  /** Requests erasure of every key of the subject (every label), as requestErasure does for one. */
  async requestErasureAllLabels(dataSubjectId, requestRef, today, actor, options) {
    noExtraArguments("requestErasureAllLabels", arguments.length, 5);
    const { orgId, simulateFutureDate } = checkOptions("requestErasureAllLabels", options, ["orgId", "simulateFutureDate"]);
    return this.#requestErasure(dataSubjectId, undefined, requestRef, today, actor, orgId, simulateFutureDate);
  }

  async #requestErasure(dataSubjectId, keyLabel, requestRef, today, actor, orgId, simulateFutureDate) {
    return this.call("request_erasure", {
      org_id: opt(orgId),
      data_subject_id: dataSubjectId,
      key_label: opt(keyLabel),
      request_ref: requestRef,
      today,
      actor,
      ...futureDay("requestErasure", simulateFutureDate),
    });
  }

  /**
   * Erases deferred labels that nothing keeps any more, for a given day (catching up a missed
   * day; a daily job calls processDueToday).
   */
  async processDue(today, actor, options) {
    const { limit = 100, simulateFutureDate } = checkOptions("processDue", options, ["limit", "simulateFutureDate"]);
    return (await this.call("process_due", { today, limit, actor, ...futureDay("processDue", simulateFutureDate) })).erased;
  }

  /**
   * The daily job: processDue for today's date in the library's time zone
   * (`time_zone`, UTC without one), so the job never passes a date.
   */
  async processDueToday(actor, options) {
    const { limit = 100 } = checkOptions("processDueToday", options, ["limit"]);
    return (await this.call("process_due", { limit, actor })).erased;
  }

  /**
   * Today's date (`YYYY-MM-DD`) in the library's time zone (`time_zone`, an IANA
   * name such as `Asia/Kolkata`; UTC without one).
   */
  async today() {
    return String((await this.call("today", {})).today);
  }

  /** The library's time zone (configuration `time_zone`), or null. */
  async timeZone() {
    return (await this.call("today", {})).time_zone ?? null;
  }

  /** Cancels a pending request. */
  async cancelRequest(requestId, reason, actor) {
    await this.call("cancel_request", { request_id: requestId, reason, actor });
  }

  /**
   * Lifts the tombstone of an erased label, so new values may be written under it again. Erasure is
   * one-way: a person who comes back gets a new data subject id; keep this for undoing a mistaken
   * erasure, after clearing the person's values from before it (see index.d.ts).
   */
  async reinstate(dataSubjectId, keyLabel, actor, options) {
    const { orgId } = checkOptions("reinstate", options, ["orgId"]);
    const r = await this.call("reinstate", {
      org_id: opt(orgId),
      data_subject_id: dataSubjectId,
      key_label: keyLabel,
      actor,
    });
    return Number(r.reinstated);
  }

  /**
   * Verifies the erasure event hash chain; rejects if an event was changed outside the library
   * or inserted between two others, if an event or the chain head is missing, if the events
   * written before the chain began changed, or if a legal hold record has no matching event for
   * its placement or release. Returns `events` (chained events, all checked),
   * `unchainedBeforeUpgrade` (events written before the database upgrade that added the chain:
   * counted, not checked), `lastRowHash` and `lastErasureEventId`. Keep the result outside the
   * database and pass it to verifyEventChainWith next time.
   */
  async verifyEventChain(...args) {
    if (args.length > 0) {
      throw new PqcaError(
        "invalid_request",
        "verifyEventChain takes no arguments; to check against an earlier report, call verifyEventChainWith",
      );
    }
    return this.#eventChain({});
  }

  /**
   * verifyEventChain, and also checks the chain against `previous`, the result of an earlier
   * verification kept outside the database: its `lastRowHash` must still be the hash of event
   * number `events`, so events removed up to that position with the chain head set back to match
   * reject too (only those two properties are read). A missing report (`undefined`, `null`) is
   * refused, never read as "no earlier report".
   */
  async verifyEventChainWith(previous) {
    if (
      previous === null || typeof previous !== "object" ||
      !Number.isSafeInteger(previous.events) || previous.events < 0 || typeof previous.lastRowHash !== "string"
    ) {
      throw new PqcaError(
        "invalid_request",
        "verifyEventChainWith needs the result of an earlier verification: { events, lastRowHash }; without one, call verifyEventChain",
      );
    }
    return this.#eventChain({ previous_events: previous.events, previous_last_row_hash: previous.lastRowHash });
  }

  /**
   * verifyEventChain (with `options.previous`: verifyEventChainWith), and also checks the chain
   * against signed checkpoints (the objects writeErasureCheckpoint returned, kept outside the
   * database), and with `options.includeStored` also the stored ones; signatures are checked
   * under `erasure_checkpoints.trusted_keys` (`audit_checkpoints.trusted_keys` without that section). Rejects on a rebuilt chain, removed events, an
   * unknown key, a checkpoint of the audit chain, or one past the end of the chain; with
   * `options.minCheckpoints` / `options.minCoveredEvents`, also unless that much was checked.
   * Resolves to the verifyEventChain result plus `checkpointsChecked` (distinct checkpoints),
   * `checkpointCoveredEvents` (events covered by the newest one), `checkpointsSkipped` (ids
   * signed by a disabled key) and, when copies were given without includeStored,
   * `storedNotInCopies` (stored checkpoint ids missing from the copies).
   */
  async verifyEventChainWithCheckpoints(checkpoints, options) {
    if (!Array.isArray(checkpoints)) {
      throw new PqcaError("invalid_request", "verifyEventChainWithCheckpoints needs a list of checkpoints (empty only with includeStored; the chain alone is verifyEventChain)");
    }
    const { includeStored = false, previous, minCheckpoints, minCoveredEvents } = checkOptions(
      "verifyEventChainWithCheckpoints", options, ["includeStored", "previous", "minCheckpoints", "minCoveredEvents"],
    );
    const request = {
      checkpoints: [...checkpoints],
      include_stored: includeStored,
      ...coverageRule("verifyEventChainWithCheckpoints", minCheckpoints, minCoveredEvents),
    };
    if (previous !== undefined) {
      if (
        previous === null || typeof previous !== "object" ||
        !Number.isSafeInteger(previous.events) || previous.events < 0 || typeof previous.lastRowHash !== "string"
      ) {
        throw new PqcaError(
          "invalid_request",
          "options.previous is the result of an earlier verification: { events, lastRowHash }",
        );
      }
      request.previous_events = previous.events;
      request.previous_last_row_hash = previous.lastRowHash;
    }
    return this.#eventChain(request);
  }

  /** Writes a signed checkpoint of the erasure event chain with `erasure_checkpoints.signer`
   * (`audit_checkpoints.signer` without that section). Keep the returned object outside the
   * database. */
  async writeErasureCheckpoint() {
    return this.call("write_erasure_checkpoint", {});
  }

  /** The checkpoints stored in `data_subject_erasure_checkpoints`, oldest first. */
  async erasureCheckpoints() {
    return [...(await this.call("erasure_checkpoints", {})).checkpoints];
  }

  async #eventChain(request) {
    const r = await this.call("verify_event_chain", request);
    const report = {
      events: Number(r.events),
      unchainedBeforeUpgrade: Number(r.unchained_before_upgrade),
      lastRowHash: r.last_row_hash,
      lastErasureEventId: r.last_erasure_event_id ?? null,
    };
    return "checkpoints" in request ? { ...report, ...coverageReport(r) } : report;
  }

  /**
   * After a restore of the subject keys from a backup taken at `sinceDatetimeEpoch` (microseconds
   * since the Unix epoch, not later than now; a number or a bigint): verifies the event chain first
   * (rejects if it fails), then deletes again every key erased since (a key created after its
   * erasure is kept) and every key with a tombstone, and sets legal holds again from the hold
   * records. Each data subject whose keys changed gets a `replayed` event recorded under `actor`.
   * Safe to repeat. With trusted keys under `erasure_checkpoints.trusted_keys` (`audit_checkpoints.trusted_keys` without that section), the chain is
   * also checked against the stored checkpoints first (without trusted keys, the hash chain
   * alone, and a `minCheckpoints` of 1 or more then rejects); `options.checkpoints` adds copies kept outside
   * the database, `options.includeStored` (default: true when keys are trusted) says whether the
   * stored ones count, and `options.minCheckpoints` / `options.minCoveredEvents` reject the
   * replay unless that much was checked. Resolves to `{ keysDeleted, holdChanges }`.
   */
  async replayErasureEvents(sinceDatetimeEpoch, actor, options) {
    const { checkpoints, includeStored, minCheckpoints, minCoveredEvents } = checkOptions(
      "replayErasureEvents", options, ["checkpoints", "includeStored", "minCheckpoints", "minCoveredEvents"],
    );
    const request = {
      since_datetime_epoch: String(sinceDatetimeEpoch),
      actor,
      ...coverageRule("replayErasureEvents", minCheckpoints, minCoveredEvents),
    };
    if (checkpoints !== undefined) {
      if (!Array.isArray(checkpoints)) {
        throw new PqcaError("invalid_request", "replayErasureEvents: options.checkpoints must be a list of checkpoints");
      }
      request.checkpoints = [...checkpoints];
    }
    if (includeStored !== undefined) request.include_stored = includeStored;
    const r = await this.call("replay_erasure_events", request);
    return { keysDeleted: Number(r.keys_deleted), holdChanges: Number(r.hold_changes) };
  }

}

/** The coverage rule of a checkpoint verification: `minCheckpoints` distinct checkpoints, and
 * `minCoveredEvents` events covered by the newest one (both optional, non-negative integers). */
function coverageRule(method, minCheckpoints, minCoveredEvents) {
  const rule = {};
  for (const [name, key, v] of [
    ["minCheckpoints", "min_checkpoints", minCheckpoints],
    ["minCoveredEvents", "min_covered_events", minCoveredEvents],
  ]) {
    if (v === undefined) continue;
    if (!Number.isSafeInteger(v) || v < 0) {
      throw new PqcaError("invalid_request", `${method}: options.${name} must be a non-negative integer`);
    }
    rule[key] = v;
  }
  return rule;
}

/** The coverage fields of a verification against checkpoints. */
function coverageReport(r) {
  const report = {
    checkpointsChecked: Number(r.checkpoints_checked),
    checkpointCoveredEvents: Number(r.checkpoint_covered_events),
    checkpointsSkipped: [...(r.checkpoints_skipped ?? [])],
  };
  if (r.stored_not_in_copies !== undefined) report.storedNotInCopies = [...r.stored_not_in_copies];
  return report;
}

// ---- Core

async function writeTo(dst, bytes) {
  if (bytes.length === 0) return;
  if (typeof dst.write !== "function") throw new TypeError("dst must have a write method");
  const r = dst.write(bytes);
  if (r && typeof r.then === "function") {
    await r; // FileHandle
  } else if (r === false && typeof dst.once === "function") {
    await new Promise((resolve) => dst.once("drain", resolve)); // Writable
  }
}

/** Reads exactly `length` bytes at `position` from a FileHandle, or throws invalid_request. */
async function readAt(fh, position, length) {
  const buf = Buffer.alloc(length);
  let have = 0;
  while (have < length) {
    const { bytesRead } = await fh.read(buf, have, length - have, position + have);
    if (bytesRead === 0) throw new PqcaError("invalid_request", "the sealed object is truncated");
    have += bytesRead;
  }
  return buf;
}

/** Re-chunks an async iterable of byte chunks into pieces of exactly `size` (the last shorter). */
async function* chunks(src, size) {
  let pending = Buffer.alloc(0);
  for await (const part of src) {
    pending = Buffer.concat([pending, typeof part === "string" ? Buffer.from(part, "utf8") : Buffer.from(part)]);
    while (pending.length >= size) {
      yield pending.subarray(0, size);
      pending = pending.subarray(size);
    }
  }
  yield pending;
}

// Options that name something (an identifier, a label, a date): a string when given.
const TEXT_OPTIONS = new Set([
  "orgId", "keyLabel", "legalHoldId", "fileId", "counterpartyId", "internalReceiverOrgId", "messageId",
  "endpoint", "sessionId", "until", "trigger", "targetEnvPrefix", "mode",
]);

// Options whose absence widens the call (every label, every open hold): given, they must hold a
// value, so an undefined variable or a misspelt property read cannot widen it.
const NARROWING_OPTIONS = new Set(["keyLabel", "legalHoldId"]);

/** A value that narrows a call to one hold or one label: a missing one (`undefined` from a
 * misspelt property, say) must not turn the call into one over every hold or label. */
// A call to an "all" method with more arguments than it takes was meant for the narrow method
// (an extra label or hold id): refused, as JavaScript would otherwise drop the extra argument.
function noExtraArguments(method, given, max) {
  if (given > max) {
    throw new PqcaError(
      "invalid_request",
      `${method} takes at most ${max} arguments; to narrow the call to one label or hold, use the method that takes it`,
    );
  }
}

function requireText(name, key, value) {
  if (typeof value !== "string" || value === "") {
    throw new PqcaError(
      "invalid_request",
      `${name} needs ${key} as a non-empty string; the method for all of them has its own name`,
    );
  }
}

/** The request field for a future day, sent only when asked for (tests that move time forward). */
function futureDay(method, allow) {
  if (allow === undefined || allow === false) return {};
  if (allow !== true) throw new PqcaError("invalid_request", `${method}: simulateFutureDate is true or false`);
  return { simulate_future_date: true };
}

/** Checks the options object of a call (`undefined`: no options). A value passed in its place
 * (a hold id, an org, a key label), a misspelt option name, or a narrowing option set to
 * `undefined` would otherwise be dropped without a word, and the call would act on more than
 * intended: each is refused with `invalid_request`. */
function checkOptions(name, options, names) {
  if (options === undefined) return {};
  const proto = options === null || typeof options !== "object" ? undefined : Object.getPrototypeOf(options);
  if (proto !== Object.prototype && proto !== null) {
    throw new PqcaError("invalid_request", `${name} takes its options as a plain object: { ${names.join(", ")} }`);
  }
  for (const [key, value] of Object.entries(options)) {
    if (!names.includes(key)) {
      throw new PqcaError("invalid_request", `${name} has no option ${key}; its options are: ${names.join(", ")}`);
    }
    if (NARROWING_OPTIONS.has(key) && (value === undefined || value === null)) {
      throw new PqcaError(
        "invalid_request",
        `${name}: ${key} is ${value}; leave the option out to mean all, or give its value`,
      );
    }
    if (TEXT_OPTIONS.has(key) && value !== undefined && value !== null && typeof value !== "string") {
      throw new PqcaError("invalid_request", `${name}: ${key} must be a string`);
    }
  }
  return options;
}

// The whole-file steps shared by Engine and Core (Blueprint Section 9.4): constant memory; the
// application's streams carry the bytes. `run(operation, request)` resolves to the response; the
// handles differ only in how a file's keys are named (a key label, or an imported key set).

async function sealStream(run, start, src, dst, chunkSize) {
  const begin = await run("seal_file_start", { ...start, chunk_size: chunkSize });
  const state = begin.file_state_id;
  let r;
  let written = 0;
  const put = async (bytes) => {
    await writeTo(dst, bytes);
    written += bytes.length;
  };
  try {
    await put(unb64(begin.prefix_b64));
    const it = chunks(src, chunkSize)[Symbol.asyncIterator]();
    let cur = await it.next();
    for (;;) {
      const chunk = cur.value;
      const nxt = chunk.length === chunkSize ? await it.next() : { done: true };
      const final = nxt.done || nxt.value.length === 0;
      if (chunk.length || final) {
        const c = await run("seal_file_chunk", { file_state_id: state, plaintext_b64: b64(chunk), is_final: final });
        await put(unb64(c.ciphertext_b64));
      }
      if (final) break;
      cur = nxt;
    }
    r = await run("seal_file_finish", { file_state_id: state });
  } catch (e) {
    await run("file_close", { file_state_id: state });
    throw e;
  }
  await put(unb64(r.suffix_b64));
  delete r.suffix_b64;
  r.object_length = String(written);
  return r;
}

/** Reads the prefix and footer, then starts opening (the file signature is verified here). */
async function openStart(run, keys, src, fileId) {
  const end = (await src.stat()).size;
  if (end < 16) throw new PqcaError("invalid_request", "the sealed object is too short");
  const plen = Number((await run("file_prefix_length", { head_b64: b64(await readAt(src, 0, 8)) })).length);
  const flen = Number((await run("file_footer_length", { tail_b64: b64(await readAt(src, end - 8, 8)) })).length);
  // Lengths read from the object must fit inside it before they are used to read.
  if (plen + flen + 8 > end) throw new PqcaError("invalid_request", "the sealed object is truncated");
  const prefix = await readAt(src, 0, plen);
  const footer = await readAt(src, end - 8 - flen, flen);
  const request = { ...keys, prefix_b64: b64(prefix), footer_b64: b64(footer) };
  if (fileId !== undefined) request.file_id = fileId;
  return { info: await run("open_file_start", request), prefix, footer };
}

async function chunkAt(run, state, src, index) {
  const loc = await run("file_chunk_location", { file_state_id: state, index });
  return readAt(src, Number(loc.offset), Number(loc.length));
}

/** "whole_file": every chunk is checked before any plaintext is written (two passes over `src`);
 * "progressive": each chunk is written once it is checked. */
async function openStream(run, keys, src, dst, mode, fileId) {
  if (mode !== "whole_file" && mode !== "progressive") {
    throw new PqcaError("invalid_request", "mode is whole_file or progressive");
  }
  const { info, prefix, footer } = await openStart(run, keys, src, fileId);
  const state = info.file_state_id;
  const count = Number(info.chunk_count);
  try {
    if (mode === "whole_file") {
      const request = { ...keys, prefix_b64: b64(prefix) };
      if (fileId !== undefined) request.file_id = fileId;
      const checking = (await run("verify_file_start", request)).file_state_id;
      try {
        for (let index = 0; index < count; index++) {
          const ct = await chunkAt(run, state, src, index);
          await run("verify_file_chunk", { file_state_id: checking, ciphertext_b64: b64(ct), is_final: index === count - 1 });
        }
      } catch (e) {
        await run("file_close", { file_state_id: checking });
        throw e;
      }
      await run("verify_file_finish", { file_state_id: checking, footer_b64: b64(footer) });
    }
    for (let index = 0; index < count; index++) {
      const ct = await chunkAt(run, state, src, index);
      const r = await run("open_file_chunk", { file_state_id: state, index, ciphertext_b64: b64(ct) });
      await writeTo(dst, unb64(r.plaintext_b64));
    }
  } finally {
    await run("file_close", { file_state_id: state });
  }
  return Number(info.plaintext_length);
}

/** Writes `length` plaintext bytes from `offset`, reading only the chunks that hold them. */
async function openRange(run, keys, src, offset, length, dst, fileId) {
  const { info } = await openStart(run, keys, src, fileId);
  const state = info.file_state_id;
  let written = 0;
  try {
    const r = await run("file_chunks_for_range", { file_state_id: state, offset, length });
    const size = Number(info.chunk_size);
    for (let index = Number(r.first); index <= Number(r.last); index++) {
      const ct = await chunkAt(run, state, src, index);
      const plain = unb64((await run("open_file_chunk", { file_state_id: state, index, ciphertext_b64: b64(ct) })).plaintext_b64);
      const begin = Math.max(offset - index * size, 0);
      const end = Math.min(offset + length - index * size, plain.length);
      await writeTo(dst, plain.subarray(begin, end));
      written += end - begin;
    }
  } finally {
    await run("file_close", { file_state_id: state });
  }
  return written;
}

/** The sans-I/O core: same byte formats and rules as Engine, keys supplied by the application.
 * Create it with `new Core(config)`; its calls return directly. */
export class Core extends Handle {
  static kind = "core";
  #native = null;
  #backends = null;
  #coreProviders = null;
  #closed = false;

  constructor(config) {
    super();
    const s = nativeSettings(config);
    this._init(Core._openSync(s.coreConfig));
    try {
      // What the core serves, from the core itself (a library without the operation serves
      // every registry algorithm it is asked for).
      this.#coreProviders = this.#askCoreProviders();
      const core = this.#coreProviders;
      // The probe of node:crypto runs only when a setting can choose native.
      this.#backends = asPqca(() =>
        resolveBackends(s, {
          core: (a) => core === null || Object.hasOwn(core, a),
          nativeGap: (a) => nativeGap(a, () => probe().served),
          nativeValidated: false,
        }),
      );
    } catch (e) {
      this.close();
      throw e;
    }
    if ([...this.#backends.values()].includes("native")) {
      // The native backend (preview): formats and rules in JavaScript; each algorithm's
      // primitives in node:crypto or, through the provider form, in the Rust core.
      const core = new CoreProvider((operation, request) => this.#coreCall(operation, request));
      const native = new NodeProvider(probe().served);
      this.#native = new NativeCore({ provider: new RoutedProvider(this.#backends, native, core) });
      nativeStartupLine(this.#backends);
    }
  }

  #askCoreProviders() {
    try {
      return super.callSync("providers", {}).providers;
    } catch (e) {
      if (e instanceof PqcaError && e.reason === "unsupported") return null;
      throw e;
    }
  }

  /** Which backend runs each registry algorithm: `core` (the Rust core), `native` (node:crypto),
   * or `none` (the chosen backend cannot serve it), from `crypto.backend`,
   * `crypto.provider_order`, `crypto.algorithm_backends` and PQCA_CRYPTO_BACKEND. */
  backends() {
    return Object.fromEntries(this.#backends);
  }

  /** The provider running each algorithm that a backend serves: for the core, the Rust core's
   * provider (for example `aws-lc-rs`); for native, `node:crypto (OpenSSL <version>)`. */
  providers() {
    return providersOf(this.#backends, this.#coreProviders);
  }

  #coreCall(operation, request) {
    try {
      return super.callSync(operation, request);
    } catch (e) {
      if (e instanceof PqcaError) throw new CoreError(e.reason, e.detail);
      throw e;
    }
  }

  callSync(operation, request) {
    // `providers` describes the Rust core handle, and keys are made by the Rust core
    // (Blueprint 6.4), whichever backend runs the other operations.
    if (this.#native === null || operation === "providers" || operation === "generate_key") {
      return super.callSync(operation, request);
    }
    if (this.#closed) throw new PqcaError("closed", "the handle is closed");
    const text = toJson(request);
    try {
      const out = this.#native.call(operation, text);
      return out ? JSON.parse(out) : {};
    } catch (e) {
      if (e instanceof CoreError) throw new PqcaError(e.reason, e.message);
      throw e;
    }
  }

  async call(operation, request) {
    return this.#native === null ? super.call(operation, request) : this.callSync(operation, request);
  }

  close() {
    this.#closed = true;
    super.close();
  }

  /** Imports one key set (`encryption`, `authentication`, optional `blindIndex` keys, Base64
   * material in the stored formats); returns its `keys_id`. */
  importFieldKeys(encryption, authentication, blindIndex = null) {
    const req = { encryption, authentication };
    if (blindIndex && blindIndex.length) req.blind_index = blindIndex;
    return this.callSync("import_field_keys", req).keys_id;
  }

  /** Drops a key set (its material is wiped); returns whether it was held. */
  releaseKeys(keysId) {
    return Boolean(this.callSync("release_keys", { keys_id: keysId }).released);
  }

  /** Encrypts and signs a field value; returns `binding`, `ciphertext_b64`, `signature_b64`,
   * `blind_index_b64` and `row_version`. */
  protectField(keysId, table, column, recordPk, plaintext, options) {
    const { normalizedForIndex, rowVersion } = checkOptions("protectField", options, [
      "normalizedForIndex", "rowVersion",
    ]);
    return this.callSync("protect_field", {
      keys_id: keysId,
      table,
      column,
      record_pk: [...recordPk],
      row_version: opt(rowVersion),
      plaintext_b64: b64(plaintext),
      normalized_for_index: opt(normalizedForIndex),
    });
  }

  /** Verifies, then decrypts a value of this record and column. */
  openField(keysId, table, column, recordPk, value, options) {
    const { rowVersion } = checkOptions("openField", options, ["rowVersion"]);
    const r = this.callSync("open_field", {
      keys_id: keysId,
      table,
      column,
      record_pk: [...recordPk],
      row_version: opt(rowVersion),
      value,
    });
    return unb64(r.plaintext_b64);
  }

  /** Blind indexes of a normalized value, one per usable blind-index key. */
  blindIndexes(keysId, table, column, normalized) {
    const r = this.callSync("blind_indexes", { keys_id: keysId, table, column, normalized });
    return r.blind_indexes_b64.map(unb64);
  }

  protectLogField(keysId, logStream, fieldName, logEventId, plaintext) {
    return this.callSync("protect_log_field", {
      keys_id: keysId,
      log_stream: logStream,
      field_name: fieldName,
      log_event_id: logEventId,
      plaintext_b64: b64(plaintext),
    });
  }

  openLogField(keysId, logStream, fieldName, logEventId, value) {
    const r = this.callSync("open_log_field", {
      keys_id: keysId,
      log_stream: logStream,
      field_name: fieldName,
      log_event_id: logEventId,
      value,
    });
    return unb64(r.plaintext_b64);
  }

  /** Seals a file: reads `src` (an async iterable of byte chunks, for example
   * fs.createReadStream) and writes the sealed object to `dst` (a Writable or a FileHandle).
   * Resolves to the file's details (digest, chunk count, lengths). */
  async sealFile(keysId, fileId, src, dst, options) {
    const { chunkSize = 1024 * 1024 } = checkOptions("sealFile", options, ["chunkSize"]);
    return sealStream(this.#run, { keys_id: keysId, file_id: fileId }, src, dst, chunkSize);
  }

  /** Opens a sealed file: `src` is a FileHandle (fs/promises open; the footer is read first),
   * `dst` a Writable or FileHandle. The file signature is verified before any decryption. With
   * `fileId` (the file_id stored with the object's reference), another file, even a valid one
   * under the same keys, fails with context_mismatch before anything is written. `mode`:
   * "progressive" (the default here) writes each chunk once it is checked, so if this rejects,
   * discard what was written; "whole_file" checks every chunk first and writes only if all pass.
   * Resolves to the plaintext length. */
  async openFile(keysId, src, dst, options) {
    const { fileId, mode = "progressive" } = checkOptions("openFile", options, ["fileId", "mode"]);
    return openStream(this.#run, { keys_id: keysId }, src, dst, mode, fileId);
  }

  /** Writes `length` plaintext bytes from `offset` of the sealed file `src` (a FileHandle) to
   * `dst`, reading only the chunks that hold them; resolves to the number of bytes written. */
  async openFileRange(keysId, src, offset, length, dst, options) {
    const { fileId } = checkOptions("openFileRange", options, ["fileId"]);
    return openRange(this.#run, { keys_id: keysId }, src, offset, length, dst, fileId);
  }

  #run = async (operation, request) => this.callSync(operation, request);

  protectSubjectField(keysId, table, column, recordPk, dataSubjectId, subjectKeyId, subjectKey, plaintext, options) {
    const { normalizedForIndex } = checkOptions("protectSubjectField", options, ["normalizedForIndex"]);
    return this.callSync("protect_subject_field", {
      keys_id: keysId,
      table,
      column,
      record_pk: [...recordPk],
      data_subject_id: dataSubjectId,
      subject_key_id: subjectKeyId,
      subject_key_b64: b64(subjectKey),
      plaintext_b64: b64(plaintext),
      normalized_for_index: opt(normalizedForIndex),
    });
  }

  /** Verifies a Mode C value; returns a `verified_id` for decryptSubjectField. */
  verifySubjectField(keysId, table, column, recordPk, dataSubjectId, subjectKeyId, value) {
    return this.callSync("verify_subject_field", {
      keys_id: keysId,
      table,
      column,
      record_pk: [...recordPk],
      data_subject_id: dataSubjectId,
      subject_key_id: subjectKeyId,
      value,
    }).verified_id;
  }

  decryptSubjectField(verifiedId, subjectKey) {
    const r = this.callSync("decrypt_subject_field", { verified_id: verifiedId, subject_key_b64: b64(subjectKey) });
    return unb64(r.plaintext_b64);
  }

  importWireKeys(signer, recipient) {
    return this.callSync("import_wire_keys", { signer, recipient }).keys_id;
  }

  parseWire(envelope) {
    return this.callSync("parse_wire", { envelope }).header;
  }

  sealWire(keysId, header, payload) {
    return this.callSync("seal_wire", { keys_id: keysId, header, payload_b64: b64(payload) }).envelope;
  }

  openWire(keysId, envelope, receiverOrgId, channel, nowDatetimeEpoch, windowSeconds, options) {
    const { messageIdSeen = false, lastSequence, endpoint } = checkOptions("openWire", options, [
      "messageIdSeen", "lastSequence", "endpoint",
    ]);
    const r = this.callSync("open_wire", {
      keys_id: keysId,
      envelope,
      receiver_org_id: receiverOrgId,
      channel,
      now_datetime_epoch: String(nowDatetimeEpoch),
      window_seconds: String(windowSeconds),
      message_id_seen: messageIdSeen,
      last_sequence: big(lastSequence),
      endpoint: opt(endpoint),
    });
    r.payload = unb64(r.payload_b64);
    delete r.payload_b64;
    return r;
  }

  /** A new key: `[privateKey, publicKey]` (publicKey null for symmetric keys). */
  generateKey(algorithm) {
    const r = this.callSync("generate_key", { algorithm });
    return [unb64(r.secret_b64), r.public_key_b64 ? unb64(r.public_key_b64) : null];
  }

  /** `[ciphertext, sharedSecret]` for the holder of `publicKey`. */
  kemEncapsulate(algorithm, publicKey) {
    const r = this.callSync("kem_encapsulate", { algorithm, public_key_b64: b64(publicKey) });
    return [unb64(r.ciphertext_b64), unb64(r.shared_secret_b64)];
  }

  kemDecapsulate(algorithm, privateKey, ciphertext) {
    const r = this.callSync("kem_decapsulate", {
      algorithm,
      private_key_b64: b64(privateKey),
      ciphertext_b64: b64(ciphertext),
    });
    return unb64(r.shared_secret_b64);
  }

  sign(algorithm, privateKey, message, context = new Uint8Array(0)) {
    const r = this.callSync("sign", {
      algorithm,
      private_key_b64: b64(privateKey),
      message_b64: b64(message),
      context_b64: b64(context),
    });
    return unb64(r.signature_b64);
  }

  verify(algorithm, publicKey, message, signature, context = new Uint8Array(0)) {
    const r = this.callSync("verify", {
      algorithm,
      public_key_b64: b64(publicKey),
      message_b64: b64(message),
      signature_b64: b64(signature),
      context_b64: b64(context),
    });
    return Boolean(r.valid);
  }

  mac(algorithm, key, data) {
    return unb64(this.callSync("mac", { algorithm, key_b64: b64(key), data_b64: b64(data) }).tag_b64);
  }

  digest(algorithm, data) {
    return unb64(this.callSync("digest", { algorithm, data_b64: b64(data) }).digest_b64);
  }

  randomBytes(length) {
    return unb64(this.callSync("random_bytes", { length }).bytes_b64);
  }
}
