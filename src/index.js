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

const b64 = (bytes) => Buffer.from(typeof bytes === "string" ? Buffer.from(bytes, "utf8") : bytes).toString("base64");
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
    const e = new Engine();
    e._init(await Engine._openAsync(config));
    return e;
  }

  /** Encrypts and signs a field value; resolves to the stored form (ciphertext, signature,
   * blind index, key binding) for the application to write. */
  async protectField(table, column, recordPk, plaintext, { orgId, rowVersion } = {}) {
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
  async openField(table, column, recordPk, value, { rowVersion } = {}) {
    const r = await this.call("open_field", {
      table,
      column,
      record_pk: [...recordPk],
      row_version: opt(rowVersion),
      value,
    });
    return unb64(r.plaintext_b64);
  }

  /** Blind indexes to search a column for `value`, one per usable key version. */
  async blindIndexQuery(table, column, value, { orgId } = {}) {
    const r = await this.call("blind_index_query", { table, column, value, org_id: opt(orgId) });
    return [...r.blind_indexes];
  }

  /** Mode C: encrypts with the data subject's key and signs with the purpose key version. */
  async protectSubjectField(table, column, recordPk, plaintext, dataSubjectId, { orgId, rowVersion } = {}) {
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
  async openSubjectField(table, column, recordPk, value, dataSubjectId, { rowVersion } = {}) {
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
  async sealWire(channel, orgId, payload, options = {}) {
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
  async openWire(envelope, channel, orgId, { endpoint } = {}) {
    const r = await this.call("open_wire", { envelope, channel, org_id: orgId, endpoint: opt(endpoint) });
    r.payload = unb64(r.payload_b64);
    delete r.payload_b64;
    return r;
  }

  /** This organization's public keys of a key version, to give to partners. */
  async publicKeys(keyLabel, keyVersion, { orgId } = {}) {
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
  async invalidateKeys({ keyLabel, orgId } = {}) {
    await this.call("invalidate_keys", { key_label: opt(keyLabel), org_id: opt(orgId) });
  }

  /** Failures since the engine opened: `since_ms`, `failures`, `by_reason` and `by_operation`.
   * Read them on your own schedule and export them to your monitoring. */
  async securityCounts() {
    return this.call("security_counts", {});
  }

  /** One batch of a rotation job; resolves to `rotated`, `failed`, `next_after` and `done`.
   * `layout` is as in the Python and PHP packages (`inline` or `sidecar`). */
  async rotateBatch(layout, table, column, targetVersion, { orgId, after, limit = 500, targetEnvPrefix } = {}) {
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
  async validateBatch(layout, table, column, targetVersion, { report, orgId, after, limit = 500, targetEnvPrefix } = {}) {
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
  async countSubjectValues(layout, table, column, { orgId, limit = 1000 } = {}) {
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
  async addKeyVersion(keyLabel, actor, options = {}) {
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
  async changeKeyStatus(keyLabel, keyVersion, status, reason, actor, { orgId } = {}) {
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
  async registerCounterparty(partnerOrgId, displayName, actor, { orgId } = {}) {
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
  async importCounterpartyKeys(counterpartyId, keyLabel, keyVersion, actor, { encryption, signature } = {}) {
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
  async assignProfile(profileName, effectiveFrom, actor, { orgId } = {}) {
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
  async listActions({ states, orgId, keyLabel, after, limit = 100 } = {}) {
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
  async exportCbom({ includeTenants = false, includeNodes = false } = {}) {
    return this.call("export_cbom", { include_tenants: includeTenants, include_nodes: includeNodes });
  }

  /** Plans a rotation job from one key version to the next; resolves to the job id. */
  async planRotation(keyLabel, fromVersion, toVersion, sourceReplicaRef, targetDatabaseRef, actor, { orgId } = {}) {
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

  /** Verifies the audit hash chain and checks it against signed checkpoints kept elsewhere. */
  async verifyAuditChainWith(checkpoints, { includeStored = false } = {}) {
    const r = await this.call("verify_audit_chain", { checkpoints: [...checkpoints], include_stored: includeStored });
    return Number(r.events);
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
  async setRetention(dataSubjectId, basisRef, actor, { orgId, keyLabel, until, trigger, days } = {}) {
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
  async recordTrigger(dataSubjectId, triggerName, occurredOn, actor, { orgId } = {}) {
    const r = await this.call("record_trigger", {
      org_id: opt(orgId),
      data_subject_id: dataSubjectId,
      trigger_name: triggerName,
      occurred_on: occurredOn,
      actor,
    });
    return Number(r.constraints);
  }

  /** Releases a retention rule; resolves to the number released. */
  async releaseRetention(dataSubjectId, basisRef, actor, { orgId, keyLabel } = {}) {
    const r = await this.call("release_retention", {
      org_id: opt(orgId),
      data_subject_id: dataSubjectId,
      key_label: opt(keyLabel),
      basis_ref: basisRef,
      actor,
    });
    return Number(r.released);
  }

  /** Places a legal hold on every key of a data subject; resolves to the number of keys. */
  async setLegalHold(dataSubjectId, reason, actor, { orgId } = {}) {
    const r = await this.call("set_legal_hold", { org_id: opt(orgId), data_subject_id: dataSubjectId, reason, actor });
    return Number(r.keys);
  }

  /** Releases a legal hold; a waiting erasure runs at the next processDue. */
  async releaseLegalHold(dataSubjectId, actor, { orgId } = {}) {
    const r = await this.call("release_legal_hold", { org_id: opt(orgId), data_subject_id: dataSubjectId, actor });
    return Number(r.keys);
  }

  /** Requests erasure (no `keyLabel`: every label): erases what nothing keeps, defers the rest. */
  async requestErasure(dataSubjectId, requestRef, today, actor, { orgId, keyLabel } = {}) {
    return this.call("request_erasure", {
      org_id: opt(orgId),
      data_subject_id: dataSubjectId,
      key_label: opt(keyLabel),
      request_ref: requestRef,
      today,
      actor,
    });
  }

  /** The daily job: erases deferred labels that nothing keeps any more. */
  async processDue(today, actor, { limit = 100 } = {}) {
    return (await this.call("process_due", { today, limit, actor })).erased;
  }

  /** Cancels a pending request. */
  async cancelRequest(requestId, reason, actor) {
    await this.call("cancel_request", { request_id: requestId, reason, actor });
  }

  /** Lifts the tombstone of an erased label, so new values may be written under it again. */
  async reinstate(dataSubjectId, keyLabel, actor, { orgId } = {}) {
    const r = await this.call("reinstate", {
      org_id: opt(orgId),
      data_subject_id: dataSubjectId,
      key_label: keyLabel,
      actor,
    });
    return Number(r.reinstated);
  }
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

/** The sans-I/O core: same byte formats and rules as Engine, keys supplied by the application.
 * Create it with `new Core(config)`; its calls return directly. */
export class Core extends Handle {
  static kind = "core";

  constructor(config) {
    super();
    this._init(Core._openSync(config));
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
  protectField(keysId, table, column, recordPk, plaintext, { normalizedForIndex, rowVersion } = {}) {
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
  openField(keysId, table, column, recordPk, value, { rowVersion } = {}) {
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
   * Resolves to the file's details (digest, chunk count, length). */
  async sealFile(keysId, fileId, src, dst, { chunkSize = 1024 * 1024 } = {}) {
    const start = this.callSync("seal_file_start", { keys_id: keysId, file_id: fileId, chunk_size: chunkSize });
    const state = start.file_state_id;
    let r;
    try {
      await writeTo(dst, unb64(start.prefix_b64));
      const it = chunks(src, chunkSize)[Symbol.asyncIterator]();
      let cur = await it.next();
      for (;;) {
        const chunk = cur.value;
        const nxt = chunk.length === chunkSize ? await it.next() : { done: true };
        const final = nxt.done || nxt.value.length === 0;
        if (chunk.length || final) {
          const c = this.callSync("seal_file_chunk", { file_state_id: state, plaintext_b64: b64(chunk), is_final: final });
          await writeTo(dst, unb64(c.ciphertext_b64));
        }
        if (final) break;
        cur = nxt;
      }
      r = this.callSync("seal_file_finish", { file_state_id: state });
    } catch (e) {
      this.callSync("file_close", { file_state_id: state });
      throw e;
    }
    await writeTo(dst, unb64(r.suffix_b64));
    delete r.suffix_b64;
    return r;
  }

  /** Opens a sealed file: `src` is a FileHandle (fs/promises open; the footer is read first),
   * `dst` a Writable or FileHandle. Every chunk is verified before its plaintext is written.
   * With `fileId` (the file_id stored with the object's reference), another file, even a valid
   * one under the same keys, fails with context_mismatch before anything is written.
   * Resolves to the plaintext length. */
  async openFile(keysId, src, dst, options = {}) {
    // An id passed in place of the options would otherwise be ignored, and any file opened.
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new PqcaError("invalid_request", "openFile takes its options as an object: { fileId }");
    }
    const { fileId } = options;
    if (fileId !== undefined && typeof fileId !== "string") {
      throw new PqcaError("invalid_request", "fileId must be a string");
    }
    const end = (await src.stat()).size;
    if (end < 16) throw new PqcaError("invalid_request", "the sealed object is too short");
    const plen = Number(this.callSync("file_prefix_length", { head_b64: b64(await readAt(src, 0, 8)) }).length);
    const flen = Number(this.callSync("file_footer_length", { tail_b64: b64(await readAt(src, end - 8, 8)) }).length);
    if (plen + flen + 8 > end) throw new PqcaError("invalid_request", "the sealed object is truncated");
    const prefix = await readAt(src, 0, plen);
    const footer = await readAt(src, end - 8 - flen, flen);
    const request = { keys_id: keysId, prefix_b64: b64(prefix), footer_b64: b64(footer) };
    if (fileId !== undefined) request.file_id = fileId;
    const info = this.callSync("open_file_start", request);
    const state = info.file_state_id;
    try {
      for (let index = 0; index < Number(info.chunk_count); index++) {
        const loc = this.callSync("file_chunk_location", { file_state_id: state, index });
        const ct = await readAt(src, Number(loc.offset), Number(loc.length));
        const r = this.callSync("open_file_chunk", { file_state_id: state, index, ciphertext_b64: b64(ct) });
        await writeTo(dst, unb64(r.plaintext_b64));
      }
    } finally {
      this.callSync("file_close", { file_state_id: state });
    }
    return Number(info.plaintext_length);
  }

  protectSubjectField(keysId, table, column, recordPk, dataSubjectId, subjectKeyId, subjectKey, plaintext, { normalizedForIndex } = {}) {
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

  openWire(keysId, envelope, receiverOrgId, channel, nowEpochMs, windowMs, { messageIdSeen = false, lastSequence, endpoint } = {}) {
    const r = this.callSync("open_wire", {
      keys_id: keysId,
      envelope,
      receiver_org_id: receiverOrgId,
      channel,
      now_epoch_ms: String(nowEpochMs),
      window_ms: String(windowMs),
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
