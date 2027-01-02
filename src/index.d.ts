// Types of PQC Agility for Node.js. Requests and responses follow the C ABI's JSON, whose keys
// stay snake_case; method names and options are camelCase.

/** Bytes in: a Uint8Array (Buffer included), or a string, taken as UTF-8. */
export type Bytes = Uint8Array | string;
/** A deployment configuration (spec/interfaces/schemas/deployment-config-v1.schema.json). */
export type Config = Record<string, unknown>;
export type Json = Record<string, any>;

/** Options of a verification against signed checkpoints. */
export interface CheckpointOptions {
  /** Also check the checkpoints stored in the database. */
  includeStored?: boolean;
  /** Reject unless at least this many distinct checkpoints were checked. */
  minCheckpoints?: number;
  /** Reject unless the newest checked checkpoint covers at least this many events. */
  minCoveredEvents?: number;
}

/** What a verification against signed checkpoints covered. */
export interface CheckpointCoverage {
  /** Distinct checkpoints checked. */
  checkpointsChecked: number;
  /** Events covered by the newest checked checkpoint. */
  checkpointCoveredEvents: number;
  /** Checkpoints signed by a disabled key: not checked. */
  checkpointsSkipped: string[];
  /** Stored checkpoint ids missing from the copies given (only when copies were given without includeStored). */
  storedNotInCopies?: string[];
}

/** A failed call: `reason` is a stable code (for example `key_not_found`, `invalid_request`). */
export class PqcaError extends Error {
  readonly reason: string;
  /** The message without the reason. Never contains secrets. */
  readonly detail: string;
  readonly correlationId: string | null;
  constructor(reason: string, message: string, correlationId?: string | null);
}

/** The native library's version. */
export function version(): string;

/** Who acts, for audit and approvals (canonical lowercase UUIDs). */
export class Actor {
  readonly actorId: string;
  readonly correlationId: string;
  readonly requestRef: string | null;
  constructor(actorId: string, correlationId: string, requestRef?: string | null);
  toJSON(): { actor_id: string; correlation_id: string; request_ref: string | null };
}

declare abstract class Handle {
  /** Runs a named operation on a worker thread. */
  call(operation: string, request: Json): Promise<Json>;
  /** Runs a named operation on the calling thread. */
  callSync(operation: string, request: Json): Json;
  /** Releases the handle; running calls finish first. Closing twice does nothing. */
  close(): void;
  [Symbol.dispose](): void;
  [Symbol.asyncDispose](): Promise<void>;
}

/** A field's stored form, as protectField returns it (write it to the row; pass it back to open). */
export interface StoredValue extends Json {
  ciphertext: string;
  signature: string;
  blind_index: string | null;
  org_id: string | null;
  key_label: string;
  key_version: number;
}

/** A rotation layout: `inline` (columns of the business table) or `sidecar`. */
export type Layout =
  | { kind: "inline"; table: string; pk_columns: string[]; fields: Json[]; [k: string]: unknown }
  | { kind: "sidecar"; table: string };

/** The runtime engine of one service. Every call runs on a worker thread. */
export class Engine extends Handle {
  /** Which backend runs each registry algorithm (`core`, or `none` where the core does not serve it). */
  backends(): Record<string, "core" | "native" | "none">;
  /** The Rust core's provider running each algorithm it serves (for example `aws-lc-rs`). */
  providers(): Record<string, string>;
  static open(config: Config): Promise<Engine>;
  protectField(table: string, column: string, recordPk: readonly string[], plaintext: Bytes, options?: { orgId?: string; rowVersion?: number }): Promise<StoredValue>;
  openField(table: string, column: string, recordPk: readonly string[], value: Json, options?: { rowVersion?: number }): Promise<Buffer>;
  protectFile(src: AsyncIterable<Uint8Array | string>, dst: ByteSink, keyLabel: string, options?: { orgId?: string; chunkSize?: number }): Promise<Json>;
  openFile(src: RandomAccessSource, dst: ByteSink, keyLabel: string, options?: { fileId?: string; mode?: FileVerificationMode }): Promise<number>;
  openFileRange(src: RandomAccessSource, offset: number, length: number, dst: ByteSink, keyLabel: string, options?: { fileId?: string }): Promise<number>;
  blindIndexQuery(table: string, column: string, value: string, options?: { orgId?: string }): Promise<string[]>;
  protectSubjectField(table: string, column: string, recordPk: readonly string[], plaintext: Bytes, dataSubjectId: string, options?: { orgId?: string; rowVersion?: number }): Promise<StoredValue>;
  openSubjectField(table: string, column: string, recordPk: readonly string[], value: Json, dataSubjectId: string, options?: { rowVersion?: number }): Promise<Buffer>;
  sealWire(channel: string, orgId: string, payload: Bytes, options?: {
    counterpartyId?: string; internalReceiverOrgId?: string; messageId?: string; endpoint?: string;
    sessionId?: string; streamId?: number | bigint; sequence?: number | bigint;
  }): Promise<string>;
  openWire(envelope: string, channel: string, orgId: string, options?: { endpoint?: string }): Promise<Json & { payload: Buffer; sender_org_id: string; message_id: string }>;
  /** This organization's public keys of a key version, to give to partners; each key carries its `fingerprint` (SHA-256, 64 lowercase hex characters) to read to them over a second channel. */
  publicKeys(keyLabel: string, keyVersion: number, options?: { orgId?: string }): Promise<Json>;
  invalidateCounterparty(counterpartyId: string): Promise<void>;
  clearWireCache(): Promise<void>;
  /** Drops cached keys at once: every key, or every version of `keyLabel` (of one organization when `orgId` is given). */
  invalidateKeys(options?: { keyLabel?: string; orgId?: string }): Promise<void>;
  /** Failures since the engine opened, by reason code and by operation. */
  securityCounts(): Promise<SecurityCounts>;
  rotateBatch(layout: Layout, table: string, column: string, targetVersion: number, options?: { orgId?: string; after?: readonly string[] | null; limit?: number; targetEnvPrefix?: string }): Promise<Json>;
  validateBatch(layout: Layout, table: string, column: string, targetVersion: number, options?: { report?: Json | null; orgId?: string; after?: readonly string[] | null; limit?: number; targetEnvPrefix?: string }): Promise<{ report: Json; checks: Json[] | null }>;
  countSubjectValues(layout: Layout, table: string, column: string, options?: { orgId?: string; limit?: number }): Promise<{ committed: number; uncommitted: number; unverifiable: Json[] }>;
}

/** Failures since the engine opened (securityCounts). */
export interface SecurityCounts {
  /** When counting started: microseconds since the Unix epoch. */
  since_datetime_epoch: number;
  failures: number;
  by_reason: Record<string, number>;
  by_operation: Record<string, number>;
}

/** A transition action (listActions). */
export interface TransitionAction {
  action_id: string;
  org_id: string | null;
  key_label: string;
  key_version: number | null;
  finding_type: string;
  severity: string;
  description: string;
  proposed_change: string;
  external_due_date: string | null;
  internal_due_date: string | null;
  state: "proposed" | "approved" | "in_progress" | "done" | "dismissed";
  state_reason: string | null;
  created: string;
}

/** The provisioning service (provisioning or policy administration credential). */
export class Provisioning extends Handle {
  static open(config: Config): Promise<Provisioning>;
  addKeyVersion(keyLabel: string, actor: Actor, options?: {
    orgId?: string; encryptionAlgorithm?: string; dsAlgorithm?: string; kemAlgorithm?: string;
    blindIndexAlgorithm?: string; subjectKek?: boolean;
  }): Promise<{ org_id: string | null; key_label: string; key_version: number }>;
  changeKeyStatus(keyLabel: string, keyVersion: number, status: string, reason: string, actor: Actor, options?: { orgId?: string }): Promise<void>;
  registerCounterparty(partnerOrgId: string, displayName: string, actor: Actor, options?: { orgId?: string }): Promise<string>;
  setCounterpartyStatus(counterpartyId: string, status: string, reason: string, actor: Actor): Promise<void>;
  /** Registers a partner's public keys, as publicKeys returns them; a key with a `fingerprint` is checked against it (`fingerprint_mismatch` if it differs). */
  importCounterpartyKeys(counterpartyId: string, keyLabel: string, keyVersion: number, actor: Actor, keys?: { encryption?: Json; signature?: Json }): Promise<void>;
  upsertWireChannelPolicy(actor: Actor, policy: Json): Promise<void>;
  upsertFieldPolicy(actor: Actor, policy: Json): Promise<void>;
  assignProfile(profileName: string, effectiveFrom: string, actor: Actor, options?: { orgId?: string }): Promise<string>;
  evaluatePolicy(asOf: string, actor: Actor): Promise<Json & { closed: number }>;
  listActions(options?: { states?: readonly string[]; orgId?: string; keyLabel?: string; after?: string; limit?: number }): Promise<TransitionAction[]>;
  setActionState(actionId: string, state: string, reason: string, actor: Actor): Promise<void>;
  exportCbom(options?: { includeTenants?: boolean; includeNodes?: boolean }): Promise<Json>;
  planRotation(keyLabel: string, fromVersion: number, toVersion: number, sourceReplicaRef: string, targetDatabaseRef: string, actor: Actor, options?: { orgId?: string }): Promise<string>;
  approveRotation(jobId: string, actor: Actor): Promise<void>;
  startRotation(jobId: string, actor: Actor): Promise<void>;
  cancelRotation(jobId: string, actor: Actor): Promise<void>;
  recordChecks(jobId: string, tableName: string, checks: Json[], actor: Actor): Promise<void>;
  completeValidation(jobId: string, actor: Actor): Promise<boolean>;
  cutOver(jobId: string, reason: string, actor: Actor): Promise<void>;
  verifyAuditChain(): Promise<number>;
  /** Rejects unless at least `minCheckpoints` distinct checkpoints were checked and the newest covers `minCoveredEvents` events. */
  verifyAuditChainWith(checkpoints: readonly Json[], options?: CheckpointOptions): Promise<number>;
  /** `verifyAuditChainWith`, resolving to the whole report: the events and what the checkpoints covered. */
  verifyAuditChainReport(checkpoints: readonly Json[], options?: CheckpointOptions): Promise<{ events: number } & CheckpointCoverage>;
  writeCheckpoint(): Promise<Json>;
  checkpoints(): Promise<Json[]>;
  generateCheckpointKey(): Promise<{ key_file: string; signer_key_id: string; public_key_b64: string }>;
}

/** Retention-aware erasure (the erasure operator's database user). */
export class Erasure extends Handle {
  static open(config: Config): Promise<Erasure>;
  setRetention(dataSubjectId: string, basisRef: string, actor: Actor, options?: { orgId?: string; keyLabel?: string; until?: string; trigger?: string; days?: number }): Promise<string>;
  recordTrigger(dataSubjectId: string, triggerName: string, occurredOn: string, actor: Actor, options?: { orgId?: string }): Promise<number>;
  releaseRetention(dataSubjectId: string, keyLabel: string, basisRef: string, actor: Actor, options?: { orgId?: string }): Promise<number>;
  releaseSubjectRetention(dataSubjectId: string, basisRef: string, actor: Actor, options?: { orgId?: string }): Promise<number>;
  setLegalHold(dataSubjectId: string, reason: string, actor: Actor, options?: { orgId?: string }): Promise<{ legalHoldId: string; keys: number }>;
  releaseLegalHold(dataSubjectId: string, legalHoldId: string, actor: Actor, options?: { orgId?: string }): Promise<{ holdsReleased: number; keys: number }>;
  releaseAllLegalHolds(dataSubjectId: string, actor: Actor, options?: { orgId?: string }): Promise<{ holdsReleased: number; keys: number }>;
  /**
   * `today` is today's date (see today()): a later day is refused (`invalid_request`), as it would
   * erase data before its retention ends; exactly with `time_zone`, and with one day of
   * tolerance without it (today is then the UTC date). `simulateFutureDate` is only for tests that move
   * time forward (also for requestErasureAllLabels and processDue).
   */
  requestErasure(dataSubjectId: string, keyLabel: string, requestRef: string, today: string, actor: Actor, options?: { orgId?: string; simulateFutureDate?: boolean }): Promise<Json>;
  requestErasureAllLabels(dataSubjectId: string, requestRef: string, today: string, actor: Actor, options?: { orgId?: string; simulateFutureDate?: boolean }): Promise<Json>;
  /** Erases what is due on a given day: for catching up a missed day; a daily job calls processDueToday. */
  processDue(today: string, actor: Actor, options?: { limit?: number; simulateFutureDate?: boolean }): Promise<Json[]>;
  /** The daily job: processDue for today's date in the library's time zone (UTC without one). */
  processDueToday(actor: Actor, options?: { limit?: number }): Promise<Json[]>;
  /** Today's date (YYYY-MM-DD) in the library's time zone (`time_zone`, an IANA name; UTC without one). */
  today(): Promise<string>;
  /** The library's time zone (configuration `time_zone`), or null. */
  timeZone(): Promise<string | null>;
  cancelRequest(requestId: string, reason: string, actor: Actor): Promise<void>;
  /**
   * Lifts the tombstone of an erased label, so new values may be written under it again; resolves to
   * the number of tombstones lifted. Erasure is one-way: give a person who comes back a new data
   * subject id, so their old history stays apart. Keep this for undoing a mistaken erasure, after
   * clearing the person's values from before it: those never open again (`key_not_found` before
   * reinstatement, `signature_invalid` after it, as they are checked against the new key).
   */
  reinstate(dataSubjectId: string, keyLabel: string, actor: Actor, options?: { orgId?: string }): Promise<number>;
  /** Verifies the erasure event hash chain; rejects if an event was changed outside the library or inserted between two others, or the chain head or an event is missing. Keep `lastRowHash` and `events` of the result outside the database, for `verifyEventChainWith`. Takes no arguments. */
  verifyEventChain(): Promise<{ events: number; unchainedBeforeUpgrade: number; lastRowHash: string; lastErasureEventId: string | null }>;
  /** `verifyEventChain`, and also checks the chain against `previous`, the result of an earlier verification kept outside the database: its `lastRowHash` must still be the hash of event number `events`. A missing or malformed report is refused (`invalid_request`). Until you have a real report, call `verifyEventChain`. */
  verifyEventChainWith(previous: { events: number; lastRowHash: string }): Promise<{ events: number; unchainedBeforeUpgrade: number; lastRowHash: string; lastErasureEventId: string | null }>;
  /** `verifyEventChain` (with `options.previous`: `verifyEventChainWith`), and checks the chain against signed checkpoints kept outside the database (and, with `includeStored`, the stored ones) under `erasure_checkpoints.trusted_keys` (`audit_checkpoints.trusted_keys` without that section). A call that ends with no checkpoint to check is refused (`invalid_request`), never passed as checked; `checkpointsChecked` counts each checkpoint once. */
  verifyEventChainWithCheckpoints(checkpoints: readonly Json[], options?: CheckpointOptions & { previous?: { events: number; lastRowHash: string } }): Promise<{ events: number; unchainedBeforeUpgrade: number; lastRowHash: string; lastErasureEventId: string | null } & CheckpointCoverage>;
  /** Writes a signed checkpoint of the erasure event chain with `erasure_checkpoints.signer` (`audit_checkpoints.signer` without that section). */
  writeErasureCheckpoint(): Promise<Json>;
  /** The checkpoints stored in `data_subject_erasure_checkpoints`, oldest first. */
  erasureCheckpoints(): Promise<Json[]>;
  /** After a restore of the subject keys: checks the chain, then replays erasures and legal holds since the backup (microseconds since the Unix epoch, not later than now), recording `replayed` events under `actor`. */
  /** With trusted keys, checks the chain against the stored checkpoints (and `checkpoints`, copies kept elsewhere) before replaying; without them, the hash chain alone, and a `minCheckpoints` of 1 or more then rejects (`store_data_invalid`). */
  replayErasureEvents(sinceDatetimeEpoch: number | bigint, actor: Actor, options?: CheckpointOptions & { checkpoints?: readonly Json[] }): Promise<{ keysDeleted: number; holdChanges: number }>;
}

/** "whole_file" checks every chunk before writing any plaintext; "progressive" writes each
 * chunk once it is checked. */
export type FileVerificationMode = "whole_file" | "progressive";

/** Something the file methods can write to: a Writable or a FileHandle. */
export interface ByteSink {
  write(bytes: Uint8Array): unknown;
}
/** A file opened with fs/promises open(). */
export interface RandomAccessSource {
  stat(): Promise<{ size: number }>;
  read(buffer: Uint8Array, offset: number, length: number, position: number): Promise<{ bytesRead: number }>;
}

/** The sans-I/O core: keys supplied by the application; calls return directly. */
export class Core extends Handle {
  constructor(config: Config);
  /** Which backend runs each algorithm (`core`, `native`, or `none`): Plan 20 preview. */
  backends(): Record<string, "core" | "native" | "none">;
  /** The provider running each algorithm a backend serves (for example `aws-lc-rs`, or `node:crypto (OpenSSL 3.5.5)`). */
  providers(): Record<string, string>;
  importFieldKeys(encryption: Json, authentication: Json, blindIndex?: Json[] | null): string;
  releaseKeys(keysId: string): boolean;
  protectField(keysId: string, table: string, column: string, recordPk: readonly string[], plaintext: Bytes, options?: { normalizedForIndex?: string; rowVersion?: number }): Json;
  openField(keysId: string, table: string, column: string, recordPk: readonly string[], value: Json, options?: { rowVersion?: number }): Buffer;
  blindIndexes(keysId: string, table: string, column: string, normalized: string): Buffer[];
  protectLogField(keysId: string, logStream: string, fieldName: string, logEventId: string, plaintext: Bytes): Json;
  openLogField(keysId: string, logStream: string, fieldName: string, logEventId: string, value: Json): Buffer;
  sealFile(keysId: string, fileId: string, src: AsyncIterable<Uint8Array | string>, dst: ByteSink, options?: { chunkSize?: number }): Promise<Json>;
  openFile(keysId: string, src: RandomAccessSource, dst: ByteSink, options?: { fileId?: string; mode?: FileVerificationMode }): Promise<number>;
  openFileRange(keysId: string, src: RandomAccessSource, offset: number, length: number, dst: ByteSink, options?: { fileId?: string }): Promise<number>;
  protectSubjectField(keysId: string, table: string, column: string, recordPk: readonly string[], dataSubjectId: string, subjectKeyId: string, subjectKey: Uint8Array, plaintext: Bytes, options?: { normalizedForIndex?: string }): Json;
  verifySubjectField(keysId: string, table: string, column: string, recordPk: readonly string[], dataSubjectId: string, subjectKeyId: string, value: Json): string;
  decryptSubjectField(verifiedId: string, subjectKey: Uint8Array): Buffer;
  importWireKeys(signer: Json, recipient: Json): string;
  parseWire(envelope: string): Json;
  sealWire(keysId: string, header: Json, payload: Bytes): string;
  openWire(keysId: string, envelope: string, receiverOrgId: string, channel: string, nowDatetimeEpoch: number | bigint, windowSeconds: number, options?: { messageIdSeen?: boolean; lastSequence?: number | bigint; endpoint?: string }): Json & { payload: Buffer };
  generateKey(algorithm: string): [Buffer, Buffer | null];
  kemEncapsulate(algorithm: string, publicKey: Uint8Array): [Buffer, Buffer];
  kemDecapsulate(algorithm: string, privateKey: Uint8Array, ciphertext: Uint8Array): Buffer;
  sign(algorithm: string, privateKey: Uint8Array, message: Bytes, context?: Uint8Array): Buffer;
  verify(algorithm: string, publicKey: Uint8Array, message: Bytes, signature: Uint8Array, context?: Uint8Array): boolean;
  mac(algorithm: string, key: Uint8Array, data: Bytes): Buffer;
  digest(algorithm: string, data: Bytes): Buffer;
  randomBytes(length: number): Buffer;
}
