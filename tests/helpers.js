// Shared test helpers. With PQCA_TEST_PG_HOST and PQCA_TEST_PG_PORT (a disposable PostgreSQL 19
// loaded as in the Rust repository's postgres CI job) the database tests run; otherwise they skip.

import { randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Actor } from "../src/index.js";

/** The Rust repository, pinned as the `rust` submodule (PQCA_RUST_DIR overrides it). */
export const RUST = process.env.PQCA_RUST_DIR || join(dirname(fileURLToPath(import.meta.url)), "..", "rust");
export const HOST = process.env.PQCA_TEST_PG_HOST;
export const PORT = process.env.PQCA_TEST_PG_PORT;
export const PG_CA = process.env.PQCA_TEST_PG_CA_FILE;
export const WITH_PG = Boolean(HOST && PORT);
export const ACTOR_ID = "0190f1a2-0000-7000-8000-000000000001";

/** A canonical lowercase UUIDv7. */
export function uuid7() {
  const b = randomBytes(16);
  const ms = BigInt(Date.now());
  for (let i = 0; i < 6; i++) b[i] = Number((ms >> BigInt(8 * (5 - i))) & 0xffn);
  b[6] = 0x70 | (b[6] & 0x0f);
  b[8] = 0x80 | (b[8] & 0x3f);
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** Database settings for a role, in the environment under `prefix`. */
export function roleEnv(prefix, user, password) {
  Object.assign(process.env, {
    [`${prefix}_HOST`]: HOST ?? "",
    [`${prefix}_PORT`]: PORT ?? "",
    [`${prefix}_DATABASE`]: "pqca",
    [`${prefix}_USER`]: user,
    [`${prefix}_PASSWORD`]: password,
    [`${prefix}_ACTOR_ID`]: ACTOR_ID,
    [`${prefix}_APP_SCHEMA`]: "app_service_example",
  });
  if (PG_CA) Object.assign(process.env, { [`${prefix}_REQUIRE_TLS`]: "true", [`${prefix}_CA_FILE`]: PG_CA });
  else process.env[`${prefix}_REQUIRE_TLS`] = "false";
}

/** A deployment configuration (spec interfaces/schemas/deployment-config-v1.schema.json). */
export function config(prefix, { required, ...extra } = {}) {
  const crypto = { backend: "auto", core_providers: ["aws-lc", "rustcrypto"] };
  if (required) crypto.required_algorithms = required;
  return {
    config_version: 1,
    profile: "development",
    crypto,
    io: "rust",
    database: { kind: "postgresql", env_prefix: prefix },
    secrets: { kind: "dev_database", schema: "security_keys_dev" },
    ...extra,
  };
}

export const actor = (ref = "NODE-1") => new Actor(uuid7(), uuid7(), ref);
export const b64 = (bytes) => Buffer.from(bytes).toString("base64");
export const CORE = { config_version: 1, profile: "development", io: "native" };

/** A symmetric field key set (AES-256-CTR, HMAC-SHA512) for the core. */
export function fieldKeys(label = "node-core") {
  const binding = { org_id: uuid7(), key_label: label, key_version: 1 };
  return [
    { binding, status: "active", cipher: "AES-256-CTR", mode: "symmetric", key_b64: b64(randomBytes(32)) },
    { binding, status: "active", algorithm: "HMAC-SHA512", secret_b64: b64(randomBytes(64)) },
  ];
}
