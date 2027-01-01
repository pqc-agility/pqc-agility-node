// Key rotation: move a column's values from key version 1 to version 2, with a second person's
// approval, checks before cut-over, and version 1 disabled at the end.
//
// 1. The provisioning service adds version 2. New values are protected under it at once;
//    version 1 moves to verify-and-decrypt only, so existing values still open.
// 2. A rotation job is planned, approved by a second person (nobody approves their own job),
//    and started.
// 3. A worker re-protects the existing values under version 2, in batches. Here the rows are
//    rotated in place, in the application table; the blueprint's main workflow (Section 11)
//    reads from a replica and writes to a new database (targetEnvPrefix).
// 4. Validation reads every value back, checks it is under version 2, verifies and opens it,
//    compares it with the source, and checks that its blind index still finds the row.
// 5. The checks are recorded, validation is completed, and the job cuts over: version 1 becomes
//    disabled, and a value still under it no longer opens.
//
// The application writes and reads its own rows with its database driver (here pg, connected as
// the application's user, PQCA_DB). Running services hold resolved keys for
// cache.key_ttl_seconds (default 300); this example sets 0 so each step shows at once.
//
// Run: examples/run.sh rotation (see the README).
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import pg from "pg";
import { Actor, Engine, PqcaError, Provisioning } from "@pqc-agility/pqc-agility";

const TABLE = "customers_example";
const EMAILS = ["alice@example.com", "bob@example.com", "chen@example.com", "dana@example.com", "eve@example.com"];
// Where the values live: the email column of the customer table, with its signature and blind
// index columns next to it, and the row's key label and version columns.
const LAYOUT = { kind: "inline", table: TABLE, pk_columns: ["customer_id"], fields: [{ column: "email", searchable: true }] };

const config = JSON.parse(await readFile(configFile(), "utf8"));
config.cache = { key_ttl_seconds: 0 };
const org = newId();
const planner = new Actor(newId(), newId(), "CHG-2001");
const approver = new Actor(newId(), newId(), "CHG-2001");

// ---- Setup: version 1 of the key, the field policy, and five customers under version 1
{
  await using admin = await Provisioning.open(withDatabase(config, "PQCA_POL"));
  await admin.assignProfile("NIST_FIPS", "2026-01-01", planner, { orgId: org });
}
await using provisioning = await Provisioning.open(withDatabase(config, "PQCA_PROV"));
const key = { orgId: org, dsAlgorithm: "HMAC-SHA512", blindIndexAlgorithm: "HMAC-SHA512" };
const v1 = await provisioning.addKeyVersion("contact-pii", planner, key);
await provisioning.upsertFieldPolicy(planner, {
  service_name: "customer-service", table_name: TABLE, column_name: "email",
  classification: "sensitive_searchable", key_label: "contact-pii",
  blind_index_mode: "standalone", normalization_rule: "nfc_trim_lower",
});

await using engine = await Engine.open(config);
const db = connect("PQCA_DB");
await db.connect();
try {
  const customers = [];
  for (const [i, email] of EMAILS.entries()) {
    const customer = newId();
    const stored = await engine.protectField(TABLE, "email", [customer], email, { orgId: org });
    await db.query(
      "INSERT INTO app_service_example.customers_example (customer_id, org_id, display_name, email, email_ds, " +
        "email_bi, key_label, key_version, created_datetime, created_datetime_epoch) " +
        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() AT TIME ZONE 'UTC', CAST(EXTRACT(EPOCH FROM now()) * 1000000 AS bigint))",
      [customer, org, `Customer ${i}`, stored.ciphertext, stored.signature, stored.blind_index, stored.key_label, stored.key_version],
    );
    customers.push(customer);
  }
  console.log(`${customers.length} customers under version ${v1.key_version} of ${v1.key_label}`);
  // Kept to show at the end that a value still under version 1 no longer opens.
  const before = await read(db, customers[0]);

  // ---- 1. Version 2
  const v2 = await provisioning.addKeyVersion("contact-pii", planner, key);
  console.log(`version ${v2.key_version} added; version 1 is verify-and-decrypt only`);

  // ---- 2. The rotation job, approved by a second person
  const job = await provisioning.planRotation("contact-pii", v1.key_version, v2.key_version,
    "postgresql://customer-service", "postgresql://customer-service", planner, { orgId: org });
  try {
    await provisioning.approveRotation(job, planner);
    throw new Error("self-approval was not refused");
  } catch (e) {
    if (!(e instanceof PqcaError)) throw e;
    console.log(`approval by the planner: refused (${e.reason})`);
  }
  await provisioning.approveRotation(job, approver);
  await provisioning.startRotation(job, planner);
  console.log(`rotation job ${job} approved and started`);

  // ---- 3. Re-protect the values under version 2, two per batch
  let after = null;
  let rotated = 0;
  for (;;) {
    const progress = await engine.rotateBatch(LAYOUT, TABLE, "email", v2.key_version, { orgId: org, after, limit: 2 });
    if (progress.failed.length) throw new Error(`not rotated: ${JSON.stringify(progress.failed)}`);
    rotated += progress.rotated;
    if (progress.done) break;
    after = progress.next_after;
  }
  console.log(`${rotated} values rotated to version ${v2.key_version}`);

  // ---- 4. Validate before cut-over: the report so far goes back in with each batch
  let report = null;
  let result;
  after = null;
  for (;;) {
    result = await engine.validateBatch(LAYOUT, TABLE, "email", v2.key_version, { report, orgId: org, after, limit: 2 });
    report = result.report;
    if (report.done) break;
    after = report.next_after;
  }
  for (const c of result.checks) {
    console.log(`check ${c.check_type}: expected ${c.expected}, actual ${c.actual}, ${c.passed ? "passed" : "FAILED"}`);
  }

  // ---- 5. Record the checks, complete validation, cut over
  await provisioning.recordChecks(job, TABLE, result.checks, planner);
  if (!(await provisioning.completeValidation(job, planner))) throw new Error("validation failed; the job does not cut over");
  await provisioning.cutOver(job, "validated rotation", planner);
  console.log("cut over: version 1 is disabled");

  // A rotated value opens under version 2, and is still found by its email.
  const now = await read(db, customers[0]);
  const plaintext = await engine.openField(TABLE, "email", [customers[0]], now);
  const search = await engine.blindIndexQuery(TABLE, "email", "Alice@Example.com", { orgId: org });
  const found = await db.query(
    "SELECT customer_id::text AS id FROM app_service_example.customers_example WHERE org_id = $1 AND email_bi = ANY($2)",
    [org, search],
  );
  console.log(`version ${now.key_version}: ${plaintext.toString()} (found by email: ${found.rows.length === 1 && found.rows[0].id === customers[0]})`);
  // The copy taken under version 1 no longer opens.
  try {
    await engine.openField(TABLE, "email", [customers[0]], before);
    throw new Error("a value under the disabled version opened");
  } catch (e) {
    if (!(e instanceof PqcaError)) throw e;
    console.log(`version 1 value: refused (${e.reason})`);
  }
} finally {
  await db.end();
}

/** The application's own connection, from the same settings as the library's ({prefix}_HOST,
 * _PORT, _USER, _PASSWORD, _CA_FILE), over verified TLS. */
function connect(prefix) {
  const env = (k) => process.env[`${prefix}_${k}`];
  return new pg.Client({
    host: env("HOST"), port: Number(env("PORT")), database: env("DATABASE") ?? "pqca",
    user: env("USER"), password: env("PASSWORD"),
    ssl: { ca: readFileSync(env("CA_FILE")), rejectUnauthorized: true, minVersion: "TLSv1.3" },
  });
}

/** The stored form of a customer's email, as the application reads it from its row. */
async function read(db, customer) {
  const r = await db.query(
    "SELECT org_id::text, key_label, key_version::int AS key_version, email AS ciphertext, email_ds AS signature, email_bi AS blind_index " +
      "FROM app_service_example.customers_example WHERE customer_id = $1",
    [customer],
  );
  return r.rows[0];
}

function configFile() {
  return process.env.PQCA_CONFIG || new URL("config/development.json", import.meta.url);
}

function withDatabase(config, prefix) {
  return { ...config, database: { ...config.database, env_prefix: prefix } };
}

function newId() {
  const b = randomBytes(16);
  b.writeUIntBE(Date.now(), 0, 6);
  b[6] = 0x70 | (b[6] & 0x0f);
  b[8] = 0x80 | (b[8] & 0x3f);
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
