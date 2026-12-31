import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import pg from "pg";
import { Actor, Engine, Provisioning } from "@pqc-agility/pqc-agility";

const config = JSON.parse(await readFile("pqca.json", "utf8"));
const as = (prefix) => ({ ...config, database: { ...config.database, env_prefix: prefix } });
const org = randomUUID(); // the tenant
const actor = new Actor(randomUUID(), randomUUID(), "CHG-1001");

// ---- Once, by the people who manage keys: a policy profile, a key, and the column's policy.
{
  await using policy = await Provisioning.open(as("PQCA_POL"));
  await policy.assignProfile("NIST_FIPS", "2026-01-01", actor, { orgId: org });
  await using keys = await Provisioning.open(as("PQCA_PROV"));
  await keys.addKeyVersion("customer-pii", actor, {
    orgId: org, dsAlgorithm: "HMAC-SHA512", blindIndexAlgorithm: "HMAC-SHA512",
  });
  await keys.upsertFieldPolicy(actor, {
    service_name: "customer-service", table_name: "customers", column_name: "phone",
    classification: "sensitive_searchable", key_label: "customer-pii",
    blind_index_mode: "standalone", normalization_rule: "exact",
  });
}

// ---- The application.
await using engine = await Engine.open(config);
const db = new pg.Client({
  host: process.env.PQCA_DB_HOST, port: process.env.PQCA_DB_PORT,
  database: process.env.PQCA_DB_DATABASE,
  user: process.env.PQCA_DB_USER, password: process.env.PQCA_DB_PASSWORD,
  ssl: { ca: await readFile(process.env.PQCA_DB_CA_FILE) },
});
await db.connect();

// Phone numbers: search compares exactly, so bring every number to one form first (E.164).
const e164 = (phone) => phone.replace(/[\s().-]/g, "");

// Protect, then write the stored form into the row's columns.
const id = randomUUID();
const stored = await engine.protectField("customers", "phone", [id], e164("+91 98765 43210"),
  { orgId: org, rowVersion: 1 });
await db.query(
  `INSERT INTO app.customers (customer_id, org_id, phone, phone_ds, phone_bi, key_label, key_version, row_version)
   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
  [id, org, stored.ciphertext, stored.signature, stored.blind_index, stored.key_label, stored.key_version, 1]);

// Find the row by phone number, written another way.
const search = await engine.blindIndexQuery("customers", "phone", e164("+91 9876 543 210"), { orgId: org });
const { rows } = await db.query(
  `SELECT customer_id, row_version, org_id, key_label, key_version,
          phone AS ciphertext, phone_ds AS signature, phone_bi AS blind_index
   FROM app.customers WHERE org_id = $1 AND phone_bi = ANY($2)`, [org, search]);

// Open: the stored form holds only its own properties; the row's key and version go alongside.
const { customer_id, row_version, ...value } = rows[0];
const phone = await engine.openField("customers", "phone", [customer_id], value, { rowVersion: row_version });
console.log(`customer ${customer_id}: ${phone}`);
await db.end();
