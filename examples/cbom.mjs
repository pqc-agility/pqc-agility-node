// The live CBOM: a CycloneDX 1.6 export of the keys and algorithms the library manages, for your
// inventory. It never contains key material or secret-store references.
//
// Run: examples/run.sh cbom (see the README).
import { randomBytes } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Actor, Provisioning } from "@pqc-agility/pqc-agility";

const config = JSON.parse(await readFile(configFile(), "utf8"));
const org = newId();
const actor = new Actor(newId(), newId(), "CHG-1006");

// ---- Two purposes: a shared key for search and a public-key envelope for intake.
{
  await using admin = await Provisioning.open(withDatabase(config, "PQCA_POL"));
  await admin.assignProfile("NIST_FIPS", "2026-01-01", actor, { orgId: org });
}
await using provisioning = await Provisioning.open(withDatabase(config, "PQCA_PROV"));
await provisioning.addKeyVersion("inventory-pii", actor, { orgId: org, dsAlgorithm: "HMAC-SHA512", blindIndexAlgorithm: "HMAC-SHA512" });
await provisioning.addKeyVersion("inventory-intake", actor, {
  orgId: org, kemAlgorithm: "X25519MLKEM768", dsAlgorithm: "ML-DSA-65", blindIndexAlgorithm: "HMAC-SHA512",
});

// ---- Export: CycloneDX 1.6.
const cbom = await provisioning.exportCbom();
const text = JSON.stringify(cbom);
console.log(`${cbom.bomFormat} ${cbom.specVersion}, ${text.length} bytes`);
// The algorithms in the export (this database may hold keys from other examples too).
const algorithms = [...new Set((cbom.components ?? [])
  .filter((c) => c.cryptoProperties?.assetType === "algorithm")
  .map((c) => c.name))].sort();
console.log(`algorithms: ${algorithms.join(", ")}`);
await writeFile(join(tmpdir(), "live-cbom.json"), text);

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
