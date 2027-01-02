// The native backend (preview): the same formats with each algorithm's primitives in node:crypto,
// chosen in the configuration; values move between the backends without migration.
//
// What it shows:
//   1. crypto.backend "native", with one exception pinned back to the core (algorithm_backends);
//   2. which backend and provider run each algorithm (backends(), providers());
//   3. a field protected by the native backend opens with a Core that runs everything in the
//      Rust core, and the other way round.
// Keys are made by the Rust core, whichever backend uses them later.
//
// Run: examples/run.sh native-backend (no database needed).
import { Core } from "@pqc-agility/pqc-agility";

const base = { config_version: 1, profile: "development", io: "native" };
// In an application these settings live in its configuration file, with the rest of it.
using native = new Core({
  ...base,
  crypto: { backend: "native", algorithm_backends: { "HMAC-SHA512": "core" } },
});
using core = new Core(base); // the default: every algorithm in the Rust core

// "none": the chosen backend does not serve the algorithm (node:crypto has no KMAC, for example),
// and nothing falls back silently; with crypto.backend "auto" and provider_order
// ["native", "core"], such an algorithm runs in the core instead.
const backends = native.backends();
const providers = native.providers();
const count = (b) => Object.values(backends).filter((x) => x === b).length;
console.log(`native: ${count("native")} algorithms, core: ${count("core")}, not served: ${count("none")}`);
for (const a of ["ML-DSA-65", "ML-KEM-768", "HMAC-SHA512", "KMAC256", "X-WING"]) {
  console.log(`  ${a.padEnd(12)} ${backends[a].padEnd(7)}${providers[a] ?? ""}`);
}

// One key set (Mode A: AES-256-CTR, signed with ML-DSA-65), imported into both Cores.
const binding = { org_id: "0190f1a2-0000-7000-8000-00000000000a", key_label: "patients", key_version: 1 };
const [signingKey, verifyingKey] = core.generateKey("ML-DSA-65");
const [encryptionKey] = core.generateKey("AES-256-CTR");
const keySet = (c) =>
  c.importFieldKeys(
    { binding, status: "active", cipher: "AES-256-CTR", mode: "symmetric", key_b64: encryptionKey.toString("base64") },
    {
      binding,
      status: "active",
      algorithm: "ML-DSA-65",
      secret_b64: signingKey.toString("base64"),
      public_key_b64: verifyingKey.toString("base64"),
    },
  );
const keys = { native: keySet(native), core: keySet(core) };

const row = ["0190f1a2-0000-7000-8000-000000000001"];
const stored = native.protectField(keys.native, "patients", "mrn", row, "MRN-000123");
const opened = core.openField(keys.core, "patients", "mrn", row, stored).toString();
console.log(`protected natively, opened by the core: ${opened}`);
const back = native.openField(keys.native, "patients", "mrn", row, core.protectField(keys.core, "patients", "mrn", row, "MRN-000124")).toString();
console.log(`protected by the core, opened natively: ${back}`);
if (opened !== "MRN-000123" || back !== "MRN-000124") process.exit(1);
