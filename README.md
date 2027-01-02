# PQC Agility for Node.js

Post-quantum cryptographic agility for application data in Node.js: protect database fields,
log fields, files, and messages between organizations with algorithms chosen by policy, not by
code, so a deployment moves between algorithms without rewriting the application or its data.

This package implements the [PQC Agility specification](https://github.com/pqc-agility/spec)
(Blueprint v8.2). Its cryptography and I/O come from the Rust core,
[`pqc-agility-rust`](https://github.com/pqc-agility/pqc-agility-rust), through its C ABI, called
with [Koffi](https://koffi.dev/) (no compiler needed).

**Status:** beta, on [npm](https://www.npmjs.com/package/@pqc-agility/pqc-agility) as `0.2.0-beta.1`: good for evaluation and prototypes, not for production data yet. Node.js 24 and 26.

## Handles

| Handle | Use | Calls |
| :--- | :--- | :--- |
| `Engine` | Runtime role of one service: fields, blind-index queries, Mode C subject fields, wire envelopes, rotation batches | `await Engine.open(config)`; every call returns a Promise |
| `Provisioning` | Key versions, field and wire-channel policies, counterparties, profiles, policy evaluation and transition actions, audit chain and signed checkpoints, rotation jobs, the live CBOM | `await Provisioning.open(config)`; Promises |
| `Erasure` | Retention rules, legal holds, erasure requests, and the scheduled job (the erasure operator's database user) | `await Erasure.open(config)`; Promises |
| `Core` | The sans-I/O core: the application resolves keys itself and passes them in; fields, blind indexes, log fields, Mode C, wire envelopes, files; and single primitives (ML-KEM, ML-DSA, hybrids) | `new Core(config)`; calls return directly, files are streamed |

Every handle takes a deployment configuration
([schema](https://github.com/pqc-agility/spec/blob/main/interfaces/schemas/deployment-config-v1.schema.json),
[examples](https://github.com/pqc-agility/spec/tree/main/interfaces/examples/deployment)). Secrets
(database passwords, tokens) come from the environment, never from the configuration. Failures
throw `PqcaError` with a `reason` code and no secrets.

```js
import { Engine } from "@pqc-agility/pqc-agility";

await using engine = await Engine.open(config);
const stored = await engine.protectField("customers", "email", [rowId], "alice@example.com", { orgId });
const plaintext = await engine.openField("customers", "email", [rowId], stored);
```

**The event loop is never blocked.** `Engine`, `Provisioning` and `Erasure` reach databases and
secrets stores, so each call runs on a worker thread of Koffi's pool and resolves when it ends.
`Core` only computes (microseconds to a few milliseconds), so its calls return directly. At most
128 native calls are queued at once; further calls wait in JavaScript.

**Handles** can be used by many calls at once. Close them with `close()`, `using` or
`await using`; a handle that is never closed is closed when it is garbage-collected. Closing one
while calls run is safe: those calls finish, later ones fail with reason `closed`.

**Plaintext** comes back as `Buffer`. JavaScript cannot wipe strings, so keep plaintext lifetimes
short; the request buffers this package builds are zeroed after each call, and the library wipes
its own copies.

## The native library

The cryptography is done by the Rust core's C library, which comes with the package: `npm install`
adds the package for this platform (for example `@pqc-agility/pqc-agility-linux-x64-gnu`), and
npm installs only the one that matches the machine. Each was built in the release workflow from
the Rust core's release archive named in `native.json`, after checking the archive's SHA-256
against the value there, and is published with provenance like this package. No install scripts
run.

Where optional dependencies are left out (`--omit=optional`), or npm cannot reach the platform
package, `npx pqca-install` downloads the archive from the Rust core's GitHub release instead,
checks its SHA-256 against `native.json`, and places the library in the package's `lib/native`
folder; an archive with another hash is never unpacked. Without network access, download the
archive another way and run `npx pqca-install --from <file>`; `npx pqca-install --url` prints the
address and the expected SHA-256. `PQCA_LIBRARY` points the package at a library somewhere else
(for example one you built). The package looks in that order: `PQCA_LIBRARY`, `lib/native`, the
platform package.

Platforms: Linux (glibc and musl) on x86-64 and ARM64, macOS on x86-64 and ARM64, Windows on
x86-64. The package needs a library with C ABI 2 and refuses another when it loads; a method whose
operation the loaded library lacks fails with reason `unsupported`.

**Native call stacks.** Koffi runs each native call on a stack it allocates. The library needed
between 128 and 256 KiB in our tests, more than Koffi's default of 128 KiB for asynchronous
calls, so this package sets 8 MiB for every call (reserved memory; only what a call touches is
used). Koffi accepts this setting only before its first call: import `@pqc-agility/pqc-agility` before any
other package uses Koffi, or the import fails with a message saying so.

## Native backend (preview)

From 0.2.0-beta.2. By default the Rust core does all the cryptography. A `Core` can instead run
algorithms with Node.js's own `node:crypto` (OpenSSL), chosen per algorithm with the settings in
the `crypto` section of the configuration. (Two other uses of "native" are unrelated: the
native library is the Rust core this package loads, and `io: "native"` in a configuration means
that the core makes no network or database calls of its own.)

| Setting | Values | Default |
|---|---|---|
| `crypto.backend` | `core`, `native`, `auto` | `core` |
| `crypto.provider_order` (for `auto`) | `["core", "native"]` in the order to try | `["core", "native"]` |
| `crypto.algorithm_backends` | an algorithm → `core` or `native` | none |

The settings belong in the application's own configuration file. `algorithm_backends` lists
exceptions only: an algorithm not named follows `crypto.backend`. The environment variable
`PQCA_CRYPTO_BACKEND` overrides `crypto.backend`. To go back to the core, set `crypto.backend` to
`core` (or remove it); nothing else changes, and values written by either backend are read by
the other. The settings are checked, and refused, with the same rules and messages as in the
Rust crate and the other packages (the spec's `backend-map-v1` vectors, run in this package's
tests).

A `Core` with the native backend: keys come from the core (here a default `Core`), in the stored
forms of the [key records](https://github.com/pqc-agility/spec/blob/main/docs/pqc_cryptographic_agility_architecture_blueprint_v8_2.md);
what `protectField` returns is a plain object (`binding`, `ciphertext_b64`, `signature_b64`,
...) that the application stores as JSON or in separate columns, and either `Core` opens it.

```js
import { Core } from "@pqc-agility/pqc-agility";

const base = { config_version: 1, profile: "development", io: "native" }; // the smallest Core configuration
using native = new Core({ ...base, crypto: { backend: "native" } });
using core = new Core(base);
const orgId = "0190f1a2-0000-7000-8000-00000000000a"; // your organization's id
const rowId = "0190f1a2-0000-7000-8000-000000000001"; // the row's primary key

const [encKey] = core.generateKey("AES-256-CTR");
const [signKey, verifyKey] = core.generateKey("ML-DSA-65");
const binding = { org_id: orgId, key_label: "patients", key_version: 1 };
const keySet = (c) =>
  c.importFieldKeys(
    { binding, status: "active", cipher: "AES-256-CTR", mode: "symmetric", key_b64: encKey.toString("base64") },
    { binding, status: "active", algorithm: "ML-DSA-65", secret_b64: signKey.toString("base64"), public_key_b64: verifyKey.toString("base64") },
  );
const nativeKeys = keySet(native);
const coreKeys = keySet(core);

const stored = native.protectField(nativeKeys, "patients", "mrn", [rowId], "MRN-000123"); // the key set comes first
const plaintext = core.openField(coreKeys, "patients", "mrn", [rowId], stored); // a Buffer
console.log(native.backends()["ML-DSA-65"], native.providers()["ML-DSA-65"]); // native node:crypto (OpenSSL 3.5.5)
```

The full program is [`examples/native-backend.mjs`](https://github.com/pqc-agility/pqc-agility-node/blob/main/examples/native-backend.mjs) (not in the npm
package; no database needed).

- The formats, rules and checks are the same: the native backend passes the same test vectors
  as the core, byte for byte, values cross-check both ways, and malformed or tampered input is
  refused by both with the same reason and message.
- Only the cryptographic primitives of data operations move. Provisioning, chains, erasure,
  checkpoints, the key change check and identifiers stay in the core, and `Engine` runs all of its
  cryptography in the core (it refuses native settings). Keys are made by the Rust core
  (`generateKey` on any `Core`, whatever its backend settings); the native backend imports them
  in the core's stored forms only.
- At startup a probe checks each algorithm in `node:crypto` once (about 0.3 s, only when an
  algorithm can end up native; `auto` with the default order `["core", "native"]` needs none and
  runs everything the core serves in the core). When the native backend serves anything, one line
  on standard error, once per process, says how many algorithms run natively and how many are
  not served. `backends()` returns the map (algorithm → `core`, `native`, or `none` where the
  chosen backend does not serve it), and `providers()` the provider running each algorithm that
  is served (for example `aws-lc-rs`, or `node:crypto (OpenSSL 3.5.5)`; algorithms mapped to
  `none` are left out); both are on `Core` and `Engine`. Check `backends()` at startup: an
  algorithm mapped to `none` is refused only when it is used, with `provider_unavailable`. Node.js 24 or later with OpenSSL 3.5 or later provides
  ML-KEM, ML-DSA and SLH-DSA.
- `node:crypto` has no KMAC: under `native`, KMAC256 maps to `none` (nothing falls back
  silently); under `auto` with `["native", "core"]` it runs in the core. XCHACHA20, X-Wing, HQC,
  RSA-4096 and AES-256-KW are not served natively yet.
- Fail closed: a pin its backend cannot serve (to `native` where this Node.js lacks the
  algorithm, or to `core` where the core does not serve it), an unknown algorithm, or native
  with `crypto.require_validated_module` refuses to start and names what is missing.
- `native` does not select a cryptographic module: where a particular module is required, use
  the core with `crypto.core_providers` and `crypto.require_validated_module`.
- Key memory: releasing a key set zeroes the key bytes held in JavaScript, but private keys held
  by `node:crypto` live in OpenSSL until the garbage collector frees them, and copies made by
  the JavaScript engine cannot be reached. With the core, keys stay in the core's memory and are
  zeroed on release.
- Speed: `node scripts/bench-native.mjs` compares the two on your machine. In our runs the core
  was faster for most operations (native between 0.25 and 0.97 of the core's rate); the
  X25519MLKEM768 hybrid was about even.

## Examples

Complete programs in [`examples/`](examples/), run in CI against PostgreSQL 19 over TLS:
`fields` (setup, protect, search, open), `envelope` (the public-key envelope), `erasure`
(retention rules, a legal hold, and the scheduled job), `rotation` (a rotation job with a second
person's approval, checks, and cut-over), `messages` (two organizations), `cbom` (the live CBOM),
`files`, `core` and `native-backend` (no database). Each part connects as its own database user. To run them on
your computer, with Docker or nerdctl and the native library built (see below):

```sh
npm ci --ignore-scripts
PQCA_LIBRARY=rust/target/debug/libpqc_agility.so examples/run.sh            # every example
RUNTIME=nerdctl PQCA_LIBRARY=... examples/run.sh messages
```

## Building and testing

```bash
git clone --recurse-submodules https://github.com/pqc-agility/pqc-agility-node.git
cd pqc-agility-node
cargo build --locked --manifest-path rust/Cargo.toml -p pqc-agility-ffi
npm ci --ignore-scripts
PQCA_LIBRARY="$PWD/rust/target/debug/libpqc_agility.so" npm test
npm run check-types
```

Dependencies are exact versions with hashes in `package-lock.json`, each at least two weeks old
when added; no install scripts run. The only runtime dependency is Koffi. The `rust` submodule
pins the Rust core (which pins the specification). Tests that need PostgreSQL skip unless
`PQCA_TEST_PG_HOST` and `PQCA_TEST_PG_PORT` are set; CI runs them (see
`.github/workflows/ci.yml`).

**In web applications.** `integration/` runs Express and Fastify with several `cluster` worker
processes, signing with `Core` on the event loop and in worker threads, and protecting a field
with `Engine` on every request (`integration/run.sh`, in CI). Open the handles once per process
(each cluster worker is its own process); `Core` calls return directly, and `Engine` calls run on
Node's worker pool, so they do not block the event loop.

**Conformance.** This package is the Node.js adapter for the C ABI ([interface contracts, Section 4.6](https://github.com/pqc-agility/spec/blob/main/interfaces/contracts.md#46-inbound-port-the-c-abi)), in three layers: loader, boundary and facades. Its tests run the spec's [`binding-requests-v1`](https://github.com/pqc-agility/spec/blob/main/conformance/bindings/binding-requests-v1.json) from the `rust` submodule, so it refuses the same requests, with the same reasons and messages, as every other language package.

## Security

See [SECURITY.md](SECURITY.md). Vulnerabilities in the Rust core are reported to
[`pqc-agility-rust`](https://github.com/pqc-agility/pqc-agility-rust/security).

## License

Apache-2.0.

Built by a person with AI: see [who is behind it](https://pqcagility.dev/about/#who-is-behind-it).
