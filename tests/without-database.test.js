// The binding against the C header and the library, without a database.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Core, Engine, PqcaError, version } from "../src/index.js";
import koffi from "koffi";
import { KINDS, PROTOTYPES, STACK_BYTES } from "../src/ffi.js";
import { CORE, RUST, config, uuid7 } from "./helpers.js";

const HEADER = join(RUST, "crates", "pqc-agility-ffi", "include", "pqc_agility.h");

/** Each declaration naming pqca_ as "return name(param types)", in the header's types. */
function declarations(text) {
  text = text.replace(/\/\*[\s\S]*?\*\//g, " ");
  text = text.split("\n").filter((l) => !l.trimStart().startsWith("#")).join("\n");
  text = text.replace(/extern "C" \{|\}/g, " ");
  const out = new Set();
  for (const d of text.split(";")) {
    const m = d.replace(/\s+/g, " ").trim().match(/^(.*?)\b(pqca_[a-z_0-9]+)\s*\((.*)\)$/);
    if (!m) continue;
    const params = m[3].trim() === "void" ? [] : m[3].split(",").map((p) => p.trim().replace(/\s*\b[a-z_]+$/, "").replace(/\s+\*/g, " *"));
    out.add(`${m[1].trim().replace(/\s+\*/g, " *")} ${m[2]}(${params.join(", ")})`);
  }
  return out;
}

/** The package's prototypes in the header's types: the handle typedefs, const char * for the
 * request buffers, char ** for the returned strings, char * for the string to free. */
function ours() {
  const lines = [PROTOTYPES.version, PROTOTYPES.abiMajor, PROTOTYPES.free];
  for (const kind of KINDS) lines.push(PROTOTYPES[kind].open, PROTOTYPES[kind].close, PROTOTYPES[kind].call);
  const text = lines
    .map((l) => {
      const kind = l.match(/pqca_(engine|provisioning|erasure|core)_/)?.[1];
      let s = l.replace(/_Out_ /g, "").replace(/const uint8_t \*/g, "const char *").replace(/void \*\*/g, "char **");
      s = s.replace("pqca_string_free(void *s)", "pqca_string_free(char *s)");
      if (kind) s = s.replace(/uint64_t/g, `pqca_${kind}`);
      return s;
    })
    .join(";\n");
  return declarations(text + ";");
}

test("the declarations match the C header", () => {
  assert.deepEqual(ours(), declarations(readFileSync(HEADER, "utf8")));
});

test("every handle in the header has a class", () => {
  const header = readFileSync(HEADER, "utf8");
  const handles = new Set([...header.matchAll(/typedef uint64_t pqca_([a-z_]+);/g)].map((m) => m[1]));
  assert.deepEqual(handles, new Set(KINDS));
});

test("every method names an operation the library lists for its handle", () => {
  const lists = readFileSync(join(RUST, "crates", "pqc-agility-ffi", "src", "lib.rs"), "utf8");
  const src = readFileSync(fileURLToPath(new URL("../src/index.js", import.meta.url)), "utf8");
  for (const kind of KINDS) {
    const block = lists.match(new RegExp(`pub const ${kind.toUpperCase()}: &\\[&str\\] = &\\[([\\s\\S]*?)\\];`));
    assert.ok(block, kind);
    const listed = new Set([...block[1].matchAll(/"([a-z_]+)"/g)].map((m) => m[1]));
    const cls = { engine: "Engine", provisioning: "Provisioning", erasure: "Erasure", core: "Core" }[kind];
    const start = src.indexOf(`export class ${cls} extends Handle`);
    const end = src.indexOf("export class", start + 10);
    const body = src.slice(start, end === -1 ? undefined : end);
    const used = new Set([...body.matchAll(/this\.call(?:Sync)?\("([a-z_]+)"/g)].map((m) => m[1]));
    assert.ok(used.size > 0, cls);
    assert.deepEqual([...used].filter((op) => !listed.has(op)), [], cls);
  }
});

test("version", () => {
  assert.match(version(), /^\d+\.\d+\.\d+/);
});

test("unknown operation names are echoed only when they look like names", () => {
  using core = new Core({ config_version: 1, profile: "development" });
  assert.throws(() => core.callSync("not_an_operation", {}), (e) => e.reason === "unsupported" && e.message.includes("not_an_operation"));
  for (const op of ["00112233445566778899aabbccddeeff", "PQCA-CANARY-1", "a".repeat(41)]) {
    assert.throws(
      () => core.callSync(op, {}),
      (e) => e instanceof PqcaError && e.reason === "unsupported" && !e.message.includes(op),
    );
  }
});

test("text the library would read differently is refused before the call", async () => {
  using core = new Core({ config_version: 1, profile: "development" });
  // A NUL would end the C string early: the operation list refuses the name, and cstr the text.
  assert.throws(() => core.callSync("random_bytes\0x", { length: 4 }), (e) => e.reason === "unsupported");
  const { cstr } = await import("../src/ffi.js");
  assert.throws(() => cstr("random_bytes\0x"), (e) => e instanceof PqcaError && e.reason === "invalid_request");
  // JSON has no NaN or Infinity; JSON.stringify would write null and change the request.
  for (const n of [Infinity, -Infinity, NaN]) {
    assert.throws(() => core.randomBytes(n), (e) => e instanceof PqcaError && e.reason === "invalid_request" && e.message.includes("NaN or infinite"));
  }
  assert.equal(core.randomBytes(4).length, 4);
  // Text inside a request is escaped, so a NUL there reaches the library intact.
  const data = new TextEncoder().encode("a\0b");
  assert.equal(core.digest("SHA-256", data).length, 32);
});

test("configuration errors", async () => {
  await assert.rejects(Engine.open({ service_name: "x" }), (e) => e.reason === "invalid_config");
  const production = { ...config("PQCA_UNSET", { service_name: "x" }), profile: "production" };
  await assert.rejects(Engine.open(production), (e) => e.detail.includes("development"));
});

test("the spec's invalid deployment examples are refused", async () => {
  const dir = join(RUST, "spec", "interfaces", "examples", "deployment", "invalid");
  const files = readdirSync(dir).filter((f) => f.endsWith(".json")).sort();
  assert.ok(files.length >= 4);
  for (const f of files) {
    await assert.rejects(Engine.open(JSON.parse(readFileSync(join(dir, f), "utf8"))), (e) => e.reason === "invalid_config", f);
  }
});

test("the core refuses the engine form", () => {
  assert.throws(() => new Core({ ...CORE, io: "rust" }), (e) => e.detail.includes("engine form"));
});

test("uuid7 helper", () => {
  assert.match(uuid7(), /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
});

test("native calls get large stacks (the library needs more than Koffi's async default)", () => {
  const c = koffi.config();
  assert.equal(STACK_BYTES, 8 * 1024 * 1024);
  assert.equal(c.sync_stack_size, STACK_BYTES);
  assert.equal(c.async_stack_size, STACK_BYTES);
});
