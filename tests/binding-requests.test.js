// The adapter's own refusals (interface contracts, Section 4.6), case by case from the spec's
// binding-requests-v1 suite: every case is mapped to JavaScript values here, or named as one
// JavaScript cannot express.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { Core, PqcaError, version } from "../src/index.js";
import { cstr } from "../src/ffi.js";
import { RUST } from "./helpers.js";

const SUITE = JSON.parse(readFileSync(join(RUST, "spec", "conformance", "bindings", "binding-requests-v1.json"), "utf8"));
const CONFIG = { config_version: 1, profile: "development" };

function nested(levels) {
  let v = [];
  for (let i = 1; i < levels; i++) v = [v];
  return v;
}

/** Each case as a call on an open core handle (or a function of its own for the handle case). */
const CASES = {
  closed_handle: () => {
    const core = new Core(CONFIG);
    core.close();
    return core.callSync("random_bytes", { length: 4 });
  },
  unknown_operation: (core) => core.callSync("not_an_operation", {}),
  unknown_operation_not_name_like: (core) => core.callSync("PQCA-CANARY-1", {}),
  operation_with_nul: (core) => core.callSync("random_bytes\0x", { length: 4 }),
  number_nan: (core) => core.callSync("random_bytes", { length: NaN }),
  number_positive_infinity: (core) => core.callSync("random_bytes", { length: Infinity }),
  number_negative_infinity: (core) => core.callSync("random_bytes", { length: -Infinity }),
  number_beyond_double: (core) => core.callSync("random_bytes", { length: 10n ** 400n }),
  text_not_unicode: (core) => core.callSync("digest", { algorithm: "\ud800", data_b64: "" }),
  type_without_json_form: (core) => core.callSync("random_bytes", { length: new Map([["a", 1]]) }),
  nested_128: (core) => core.callSync("random_bytes", { length: 4, x: nested(127) }),
  nested_127: (core) => core.callSync("random_bytes", { length: 4, x: nested(126) }),
  nul_in_c_string: () => cstr("random_bytes\0x"),
  nul_inside_request_text: (core) => core.digest("SHA-256", new TextEncoder().encode("a\0b")),
};
/** Cases JavaScript cannot build: object keys are always text. */
const NOT_EXPRESSIBLE = new Set(["key_not_text"]);

const BOUNDARY_MESSAGES = new Set(Object.values(SUITE.messages).filter((m) => !m.includes("<")));

test("binding-requests-v1: every case is mapped or named", () => {
  for (const c of SUITE.cases) assert.ok(c.id in CASES || NOT_EXPRESSIBLE.has(c.id), `case ${c.id}`);
});

for (const c of SUITE.cases.filter((c) => c.id in CASES)) {
  test(`binding-requests-v1: ${c.id}`, () => {
    using core = new Core(CONFIG);
    const run = () => CASES[c.id](core);
    if (c.boundary === false) {
      try {
        const r = run();
        if (c.id === "nul_inside_request_text") assert.equal(r.length, 32);
      } catch (e) {
        assert.ok(e instanceof PqcaError, String(e));
        assert.ok(!BOUNDARY_MESSAGES.has(e.detail ?? e.message), `answered by the adapter: ${e.message}`);
      }
      return;
    }
    const expected = c.message.replace("<version>", version());
    assert.throws(run, (e) => {
      assert.ok(e instanceof PqcaError, String(e));
      assert.equal(e.reason, c.reason);
      assert.equal(e.detail ?? e.message.replace(/^[a-z_]+: /, ""), expected);
      return true;
    });
  });
}
