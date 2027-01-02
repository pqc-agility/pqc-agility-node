// The backend settings against the spec's shared vectors (backend-map-v1): the same map, and the
// same refusals with the same reason and message, as the Rust crate. No FFI library is needed.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseBackends, resolveBackends } from "../src/native/backends.js";
import { REGISTRY } from "../src/native/registry.js";

const RUST = process.env.PQCA_RUST_DIR || join(dirname(fileURLToPath(import.meta.url)), "..", "rust");
const DOC = JSON.parse(readFileSync(join(RUST, "spec", "conformance", "vectors", "backend-map-v1.json"), "utf8"));

test("the vectors' registry is this package's", () => {
  assert.deepEqual(DOC.registry, [...REGISTRY.keys()]);
});

for (const c of DOC.cases) {
  test(`backend-map-v1: ${c.name}`, () => {
    const env = c.env === null ? {} : { PQCA_CRYPTO_BACKEND: c.env };
    const native = new Set(c.native_serves);
    const served = {
      core: (a) => c.core_serves === "all" || c.core_serves.includes(a),
      nativeGap: (a) => (native.has(a) ? null : "missing"),
      nativeValidated: c.native_validated,
    };
    const run = () => resolveBackends(parseBackends({ crypto: c.crypto }, env), served);
    if (c.refused) {
      assert.throws(run, (e) => {
        assert.equal(e.reason, c.refused.reason);
        assert.ok(e.message.startsWith(c.refused.message), e.message);
        const rest = e.message.slice(c.refused.message.length);
        assert.ok(rest === "" || (c.refused.detail_may_follow && rest.startsWith(": ")), e.message);
        return true;
      });
    } else {
      const map = run();
      for (const a of DOC.registry) {
        const want = c.expected.native.includes(a) ? "native" : c.expected.none.includes(a) ? "none" : "core";
        assert.equal(map.get(a), want, a);
      }
    }
  });
}
