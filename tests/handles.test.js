// Handle lifetimes: use after close, double close, closing while calls run, foreign numbers.
import assert from "node:assert/strict";
import { test } from "node:test";
import koffi from "koffi";
import { Core, Engine, PqcaError } from "../src/index.js";
import { lib, cstr, take } from "../src/ffi.js";
import { CORE, fieldKeys, uuid7 } from "./helpers.js";

test("use after close and double close", () => {
  const core = new Core(CORE);
  core.close();
  core.close();
  assert.throws(() => core.randomBytes(8), (e) => e instanceof PqcaError && e.reason === "closed");
});

test("using closes at the end of the block", () => {
  let kept;
  {
    using core = new Core(CORE);
    kept = core;
    assert.equal(core.randomBytes(4).length, 4);
  }
  assert.throws(() => kept.randomBytes(4), (e) => e.reason === "closed");
});

test("wrong kind and invented handle numbers are refused by the library", () => {
  const core = new Core(CORE);
  const opsResp = [null];
  const err = [null];
  // The core's number used as an engine handle, and a number never handed out.
  for (const [kind, handle, reason] of [["engine", 1, null], ["core", 987654321, "closed"]]) {
    const code = lib[kind].call(handle, cstr("operations"), cstr("{}"), opsResp, err);
    assert.notEqual(code, 0);
    take(opsResp[0]);
    const e = JSON.parse(take(err[0]));
    if (reason) assert.equal(e.reason, reason);
    else assert.ok(["invalid_handle", "closed"].includes(e.reason), e.reason);
  }
  core.close();
});

test("freeing a null or foreign pointer is ignored", () => {
  lib.free(null);
  const foreign = koffi.alloc("uint8_t", 16);
  lib.free(foreign); // not returned by the library: ignored, never passed to free()
  koffi.free(foreign);
});

test("closing while calls run: running calls finish, later calls fail with closed", async () => {
  const core = new Core(CORE);
  const keys = core.importFieldKeys(...fieldKeys());
  const row = [uuid7()];
  const v = core.protectField(keys, "t", "c", row, "x");
  // Async calls on the core handle (through the generic call) run on worker threads.
  const running = Array.from({ length: 16 }, () => core.call("open_field", { keys_id: keys, table: "t", column: "c", record_pk: row, row_version: null, value: v }));
  core.close();
  const results = await Promise.allSettled(running);
  for (const r of results) {
    if (r.status === "rejected") assert.equal(r.reason.reason, "closed");
    else assert.equal(Buffer.from(r.value.plaintext_b64, "base64").toString(), "x");
  }
  await assert.rejects(core.call("operations", {}), (e) => e.reason === "closed");
});

test("an engine that is never opened is closed", async () => {
  const e = new Engine();
  await assert.rejects(e.call("protect_field", {}), (x) => x.reason === "closed");
});
