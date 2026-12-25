// The platform packages: one per release platform, named and constrained so that npm installs
// exactly the one matching the machine, and found by the loader.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { MAIN_PACKAGE, PLATFORMS, packageName, platform } from "../src/platforms.js";

const native = JSON.parse(readFileSync(new URL("../native.json", import.meta.url), "utf8"));

test("every platform in native.json has a package, and every package a platform", () => {
  assert.deepEqual(Object.keys(PLATFORMS).sort(), Object.keys(native.sha256).sort());
  const names = Object.keys(PLATFORMS).map(packageName);
  assert.equal(new Set(names).size, names.length);
  for (const name of names) assert.match(name, new RegExp(`^${MAIN_PACKAGE}-[a-z0-9]+-[a-z0-9]+(-(gnu|musl))?$`));
});

test("the npm constraints of each package select one platform", () => {
  const keys = Object.values(PLATFORMS).map((p) => `${p.os}/${p.cpu}/${p.libc}`);
  assert.equal(new Set(keys).size, keys.length);
  for (const [plat, p] of Object.entries(PLATFORMS)) {
    assert.equal(platform(p.os, p.cpu, p.libc === "musl"), plat);
    assert.equal(p.libc !== null, p.os === "linux");
  }
});

test("the platform package names match the release names", () => {
  assert.equal(packageName("x86_64-linux-gnu"), "@pqc-agility/pqc-agility-linux-x64-gnu");
  assert.equal(packageName("aarch64-linux-musl"), "@pqc-agility/pqc-agility-linux-arm64-musl");
  assert.equal(packageName("aarch64-macos"), "@pqc-agility/pqc-agility-darwin-arm64");
  assert.equal(packageName("x86_64-windows"), "@pqc-agility/pqc-agility-win32-x64");
});
