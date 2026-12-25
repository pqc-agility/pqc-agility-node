// The platforms the Rust core is released for, with the npm package that carries each one's
// library. npm installs only the package whose os, cpu and libc match the machine.

import { readdirSync } from "node:fs";
import { PqcaError } from "./errors.js";

/** Release name → npm package suffix, os, cpu, libc, and library file name. */
export const PLATFORMS = {
  "x86_64-linux-gnu": { suffix: "linux-x64-gnu", os: "linux", cpu: "x64", libc: "glibc", file: "libpqc_agility.so" },
  "x86_64-linux-musl": { suffix: "linux-x64-musl", os: "linux", cpu: "x64", libc: "musl", file: "libpqc_agility.so" },
  "aarch64-linux-gnu": { suffix: "linux-arm64-gnu", os: "linux", cpu: "arm64", libc: "glibc", file: "libpqc_agility.so" },
  "aarch64-linux-musl": { suffix: "linux-arm64-musl", os: "linux", cpu: "arm64", libc: "musl", file: "libpqc_agility.so" },
  "x86_64-macos": { suffix: "darwin-x64", os: "darwin", cpu: "x64", libc: null, file: "libpqc_agility.dylib" },
  "aarch64-macos": { suffix: "darwin-arm64", os: "darwin", cpu: "arm64", libc: null, file: "libpqc_agility.dylib" },
  "x86_64-windows": { suffix: "win32-x64", os: "win32", cpu: "x64", libc: null, file: "pqc_agility.dll" },
};

export const MAIN_PACKAGE = "@pqc-agility/pqc-agility";

/** The npm package that carries a platform's library. */
export function packageName(plat) {
  return `${MAIN_PACKAGE}-${PLATFORMS[plat].suffix}`;
}

/** Alpine Linux and others with musl instead of glibc. */
function isMusl() {
  const header = process.report?.getReport?.().header;
  if (header && "glibcVersionRuntime" in header) return false;
  try {
    return readdirSync("/lib").some((f) => f.startsWith("ld-musl-"));
  } catch {
    return false;
  }
}

/** The release name of a platform, such as `x86_64-linux-gnu`; by default, of this one. */
export function platform(os = process.platform, arch = process.arch, musl = null) {
  const a = { x64: "x86_64", arm64: "aarch64" }[arch];
  const o = { linux: (musl ?? isMusl()) ? "linux-musl" : "linux-gnu", darwin: "macos", win32: "windows" }[os];
  const plat = a && o ? `${a}-${o}` : null;
  if (!plat || !(plat in PLATFORMS)) {
    throw new PqcaError("unsupported_platform", `there is no library for ${os} ${arch}; build it and set PQCA_LIBRARY`);
  }
  return plat;
}
