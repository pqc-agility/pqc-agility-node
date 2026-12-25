#!/usr/bin/env node
// Downloads the native library for this platform, checks its SHA-256 against the value in this
// package, and places it in the package's lib/native folder.
//
//     npx pqca-install                  download and install
//     npx pqca-install --from <file>    install an archive downloaded another way
//     npx pqca-install --url            print the address and SHA-256, and do nothing
import { readFile, stat } from "node:fs/promises";
import { Installer, platform } from "../src/installer.js";

const args = process.argv.slice(2);
try {
  const installer = await Installer.ofPackage();
  const plat = platform();
  let archive;
  if (args.length === 1 && args[0] === "--url") {
    console.log(installer.url(plat));
    console.log(installer.sha256(plat));
    process.exit(0);
  } else if (args.length === 0) {
    console.log(`pqca-install: downloading ${installer.url(plat)}`);
    archive = await installer.download(plat);
  } else if (args.length === 2 && args[0] === "--from" && (await stat(args[1]).catch(() => null))?.isFile()) {
    archive = await readFile(args[1]);
  } else {
    console.error("usage: pqca-install [--from <file> | --url]");
    process.exit(2);
  }
  const path = await installer.install(plat, archive);
  console.log(`pqca-install: SHA-256 checked, installed ${path}`);
} catch (e) {
  console.error(`pqca-install: ${e.reason ?? "error"}: ${e.detail ?? e.message}`);
  process.exit(1);
}
