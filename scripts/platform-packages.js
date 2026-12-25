// Builds the per-platform npm packages that carry the Rust core's C library, from the Rust
// release archives named in native.json. Each archive's SHA-256 is checked against native.json
// before anything is unpacked (the same check as pqca-install).
//
//   node scripts/platform-packages.js <archives-dir> <out-dir> [release-platform ...]
//     builds <out-dir>/<suffix>/ for each platform (default: every platform in native.json)
//   node scripts/platform-packages.js --optional-dependencies
//     writes the platform packages into package.json's optionalDependencies, at this version
//     (done in the release workflow just before the main package is published)

import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Installer } from "../src/installer.js";
import { PLATFORMS, packageName } from "../src/platforms.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const main = JSON.parse(await readFile(join(ROOT, "package.json"), "utf8"));
const native = JSON.parse(await readFile(join(ROOT, "native.json"), "utf8"));
const args = process.argv.slice(2);

if (args[0] === "--optional-dependencies") {
  main.optionalDependencies = Object.fromEntries(
    Object.keys(native.sha256).sort().map((p) => [packageName(p), main.version]),
  );
  await writeFile(join(ROOT, "package.json"), `${JSON.stringify(main, null, 2)}\n`);
  console.log(`optionalDependencies: ${Object.keys(main.optionalDependencies).join(", ")}`);
  process.exit(0);
}

const [archives, out, ...only] = args;
if (!archives || !out) {
  console.error("usage: node scripts/platform-packages.js <archives-dir> <out-dir> [platform ...]");
  process.exit(2);
}
const platforms = only.length ? only : Object.keys(native.sha256).sort();
for (const plat of platforms) {
  const p = PLATFORMS[plat];
  if (!p) throw new Error(`unknown platform ${plat}`);
  const dir = join(out, p.suffix);
  const installer = new Installer(native, join(dir, "lib"));
  const folder = `pqc-agility-c-${native.release.slice(1)}-${plat}`;
  const archive = await readFile(join(archives, `${folder}.tar.gz`));
  await installer.install(plat, archive); // checks the SHA-256 first
  const manifest = {
    name: packageName(plat),
    version: main.version,
    description: `The PQC Agility C library (Rust core ${native.release}) for ${plat}, installed by ${main.name}.`,
    license: main.license,
    author: main.author,
    homepage: main.homepage,
    repository: main.repository,
    os: [p.os],
    cpu: [p.cpu],
    ...(p.libc ? { libc: [p.libc] } : {}),
    files: ["lib/", "LICENSE", "README.md"],
    publishConfig: main.publishConfig,
  };
  await writeFile(join(dir, "package.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  await copyFile(join(ROOT, "LICENSE"), join(dir, "LICENSE"));
  await writeFile(
    join(dir, "README.md"),
    `# ${manifest.name}\n\nThe C library of the PQC Agility Rust core, ${native.release}, for ${plat}: ` +
      `\`lib/${p.file}\`, from the archive \`${folder}.tar.gz\` of ` +
      `https://github.com/pqc-agility/pqc-agility-rust/releases/tag/${native.release} ` +
      `(SHA-256 ${native.sha256[plat]}, checked when this package was built).\n\n` +
      `Install [\`${main.name}\`](https://www.npmjs.com/package/${main.name}) instead: npm adds ` +
      `this package on ${plat} machines.\n`,
  );
  console.log(`${manifest.name}@${manifest.version}: lib/${p.file}`);
}
