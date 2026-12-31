# Security Policy

## Supported versions

Fixes, security fixes included, go into the next release; older betas get no fix releases. A security advisory names the affected versions and the version that fixes the problem, and advises upgrading. See [stability and versioning](https://github.com/pqc-agility/spec/blob/main/docs/stability-and-versioning.md).

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue, pull request, or discussion for a suspected
vulnerability. Include the affected function, the commit, the impact, and steps or a minimal test
that reproduces it. Reports are acknowledged as soon as possible, normally within seven days.

Issues in the Rust core or the C ABI belong to
[`pqc-agility-rust`](https://github.com/pqc-agility/pqc-agility-rust/security); a report sent here
is forwarded.

## Scope

In scope: the Node.js package (`src/`, `bin/`): handling of plaintext and key material on the
JavaScript side, the Koffi declarations and call stacks, the installer's download and hash check,
configuration and error handling, and anything that lets a caller bypass a check the C ABI
performs.

Out of scope: test material (fixed test passwords, the development secret store), and deployments
that disable documented safeguards.

## Security practices

* The package loads one native library through Koffi; the declarations are checked against the C
  header in CI.
* Every native call gets an 8 MiB stack with a guard page below it; the library needs far less
  (at most 256 KiB in our tests), and a test keeps the setting in place.
* Strings the library returns are read once and released with `pqca_string_free`, which wipes
  them. Request buffers built by the package are zeroed after each call.
* `pqca-install` unpacks an archive only if its SHA-256 matches `native.json`.
* Dependencies are exact versions with hashes in `package-lock.json`, at least two weeks old when
  added; CI installs them with `npm ci --ignore-scripts`.
* JavaScript cannot wipe strings: opened plaintext is returned as `Buffer`, so keep its lifetime
  short.
