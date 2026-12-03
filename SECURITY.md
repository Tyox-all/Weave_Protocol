# Security Policy

## Reporting a vulnerability

If you discover a security vulnerability in any Weave Protocol package, **please do not open a public GitHub issue**.

Instead, email:

📧 **TYox-all@tutamail.com**

Please include:
- Which package is affected and at what version
- A description of the vulnerability and its potential impact
- Steps to reproduce (or a proof-of-concept if you have one)
- Whether you've shared this with anyone else
- Whether you'd like credit if a CVE is published

We aim to acknowledge receipt within **48 hours** and provide an initial assessment within **7 days**. Critical vulnerabilities affecting published packages will be patched and released within **30 days** under coordinated disclosure.

## Supported versions

Only the latest minor version of each package receives security updates. As of December 2026:

| Package | Supported version |
|---------|-------------------|
| `@weave_protocol/adversary` | 0.4.x |
| `@weave_protocol/agentsecbench` | 0.3.x |
| `@weave_protocol/api` | 1.6.x |
| `@weave_protocol/browser` | 0.3.x |
| `@weave_protocol/cli` | 0.2.x |
| `@weave_protocol/domere` | 1.7.x |
| `@weave_protocol/full` | 0.5.x |
| `@weave_protocol/hord` | 0.3.x |
| `@weave_protocol/hundredmen` | 1.4.x |
| `@weave_protocol/langchain` | 1.1.x |
| `@weave_protocol/mund` | 0.7.x |
| `@weave_protocol/tollere` | 0.2.x |
| `@weave_protocol/ward` | 0.3.x |
| `@weave_protocol/witan` | 1.2.x |
| `@weave_protocol/yoxallismus` | 0.2.0-beta (experimental: see [its SECURITY.md](yoxallismus/SECURITY.md)) |
| `@weave_protocol/adapter-antigravity` | 0.5.x |
| `@weave_protocol/adapter-claudecode` | 0.5.x |
| `@weave_protocol/adapter-codebuddy` | 0.1.x |
| `@weave_protocol/adapter-codex` | 0.3.x |
| `@weave_protocol/adapter-cursor` | 0.3.x |
| `@weave_protocol/adapter-geminicli` | 0.3.x |
| `@weave_protocol/adapter-msaf` | 0.4.x |
| `@weave_protocol/adapter-opencode` | 0.3.x |
| `@weave_protocol/adapter-qoder` | 0.1.x |
| `@weave_protocol/adapter-qwencode` | 0.1.x |
| `@weave_protocol/adapter-trae` | 0.1.x |
| `weave-protocol-llamaindex (PyPI)` | 0.1.x |

## Scope

Vulnerabilities in scope:

- Bypasses of any security control (e.g., scanner evasion in Mund, integrity bypass in Hord, gate bypass in Hundredmen)
- A tool call that WARD.md denies but Ward or an adapter lets through, including an adapter that fails open in a harness it supports
- Forging, altering or removing Ward's signed policies, decision receipts or receipt checkpoints without detection
- Cryptographic weaknesses in Yoxallismus or Hord (key exchange, encryption, key derivation)
- Supply chain attack vectors that Tollere fails to detect
- Privilege escalation in any package
- Sensitive data exposure (logs, error messages, stack traces)
- Authentication or authorization issues in the API package

Out of scope:

- Issues in dependencies (please report upstream and notify us so we can pin)
- Theoretical attacks without a working proof-of-concept
- Issues requiring physical access to the developer's machine
- Self-XSS that requires the user to paste attacker-controlled content into their own browser console

## Security architecture

For background on the defense-in-depth model and how the packages interact, see the [Security Model section in README.md](./README.md#-security-model).

## Dependency security

Tollere itself is the canonical answer for "is this package safe to install?" For the Weave Protocol monorepo's own dependencies:

- All published packages use **npm provenance** (Sigstore / OIDC)
- The publish pipeline runs through GitHub Actions trusted publishing — **no long-lived npm tokens**
- Dependency updates from Dependabot: patch and minor updates merge only after every CI and dependents check passes; major updates are reviewed by hand

## Disclosure

Every security vulnerability fixed in Weave Protocol gets a **published, public** [GitHub security advisory](https://github.com/Tyox-all/Weave_Protocol/security/advisories), once the fixed version is released and verified on npm. We don't keep advisories as private drafts, and we don't fix vulnerabilities silently. Advisories feed `npm audit` and Dependabot, so anyone on an affected version is told to update.

Published advisories:

| Advisory | Package | Affected | Fixed in | Severity |
|---|---|---|---|---|
| [GHSA-55cx-phgx-cvwj](https://github.com/Tyox-all/Weave_Protocol/security/advisories/GHSA-55cx-phgx-cvwj): quoted filesystem paths in WARD.md were not enforced | `@weave_protocol/ward` | < 0.3.14 | 0.3.14 | High |
| [GHSA-83gf-j63m-v8h5](https://github.com/Tyox-all/Weave_Protocol/security/advisories/GHSA-83gf-j63m-v8h5): Qoder IDE native tool names bypassed capability and write rules | `@weave_protocol/adapter-qoder` | < 0.1.2 | 0.1.2 (0.1.1 was incomplete) | Moderate |

## Hall of Fame

Researchers who responsibly disclose vulnerabilities will be credited here (with permission) once fixes are released.
