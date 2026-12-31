# Vaelspire (Blood workspace)

This repository on the `blood` branch is a [Blood](https://github.com/anomalyco/blood) workspace.
The legacy Rust implementation is preserved in the `archive/rust` git tag.

## Layout

- `pkgs/core` — `vaelspire.core`: configuration, conditional multi-dialect `vs_*` migrations, security (IPv4 CIDR, SSRF guard, client IP resolution, anomaly detector), Prometheus metrics, claim mapping, branding, mail providers, media validation, alerting, RBAC + groups + app sync, bots & email rules, extended profiles & forensics, GDPR export/erasure, org policy/domains/IdPs/SCIM tokens/HRD, proxy apps, and portal/admin queries.
- `pkgs/protocols` — `vaelspire.protocols`: OIDC 1.0 & OAuth 2.0 store/discovery/JWKS/signing key derivation, Agent OAuth (RFC 8628 Device Flow, agent sessions, JTI revocation), SAML 2.0 IdP/SP metadata/certs/assertions, SCIM 2.0 Users & Groups, and LDAP/WS-Fed/direct-JWT federation helpers.
- `pkgs/server` — `vaelspire.server`: `VaelspireApp` (`neotales.web.WebApp` layer), relocatable route groups (`auth_prefix`, `oidc_prefix`, `api_prefix`, `ui_prefix`), `/ui-config.json`, `/forward-auth`, and zero-socket `TestClient` integration tests.
- `pkgs/cli` — `vaelspire.cli`: the `vaelspire` CLI binary (`vaelspire.cli.main`).
- `pkgs/e2e` — `vaelspire.e2e`: standalone prebuilt cross-platform E2E binary (`vaelspire.e2e.main`) executed natively on Linux, macOS, and Windows runners without compiler toolchains.
- `package.lock` — pinned Blood package dependencies from `github:neotales/blood@v0.0.6` (no git submodules).
- `ui/` — Obsidian Forge SvelteKit 3 + Vite 8 + TypeScript 6 console UI.

## Blood skill required

Read the Blood skill (`anomalyco/blood` `skills/blood/SKILL.md`) before editing any `.blood` file, `package.blood`, or `workspace.blood`.

## Verification Gate

```sh
blood check pkgs/core pkgs/protocols pkgs/server pkgs/cli pkgs/e2e
blood test pkgs/core pkgs/protocols pkgs/server
blood lint pkgs/core pkgs/protocols pkgs/server pkgs/cli pkgs/e2e
blood build vaelspire.cli.main -o dist/vaelspire
blood build vaelspire.e2e.main -o dist/vaelspire-e2e
./dist/vaelspire-e2e
```
