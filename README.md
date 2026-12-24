# Vaelspire

Identity and authentication platform by Neotales, written in **Blood** over `neotales/blood` (`neotales.web`, `neotales.auth`, `neotales.auth.oidc`, `neotales.auth.web`, `neotales.audit`, `neotales.db`, `neotales.notifications`) with the Obsidian Forge SvelteKit UI (`ui/`).

## Archive

The previous Rust implementation is preserved on the `archive/rust` tag.

## Workspace Packages

- `pkgs/core` (`vaelspire.core`) — Configuration, conditional SQL migrations, security, metrics, claim mapping, branding, mail, media, alerts, RBAC, bots, profiles, GDPR, org portal, proxy apps, and portal queries.
- `pkgs/protocols` (`vaelspire.protocols`) — OIDC 1.0, OAuth 2.0, Agent OAuth (RFC 8628 Device Flow, RFC 7591 DCR, agent sessions), SAML 2.0, SCIM 2.0, LDAP, WS-Fed, and direct JWT federation.
- `pkgs/server` (`vaelspire.server`) — Relocatable HTTP routes over `neotales.web` and `TestClient` integration tests.
- `pkgs/cli` (`vaelspire.cli`) — `vaelspire` CLI binary (`serve`, `migrate`, `keygen`, `routes`, `config`, `admin`, `user`, `org`, `rbac`, `proxy`, `cleanup`, `version`).
- `pkgs/e2e` (`vaelspire.e2e`) — Prebuilt cross-platform E2E test binary run on every OS/arch runner in CI.

## Quickstart

```sh
git submodule update --init --recursive
blood pkg fetch
blood check pkgs/core pkgs/protocols pkgs/server pkgs/cli pkgs/e2e
blood test pkgs/core pkgs/protocols pkgs/server
blood build vaelspire.cli.main -o dist/vaelspire
./dist/vaelspire version
```
