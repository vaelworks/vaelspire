# vaelspire-app

`vaelspire-app` assembles the Vaelspire core identity service router, configuration bootstrap, database migrations, multi-tenant OIDC / SAML / LDAP / WS-Fed / OAuth 2.0 handlers, SCIM 2.0 endpoints, forward-auth / reverse-proxy outposts, and optional embedded SvelteKit UI.

## Key Features

- **Relocatable Laravel Router:** Mount at root `/` or under a `.prefix(...)` without hardcoded paths.
- **Pluggable Storage Backends:** SQLite (default), PostgreSQL (`postgres`), MySQL (`mysql`), MSSQL (`mssql`), libSQL (`libsql`), and Cloudflare D1 (`d1`).
- **Passkeys & WebAuthn (`passkey` feature):** FIDO2 passkey registration and passwordless login.
- **Embedded UI (`embed-ui` feature):** Serves compiled assets from `ui/build` via `rust-embed` under `/ui`.

## Verification

```bash
cargo test -p vaelspire-app
```
