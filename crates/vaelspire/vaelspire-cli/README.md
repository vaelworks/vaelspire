# vaelspire-cli

`vaelspire-cli` builds the `vaelspire` binary for running the identity server and administrative CLI commands.

## Feature Flags

- `passkey` (default): Enables WebAuthn/FIDO2 passkey flows.
- `embed-ui`: Embeds the built SvelteKit admin/account UI directly into the binary.
- `postgres`, `mysql`, `mssql`, `libsql`, `d1`: Enables database backend drivers forwarded from `vaelspire-app`.

## Usage

```bash
cargo run -p vaelspire-cli -- --help
```
