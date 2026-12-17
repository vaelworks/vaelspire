# Vaelspire Engineering Scripts (VaelJS)

All workspace engineering, verification, local standup, and hosting VM deployment scripts use erasable TypeScript for [VaelJS](https://vaeljs.com) (`vjs` `v0.0.0-alpha.18+`, from [`github.com/vaelworks/vaeljs`](https://github.com/vaelworks/vaeljs)) with canonical `vael:*` built-ins (`vael:ssh`, `vael:exec`, `vael:fs` async/sync API, `vael:fetch`, `vael:env`, `vael:ansi`, `vael:test`).

## Installing VaelJS (`vjs`)

Download a release archive from [vaelworks/vaeljs Releases](https://github.com/vaelworks/vaeljs/releases) or install via Cargo:

```bash
cargo install vaeljs --locked
```

## Available Scripts

| Script | Purpose |
| --- | --- |
| `vjs eng/check.ts` | Full repository gate (`forbid(unsafe_code)`, UI check/build, Rust fmt/clippy/test, VaelJS tests) |
| `vjs eng/doctor.ts` | Check `cargo`, `rustc`, `pnpm`, `vjs`, Compose runtime, builds, and `/etc/hosts` |
| `vjs eng/hosts.ts` | Print copy-pasteable `/etc/hosts` entries for `*.vaelspire.local` |
| `vjs eng/local.ts` | Build UI + debug binary, auto-keygen, migrate, bootstrap admin, and run `vaelspire serve` locally |
| `vjs eng/traefik-up.ts` | Build release UI/binaries (if missing) and launch `deploy/docker/traefik/compose.yaml` (`:18081`) |
| `vjs eng/traefik-down.ts` | Stop the Traefik compose stack |
| `vjs eng/traefik-logs.ts` | Tail Traefik stack logs |
| `vjs eng/traefik-config.ts` | Validate and print resolved `deploy/docker/traefik/compose.yaml` |
| `vjs eng/traefik-verify.ts` | Smoke-test Traefik proxy health, RFC 9728 / 8414 discovery, `/forward-auth`, and admin sign-in |
| `vjs eng/caddy-up.ts` | Build release UI/binaries (if missing) and launch `deploy/docker/caddy/compose.yaml` (`:18080`) |
| `vjs eng/caddy-down.ts` | Stop the Caddy compose stack |
| `vjs eng/caddy-logs.ts` | Tail Caddy stack logs |
| `vjs eng/caddy-config.ts` | Validate and print resolved `deploy/docker/caddy/compose.yaml` |
| `vjs eng/caddy-verify.ts` | Smoke-test Caddy proxy health, RFC 9728 / 8414 discovery, `/forward-auth`, and admin sign-in |
| `vjs eng/docker-verify-e2e.ts` | Full Caddy + Traefik + Outpost + `vaelspire-api-app` verification against live Compose stacks |
| `vjs eng/deploy-vms.ts` | Build Bookworm container (`Dockerfile.bookworm`) and roll out + strict-TLS verify all 4 hosting test VMs (`caddy`, `traefik`, `vaelway`, `k8s`) using host coordinates from Atlas `eng/vars/internal/hosts.json` |
| `vjs test eng/standup.test.ts` | Run VaelJS unit tests for the standup helpers |
| `vjs test eng/deploy.test.ts` | Run VaelJS unit tests for the 4-VM deployment helpers |

## Optional Environment Toggles

### Local Standup & Verification
- `SKIP_UI=1`, `SKIP_RUST=1`, `SKIP_VJS_TESTS=1`, `RUN_E2E=1` — Control stages run by `eng/check.ts`
- `BUILD_BINS=1` — Force rebuilding `vaelspire` and `vaelspire-api-app` release binaries before `*-up.ts`
- `VOLUMES=1` — Remove named Compose volumes when running `traefik-down.ts` or `caddy-down.ts`
- `NO_DETACH=1` — Run `compose up` in the foreground instead of `-d`
- `NO_WAIT=1` — Skip polling `/healthz` after detached `compose up`
- `COMPOSE_CMD="..."` — Override the detected container compose command (e.g., `COMPOSE_CMD="podman compose"`)
- `PORT=8080`, `DB_PATH=...`, `BUILD_UI=1`, `REQUIRE_DPOP_NONCE=1` — Customize `eng/local.ts`

### 4-Server Hosting VM Deploy (`eng/deploy-vms.ts`)
- `DEPLOY_ROLE=all|caddy|traefik|vaelway|k8s` — Select a single VM role or all four (default: `all`)
- `DEPLOY_BUILD=1|0` — Build `ui/build` + `deploy/docker/Dockerfile.bookworm` before shipping (default: `1`)
- `DEPLOY_DRY_RUN=1` — Print resolved VM targets, rollout commands, and HTTPS verification URLs without connecting
- `DEPLOY_VERIFY_ONLY=1` — Skip build/rollout and run strict-TLS verification checks only
- `DEPLOY_IMAGE=neotales/vaelspire:dev` — Override container image tag
- `ATLAS_DIR=/path/to/atlas` — Override Atlas checkout path for `eng/vars/internal/hosts.json` (default: `../atlas`)
- `DEPLOY_KNOWN_HOSTS=/path/to/known_hosts` — Override `~/.ssh/known_hosts`
- `CARGO_BUILD_JOBS=2` — Cap parallel Cargo jobs inside the Bookworm Docker build
