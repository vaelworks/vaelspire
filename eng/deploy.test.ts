import assert from "vael:assert";
import { test } from "vael:test";
import {
  ALL_ROLES,
  parseAtlasHostsJson,
  parseDeployOptions,
  renderRemoteRolloutCommand,
  resolveKnownHostsTarget,
  selectDeployTargets,
  vaelguardBaseUrl,
  vaelspireBaseUrl,
} from "./lib/deploy.ts";

const SAMPLE_HOSTS_JSON = JSON.stringify({
  _comment: ["Encrypted at rest"],
  hostingTestVms: {
    _note: "ignore me",
    caddy: {
      role: "caddy",
      hostname: "vm-caddy-example",
      user: "deploy",
      sshTarget: "deploy@vm-caddy-example",
      tailscaleIp: "100.64.0.10",
      domainApex: "caddy.example.test",
      wildcardDomain: "*.caddy.example.test",
    },
    traefik: {
      role: "traefik",
      hostname: "vm-traefik-example",
      user: "deploy",
      sshTarget: "deploy@vm-traefik-example",
      tailscaleIp: "100.64.0.11",
      domainApex: "traefik.example.test",
      wildcardDomain: "*.traefik.example.test",
    },
    vaelway: {
      role: "vaelway",
      hostname: "vm-vaelway-example",
      user: "deploy",
      sshTarget: "deploy@vm-vaelway-example",
      tailscaleIp: "100.64.0.12",
      domainApex: "vway.example.test",
      wildcardDomain: "*.vway.example.test",
    },
    k8s: {
      role: "k8s",
      hostname: "vm-k8s-example",
      user: "deploy",
      sshTarget: "deploy@vm-k8s-example",
      tailscaleIp: "100.64.0.13",
      domainApex: "k8s.example.test",
      wildcardDomain: "*.k8s.example.test",
    },
  },
});

test("parseAtlasHostsJson strips comments, rejects ciphertext, and parses all 4 roles", () => {
  assert.throws(() =>
    parseAtlasHostsJson("age-encryption.org/v1\n-> X25519\n", "hosts.json"),
  );
  const vms = parseAtlasHostsJson(SAMPLE_HOSTS_JSON, "hosts.json");
  assert.equals(Object.keys(vms), [...ALL_ROLES]);
  assert.strictEquals(vms.caddy.hostname, "vm-caddy-example");
  assert.strictEquals(vms.k8s.domainApex, "k8s.example.test");
  assert.strictEquals(vaelspireBaseUrl(vms.vaelway), "https://vaelspire.vway.example.test");
  assert.strictEquals(vaelguardBaseUrl(vms.traefik), "https://vaelguard.traefik.example.test");
});

test("parseDeployOptions supports both DEPLOY_* env vars and CLI flags", () => {
  const fromEnv = parseDeployOptions(
    [],
    {
      DEPLOY_ROLE: "traefik",
      DEPLOY_BUILD: "0",
      DEPLOY_DRY_RUN: "1",
      DEPLOY_VERIFY_ONLY: "false",
      DEPLOY_IMAGE: "neotales/vaelspire:pr-1",
      CARGO_BUILD_JOBS: "4",
    },
    "/tmp/atlas",
  );
  assert.strictEquals(fromEnv.role, "traefik");
  assert.strictEquals(fromEnv.build, false);
  assert.strictEquals(fromEnv.dryRun, true);
  assert.strictEquals(fromEnv.verifyOnly, false);
  assert.strictEquals(fromEnv.image, "neotales/vaelspire:pr-1");
  assert.strictEquals(fromEnv.cargoBuildJobs, "4");

  const fromFlags = parseDeployOptions(
    ["--role", "k8s", "--no-build", "--verify-only"],
    {},
    "/tmp/atlas",
  );
  assert.strictEquals(fromFlags.role, "k8s");
  assert.strictEquals(fromFlags.build, false);
  assert.strictEquals(fromFlags.verifyOnly, true);

  assert.throws(() => parseDeployOptions(["--role", "unknown"], {}, "/tmp/atlas"));
});

test("selectDeployTargets and resolveKnownHostsTarget behave safely and fail closed", () => {
  const vms = parseAtlasHostsJson(SAMPLE_HOSTS_JSON, "hosts.json");
  assert.strictEquals(selectDeployTargets(vms, "all").length, 4);
  assert.strictEquals(selectDeployTargets(vms, "vaelway").length, 1);

  const knownHosts = [
    "vm-caddy-example ssh-ed25519 AAAA",
    "100.64.0.12 ssh-ed25519 BBBB",
  ].join("\n");
  assert.strictEquals(resolveKnownHostsTarget(vms.caddy, knownHosts), "vm-caddy-example");
  assert.strictEquals(resolveKnownHostsTarget(vms.vaelway, knownHosts), "100.64.0.12");
  assert.throws(() => resolveKnownHostsTarget(vms.traefik, knownHosts));
});

test("renderRemoteRolloutCommand renders compose vs k3s commands and validates tar paths", () => {
  const composeCmd = renderRemoteRolloutCommand("caddy", "/tmp/vaelspire-dev.tar.gz");
  assert(composeCmd.includes("sudo docker load"));
  assert(composeCmd.includes("/srv/apps/vaelguard-stack/compose.yml up -d --force-recreate --no-deps vaelspire"));

  const k8sCmd = renderRemoteRolloutCommand("k8s", "/tmp/vaelspire-dev.tar.gz");
  assert(k8sCmd.includes("sudo k3s ctr images import -"));
  assert(k8sCmd.includes("sudo kubectl -n apps rollout restart deployment/vaelspire"));

  assert.throws(() => renderRemoteRolloutCommand("caddy", "/tmp/bad;rm -rf /"));
  assert.throws(() => renderRemoteRolloutCommand("k8s", "/etc/passwd"));
});
