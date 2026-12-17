import { bold } from "vael:ansi";
import { sleep } from "vael:concurrency";
import { get as envGet, toObject as envToObject } from "vael:env";
import { fetch } from "vael:fetch";
import { isNotFoundError, readTextFileSync, rmSync, statSync } from "vael:fs";
import { cmd, runSync, whichSync } from "vael:exec";
import { dirname, join } from "vael:path";
import { connect } from "vael:ssh";
import process from "node:process";
import { TextDecoder } from "node:util";
import {
  parseAtlasHostsJson,
  parseDeployOptions,
  renderRemoteRolloutCommand,
  resolveKnownHostsTarget,
  selectDeployTargets,
  vaelguardBaseUrl,
  vaelspireBaseUrl,
  type HostingTestVm,
} from "./lib/deploy.ts";
import { ensureUiBuilt, logErr, logInfo, logOk, logWarn, repoRoot, runStep } from "./lib/standup.ts";

const decoder = new TextDecoder();

function pathExistsSync(path: string): boolean {
  try {
    statSync(path);
    return true;
  } catch (err) {
    if (isNotFoundError(err)) {
      return false;
    }
    throw err;
  }
}

function resolveSshAuthSocket(): string | undefined {
  const fromEnv = envGet("SSH_AUTH_SOCK")?.trim();
  if (fromEnv && pathExistsSync(fromEnv)) {
    return fromEnv;
  }
  const runtimeDir = envGet("XDG_RUNTIME_DIR")?.trim();
  if (runtimeDir) {
    for (const rel of ["gcr/ssh", "ssh-agent.socket", "keyring/ssh"]) {
      const candidate = join(runtimeDir, rel);
      if (pathExistsSync(candidate)) {
        return candidate;
      }
    }
  }
  return undefined;
}

function loadKnownHosts(explicitPath?: string): string {
  const candidates: string[] = [];
  if (explicitPath) {
    candidates.push(explicitPath);
  } else {
    const home = envGet("HOME")?.trim();
    if (home) {
      candidates.push(join(home, ".ssh", "known_hosts"));
    }
  }
  for (const candidate of candidates) {
    try {
      const content = readTextFileSync(candidate);
      if (content.trim().length > 0) {
        return content;
      }
    } catch (err) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }
  }
  throw new Error(
    `No readable non-empty known_hosts file found (checked: ${candidates.join(", ") || "none"})`,
  );
}

async function execRemoteChecked(
  conn: Awaited<ReturnType<typeof connect>>,
  command: string,
  label: string,
): Promise<string> {
  const res = await conn.exec(`(${command}) 2>&1`);
  const output = decoder.decode(res.stdout).trim();
  if (res.status !== 0) {
    throw new Error(`${label} failed (exit ${res.status}):\n${output}`);
  }
  return output;
}

async function waitForDockerHealth(
  conn: Awaited<ReturnType<typeof connect>>,
  role: string,
): Promise<void> {
  const deadline = Date.now() + 60_000;
  let lastState = "unknown";
  while (Date.now() < deadline) {
    const res = await conn.exec(
      "sudo docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' vaelspire 2>&1",
    );
    lastState = decoder.decode(res.stdout).trim();
    if (res.status === 0 && lastState === "healthy") {
      return;
    }
    await sleep(2000);
  }
  throw new Error(`Timed out waiting for container 'vaelspire' on ${role} to become healthy (last=${lastState})`);
}

async function verifyVmHttps(vm: HostingTestVm): Promise<void> {
  const vsBase = vaelspireBaseUrl(vm);
  const vgBase = vaelguardBaseUrl(vm);

  let ready = false;
  let lastStatus = 0;
  let lastError = "";
  for (let attempt = 1; attempt <= 15; attempt += 1) {
    try {
      const resp = await fetch(`${vsBase}/readyz`, {
        timeoutMs: 8000,
        allowPrivateIps: true,
      });
      lastStatus = resp.status;
      if (resp.status === 200) {
        ready = true;
        break;
      }
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    await sleep(2000);
  }
  if (!ready) {
    throw new Error(
      `${vsBase}/readyz did not return 200 (last=${lastStatus}${lastError ? `, err=${lastError}` : ""})`,
    );
  }
  logOk(`[${vm.role}] GET ${vsBase}/readyz -> 200`);

  const oidcResp = await fetch(`${vsBase}/.well-known/openid-configuration`, {
    timeoutMs: 8000,
    allowPrivateIps: true,
  });
  if (oidcResp.status !== 200) {
    throw new Error(`${vsBase}/.well-known/openid-configuration returned ${oidcResp.status}`);
  }
  const oidc = oidcResp.json<{ issuer?: string }>();
  if (oidc.issuer !== vsBase) {
    throw new Error(`OIDC issuer mismatch on ${vm.role}: expected ${vsBase}, got ${oidc.issuer}`);
  }
  logOk(`[${vm.role}] OIDC discovery -> 200 (issuer=${oidc.issuer})`);

  const discResp = await fetch(`${vsBase}/.well-known/vaelspire`, {
    timeoutMs: 8000,
    allowPrivateIps: true,
  });
  if (discResp.status !== 200) {
    throw new Error(`${vsBase}/.well-known/vaelspire returned ${discResp.status}`);
  }
  const disc = discResp.json<{ passkey?: { enabled?: boolean } }>();
  if (disc.passkey?.enabled !== true) {
    throw new Error(`Expected passkey.enabled === true on ${vm.role}, got ${JSON.stringify(disc.passkey)}`);
  }
  logOk(`[${vm.role}] Vaelspire discovery -> 200 (passkey.enabled=true)`);

  const uiResp = await fetch(`${vsBase}/ui/account`, {
    timeoutMs: 8000,
    allowPrivateIps: true,
  });
  if (uiResp.status !== 200 || uiResp.text().trim().length === 0) {
    throw new Error(`GET ${vsBase}/ui/account returned ${uiResp.status} or empty body`);
  }
  logOk(`[${vm.role}] GET ${vsBase}/ui/account -> 200`);

  const sessResp = await fetch(`${vsBase}/session`, {
    timeoutMs: 8000,
    allowPrivateIps: true,
  });
  let csrf = "";
  for (const cookie of sessResp.headerValues("set-cookie")) {
    const match = /neotales\.csrf=([^;]+)/.exec(cookie);
    if (match) {
      csrf = match[1];
      break;
    }
  }
  const csrfToken = csrf || "deploy-verify-csrf-token";
  const pkHeaders: Record<string, string> = {
    Origin: vsBase,
    Cookie: `neotales.csrf=${csrfToken}`,
    "X-CSRF-Token": csrfToken,
  };
  const pkBeginResp = await fetch(`${vsBase}/passkey/register/begin`, {
    method: "POST",
    headers: pkHeaders,
    json: {},
    timeoutMs: 8000,
    allowPrivateIps: true,
  });
  if (pkBeginResp.status !== 401) {
    throw new Error(
      `Expected POST ${vsBase}/passkey/register/begin (with CSRF, unauth) -> 401 (not 404), got ${pkBeginResp.status}`,
    );
  }
  logOk(`[${vm.role}] POST ${vsBase}/passkey/register/begin -> 401 (passkey route active)`);

  const vgResp = await fetch(`${vgBase}/health`, {
    timeoutMs: 8000,
    allowPrivateIps: true,
  });
  if (vgResp.status !== 200) {
    throw new Error(`Co-hosted ${vgBase}/health returned ${vgResp.status}`);
  }
  logOk(`[${vm.role}] GET ${vgBase}/health -> 200`);
}

async function main(): Promise<void> {
  const root = repoRoot();
  const defaultAtlasDir = join(dirname(root), "atlas");
  const opts = parseDeployOptions(process.argv.slice(2), envToObject(), defaultAtlasDir);
  const hostsPath = join(opts.atlasDir, "eng", "vars", "internal", "hosts.json");
  let hostsContent: string;
  try {
    hostsContent = readTextFileSync(hostsPath);
  } catch (err) {
    if (isNotFoundError(err)) {
      throw new Error(`Missing Atlas hosts inventory: ${hostsPath}`);
    }
    throw err;
  }

  const vms = parseAtlasHostsJson(hostsContent, hostsPath);
  const targets = selectDeployTargets(vms, opts.role);

  if (opts.dryRun) {
    logInfo(`${bold("Dry run")} for image ${opts.image} (role=${opts.role}, build=${opts.build}, verifyOnly=${opts.verifyOnly}):`);
    for (const vm of targets) {
      console.log(`- [${vm.role}] ${vm.sshTarget} (${vm.tailscaleIp})`);
      console.log(`  rollout: ${renderRemoteRolloutCommand(vm.role, "/tmp/vaelspire-dev.tar.gz")}`);
      console.log(`  verify:  ${vaelspireBaseUrl(vm)} & ${vaelguardBaseUrl(vm)}`);
    }
    return;
  }

  const knownHosts = opts.verifyOnly ? "" : loadKnownHosts(opts.knownHostsPath);
  const agentSocket = opts.verifyOnly ? undefined : resolveSshAuthSocket();
  if (!opts.verifyOnly && !agentSocket) {
    throw new Error("No active SSH agent socket found (checked SSH_AUTH_SOCK, $XDG_RUNTIME_DIR/gcr/ssh, ssh-agent.socket, keyring/ssh)");
  }

  const localTmpDir = envGet("TMPDIR")?.trim() || "/tmp";
  const localTarPath = join(localTmpDir, `vaelspire-deploy-${Date.now()}.tar.gz`);
  try {
    if (!opts.verifyOnly) {
      if (opts.build) {
        if (whichSync("docker") === null) {
          throw new Error("`docker` is required to build deploy/docker/Dockerfile.bookworm");
        }
        ensureUiBuilt(root, true);
        logInfo(`Building Bookworm container image ${bold(opts.image)} (CARGO_BUILD_JOBS=${opts.cargoBuildJobs})...`);
        runStep(
          "docker",
          [
            "build",
            "-f",
            "deploy/docker/Dockerfile.bookworm",
            "--build-arg",
            `CARGO_BUILD_JOBS=${opts.cargoBuildJobs}`,
            "-t",
            opts.image,
            ".",
          ],
          root,
          { DOCKER_BUILDKIT: "1" },
        );
      }

      logInfo(`Exporting ${opts.image} -> ${localTarPath}...`);
      const saveStatus = runSync(
        cmd(
          "sh",
          ["-c", 'docker save "$1" | gzip -1 > "$2"', "save-image", opts.image, localTarPath],
          { cwd: root, stdin: "inherit", stdout: "inherit", stderr: "inherit" },
        ),
      );
      if (!saveStatus.success) {
        throw new Error(`Failed to export docker image ${opts.image} (exit ${saveStatus.code})`);
      }

      for (const vm of targets) {
        const sshHost = resolveKnownHostsTarget(vm, knownHosts);
        const remoteTar = "/tmp/vaelspire-dev.tar.gz";
        logInfo(`Connecting to [${vm.role}] (${vm.user}@${sshHost})...`);
        await using conn = await connect({
          host: sshHost,
          username: vm.user,
          knownHosts,
          agent: true,
          agentSocket,
          connectTimeoutMs: 15_000,
          execTimeoutMs: 300_000,
          sftpTimeoutMs: 300_000,
        });

        try {
          logInfo(`[${vm.role}] Uploading image via VaelJS SFTP...`);
          const xfer = await conn.sftp.upload(localTarPath, remoteTar, {
            overwrite: true,
            maxBytes: 536_870_912,
            mode: 0o644,
          });
          logOk(`[${vm.role}] Uploaded ${(xfer.bytesTransferred / (1024 * 1024)).toFixed(1)} MiB via SFTP`);
        } catch (sftpErr) {
          logWarn(
            `[${vm.role}] VaelJS SFTP upload failed (${sftpErr instanceof Error ? sftpErr.message : String(sftpErr)}); falling back to scp`,
          );
          runStep(
            "scp",
            [
              "-o",
              "BatchMode=yes",
              "-o",
              "StrictHostKeyChecking=yes",
              localTarPath,
              `${vm.user}@${sshHost}:${remoteTar}`,
            ],
            root,
          );
        }

        const rolloutCmd = renderRemoteRolloutCommand(vm.role, remoteTar);
        logInfo(`[${vm.role}] Rolling out updated vaelspire container...`);
        const rolloutOut = await execRemoteChecked(conn, rolloutCmd, `rollout on ${vm.role}`);
        if (rolloutOut.length > 0) {
          console.log(rolloutOut);
        }

        if (vm.role !== "k8s") {
          await waitForDockerHealth(conn, vm.role);
          logOk(`[${vm.role}] Container healthcheck reported healthy`);
        } else {
          logOk(`[${vm.role}] Kubernetes rollout reported complete`);
        }
      }
    }

    logInfo("Running strict-TLS HTTPS verification across target VMs...");
    const failures: string[] = [];
    for (const vm of targets) {
      try {
        await verifyVmHttps(vm);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        logErr(`[${vm.role}] ${msg}`);
        failures.push(`${vm.role}: ${msg}`);
      }
    }

    if (failures.length > 0) {
      throw new Error(`Verification failed on ${failures.length} VM(s):\n${failures.join("\n")}`);
    }
    logOk(`All ${targets.length} VM(s) deployed and verified cleanly!`);
  } finally {
    try {
      rmSync(localTarPath);
    } catch (err) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }
  }
}

await main();
