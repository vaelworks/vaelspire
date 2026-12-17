export type HostingTestVmRole = "caddy" | "traefik" | "vaelway" | "k8s";

export const ALL_ROLES: readonly HostingTestVmRole[] = [
  "caddy",
  "traefik",
  "vaelway",
  "k8s",
];

export interface HostingTestVm {
  readonly role: HostingTestVmRole;
  readonly hostname: string;
  readonly user: string;
  readonly sshTarget: string;
  readonly tailscaleIp: string;
  readonly domainApex: string;
  readonly wildcardDomain: string;
}

export interface DeployOptions {
  readonly role: HostingTestVmRole | "all";
  readonly build: boolean;
  readonly dryRun: boolean;
  readonly verifyOnly: boolean;
  readonly image: string;
  readonly atlasDir: string;
  readonly knownHostsPath?: string;
  readonly cargoBuildJobs: string;
}

const AGE_HEADER = "age-encryption.org/v1";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stripCommentKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => stripCommentKeys(item));
  }
  if (!isRecord(value)) {
    return value;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    if (k.startsWith("_")) {
      continue;
    }
    out[k] = stripCommentKeys(v);
  }
  return out;
}

function requireNonEmptyString(
  obj: Record<string, unknown>,
  field: string,
  context: string,
): string {
  const value = obj[field];
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`Missing or empty string field ${context}.${field}`);
  }
  return value.trim();
}

export function parseAtlasHostsJson(
  rawText: string,
  sourcePath: string,
): Record<HostingTestVmRole, HostingTestVm> {
  const trimmed = rawText.trimStart();
  if (trimmed.startsWith(AGE_HEADER)) {
    throw new Error(
      `${sourcePath} is still age-encrypted ciphertext.\n` +
        `Unlock Atlas internal vars first (git-agecrypt init && git-agecrypt config add -i <key> && git checkout -- eng/vars/internal/).`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(
      `Failed to parse ${sourcePath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const clean = stripCommentKeys(parsed);
  if (!isRecord(clean) || !isRecord(clean.hostingTestVms)) {
    throw new Error(`Missing hostingTestVms section in ${sourcePath}`);
  }
  const section = clean.hostingTestVms;
  const result: Partial<Record<HostingTestVmRole, HostingTestVm>> = {};

  for (const role of ALL_ROLES) {
    const entry = section[role];
    if (!isRecord(entry)) {
      throw new Error(`Missing hostingTestVms.${role} in ${sourcePath}`);
    }
    result[role] = {
      role,
      hostname: requireNonEmptyString(entry, "hostname", role),
      user: requireNonEmptyString(entry, "user", role),
      sshTarget: requireNonEmptyString(entry, "sshTarget", role),
      tailscaleIp: requireNonEmptyString(entry, "tailscaleIp", role),
      domainApex: requireNonEmptyString(entry, "domainApex", role),
      wildcardDomain: requireNonEmptyString(entry, "wildcardDomain", role),
    };
  }

  return result as Record<HostingTestVmRole, HostingTestVm>;
}

function parseBoolEnv(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === "1" || normalized === "true" || normalized === "yes" || normalized === "on") {
    return true;
  }
  if (normalized === "0" || normalized === "false" || normalized === "no" || normalized === "off") {
    return false;
  }
  throw new Error(`Invalid boolean value '${raw}'`);
}

export function parseRoleSelector(raw: string | undefined): HostingTestVmRole | "all" {
  if (raw === undefined || raw.trim() === "") {
    return "all";
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === "all") {
    return "all";
  }
  for (const role of ALL_ROLES) {
    if (normalized === role) {
      return role;
    }
  }
  throw new Error(`Unknown role '${raw}' (expected caddy, traefik, vaelway, k8s, or all)`);
}

export function parseDeployOptions(
  argv: readonly string[],
  envMap: Record<string, string | undefined>,
  defaultAtlasDir: string,
): DeployOptions {
  let role = parseRoleSelector(envMap.DEPLOY_ROLE);
  let build = parseBoolEnv(envMap.DEPLOY_BUILD, true);
  let dryRun = parseBoolEnv(envMap.DEPLOY_DRY_RUN, false);
  let verifyOnly = parseBoolEnv(envMap.DEPLOY_VERIFY_ONLY, false);
  let image =
    envMap.DEPLOY_IMAGE !== undefined && envMap.DEPLOY_IMAGE.trim().length > 0
      ? envMap.DEPLOY_IMAGE.trim()
      : "neotales/vaelspire:dev";
  let atlasDir =
    envMap.ATLAS_DIR !== undefined && envMap.ATLAS_DIR.trim().length > 0
      ? envMap.ATLAS_DIR.trim()
      : defaultAtlasDir;
  let knownHostsPath =
    envMap.DEPLOY_KNOWN_HOSTS !== undefined && envMap.DEPLOY_KNOWN_HOSTS.trim().length > 0
      ? envMap.DEPLOY_KNOWN_HOSTS.trim()
      : undefined;
  const cargoBuildJobs =
    envMap.CARGO_BUILD_JOBS !== undefined && envMap.CARGO_BUILD_JOBS.trim().length > 0
      ? envMap.CARGO_BUILD_JOBS.trim()
      : "2";

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    switch (arg) {
      case "--role": {
        const next = argv[++i];
        if (next === undefined) throw new Error("--role requires a value");
        role = parseRoleSelector(next);
        break;
      }
      case "--no-build":
        build = false;
        break;
      case "--build":
        build = true;
        break;
      case "--dry-run":
        dryRun = true;
        break;
      case "--verify-only":
        verifyOnly = true;
        break;
      case "--image": {
        const next = argv[++i];
        if (next === undefined || next.trim().length === 0) {
          throw new Error("--image requires a non-empty value");
        }
        image = next.trim();
        break;
      }
      case "--atlas-dir": {
        const next = argv[++i];
        if (next === undefined || next.trim().length === 0) {
          throw new Error("--atlas-dir requires a non-empty value");
        }
        atlasDir = next.trim();
        break;
      }
      case "--known-hosts": {
        const next = argv[++i];
        if (next === undefined || next.trim().length === 0) {
          throw new Error("--known-hosts requires a non-empty value");
        }
        knownHostsPath = next.trim();
        break;
      }
      default:
        throw new Error(`Unknown CLI argument '${arg}'`);
    }
  }

  return {
    role,
    build,
    dryRun,
    verifyOnly,
    image,
    atlasDir,
    knownHostsPath,
    cargoBuildJobs,
  };
}

export function selectDeployTargets(
  vms: Record<HostingTestVmRole, HostingTestVm>,
  role: HostingTestVmRole | "all",
): readonly HostingTestVm[] {
  if (role === "all") {
    return ALL_ROLES.map((r) => vms[r]);
  }
  return [vms[role]];
}

export function resolveKnownHostsTarget(
  vm: HostingTestVm,
  knownHostsContent: string,
): string {
  const lines = knownHostsContent.split(/\r?\n/);
  const hasEntryFor = (target: string): boolean => {
    for (const raw of lines) {
      const trimmed = raw.trim();
      if (trimmed.length === 0 || trimmed.startsWith("#")) {
        continue;
      }
      const firstField = trimmed.split(/\s+/)[0] ?? "";
      const tokens = firstField.split(",");
      if (tokens.includes(target) || tokens.includes(`[${target}]:22`)) {
        return true;
      }
    }
    return false;
  };

  if (hasEntryFor(vm.hostname)) {
    return vm.hostname;
  }
  if (hasEntryFor(vm.tailscaleIp)) {
    return vm.tailscaleIp;
  }
  throw new Error(
    `No pinned known_hosts entry found for role '${vm.role}' (${vm.hostname} or ${vm.tailscaleIp}). ` +
      `Pin it first (e.g. ssh-keyscan -t ed25519 ${vm.hostname} >> ~/.ssh/known_hosts).`,
  );
}

export function assertSafeTmpTarPath(remoteTarPath: string): string {
  if (!remoteTarPath.startsWith("/tmp/") || !/^\/tmp\/[A-Za-z0-9._-]+$/.test(remoteTarPath)) {
    throw new Error(`Unsafe remote tar path: ${JSON.stringify(remoteTarPath)}`);
  }
  return remoteTarPath;
}

export function renderRemoteRolloutCommand(
  role: HostingTestVmRole,
  remoteTarPath: string,
): string {
  const safeTar = assertSafeTmpTarPath(remoteTarPath);
  if (role === "k8s") {
    return (
      `gunzip -c '${safeTar}' | sudo k3s ctr images import - && ` +
      `rm -f '${safeTar}' && ` +
      `sudo kubectl -n apps rollout restart deployment/vaelspire && ` +
      `sudo kubectl -n apps rollout status deployment/vaelspire --timeout=120s`
    );
  }
  return (
    `gunzip -c '${safeTar}' | sudo docker load && ` +
    `rm -f '${safeTar}' && ` +
    `sudo docker compose -f /srv/apps/vaelguard-stack/compose.yml up -d --force-recreate --no-deps vaelspire`
  );
}

export function vaelspireBaseUrl(vm: Pick<HostingTestVm, "domainApex">): string {
  return `https://vaelspire.${vm.domainApex}`;
}

export function vaelguardBaseUrl(vm: Pick<HostingTestVm, "domainApex">): string {
  return `https://vaelguard.${vm.domainApex}`;
}
