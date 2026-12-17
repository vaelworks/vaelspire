import { sleep } from "vael:concurrency";
import { get as envGet } from "vael:env";
import { fetch } from "vael:fetch";
import { logInfo, logOk } from "./lib/standup.ts";

const CADDY_URL = envGet("CADDY_URL")?.trim() || "http://127.0.0.1:18080";
const TRAEFIK_URL = envGet("TRAEFIK_URL")?.trim() || "http://127.0.0.1:18081";
const API_APP_URL = envGet("API_APP_URL")?.trim() || "http://127.0.0.1:18090";
const CADDY_HOST = "auth.vaelspire.local:18080";
const TRAEFIK_HOST = "auth.vaelspire.local:18081";
const ORIGIN_URL = "http://auth.vaelspire.local:18080";

async function waitForReady(name: string, url: string, host?: string): Promise<void> {
  for (let i = 0; i < 40; i += 1) {
    try {
      const resp = await fetch(url, {
        headers: host ? { Host: host } : undefined,
        allowPrivateIps: true,
        timeoutMs: 2500,
      });
      if (resp.ok) {
        logOk(`READY: ${name}`);
        return;
      }
    } catch {
      // Wait for container readiness.
    }
    await sleep(1000);
  }
  throw new Error(`TIMEOUT waiting for ${name} (${url})`);
}

function extractCookie(setCookies: readonly string[], name: string): string {
  const re = new RegExp(`${name.replace(".", "\\.")}=([^;]+)`);
  for (const line of setCookies) {
    const m = re.exec(line);
    if (m) return m[1];
  }
  return "";
}

async function signIn(baseUrl: string, host: string, email: string, password: string): Promise<string> {
  const sessResp = await fetch(`${baseUrl}/session`, {
    headers: { Host: host },
    allowPrivateIps: true,
    timeoutMs: 5000,
  });
  const csrf = extractCookie(sessResp.headerValues("set-cookie"), "neotales.csrf");
  if (!csrf) {
    throw new Error(`Failed to obtain neotales.csrf cookie from ${baseUrl}/session`);
  }
  const loginResp = await fetch(`${baseUrl}/sign-in`, {
    method: "POST",
    headers: {
      Host: host,
      Origin: ORIGIN_URL,
      Cookie: `neotales.csrf=${csrf}`,
      "X-CSRF-Token": csrf,
    },
    json: { email, password },
    allowPrivateIps: true,
    timeoutMs: 5000,
  });
  if (loginResp.status !== 200) {
    throw new Error(`signIn(${email}) failed (${loginResp.status}): ${loginResp.text()}`);
  }
  const sess = extractCookie(loginResp.headerValues("set-cookie"), "neotales.session");
  if (!sess) {
    throw new Error(`Missing neotales.session cookie for ${email}`);
  }
  return `neotales.session=${sess}; neotales.csrf=${csrf}`;
}

async function apiJson<T>(
  baseUrl: string,
  host: string | undefined,
  cookie: string,
  method: "GET" | "POST",
  path: string,
  payload?: unknown,
): Promise<T> {
  const headers: Record<string, string> = { Cookie: cookie };
  if (host) headers.Host = host;
  const resp = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    json: payload,
    allowPrivateIps: true,
    timeoutMs: 5000,
  });
  if (!resp.ok) {
    throw new Error(`${method} ${path} failed (${resp.status}): ${resp.text()}`);
  }
  return resp.json<T>();
}

async function checkHttp(
  label: string,
  expected: number,
  baseUrl: string,
  host: string,
  path: string,
  cookie?: string,
  accept = "application/json",
): Promise<string> {
  const headers: Record<string, string> = { Host: host, Accept: accept };
  if (cookie) headers.Cookie = cookie;

  if (expected === 302) {
    try {
      const resp = await fetch(`${baseUrl}${path}`, {
        headers,
        maxRedirects: 0,
        allowPrivateIps: true,
        timeoutMs: 5000,
      });
      if (resp.status !== 302) {
        throw new Error(`FAIL [${label}]: expected HTTP 302, got ${resp.status}`);
      }
      logOk(`OK [${label}]: HTTP 302`);
      return resp.text();
    } catch (err) {
      const code = (err as { code?: string })?.code;
      if (code === "VAEL_FETCH_TOO_MANY_REDIRECTS") {
        logOk(`OK [${label}]: HTTP 302 redirect observed`);
        return "";
      }
      throw err;
    }
  }

  const resp = await fetch(`${baseUrl}${path}`, {
    headers,
    allowPrivateIps: true,
    timeoutMs: 5000,
  });
  const body = resp.text();
  if (resp.status !== expected) {
    throw new Error(`FAIL [${label}]: expected HTTP ${expected}, got ${resp.status}\n${body}`);
  }
  logOk(`OK [${label}]: HTTP ${resp.status}`);
  return body;
}

function assertIncludes(haystack: string, needle: string, label: string): void {
  if (!haystack.includes(needle)) {
    throw new Error(`FAIL [${label}]: expected body to include '${needle}', got:\n${haystack}`);
  }
}

await waitForReady("caddy->vaelspire", `${CADDY_URL}/healthz`, CADDY_HOST);
await waitForReady("traefik->vaelspire", `${TRAEFIK_URL}/healthz`, TRAEFIK_HOST);
await waitForReady("vaelspire-api-app", `${API_APP_URL}/healthz`);

logInfo("--- 1. Sign in as bootstrapped admin via Caddy ---");
const adminCookie = await signIn(CADDY_URL, CADDY_HOST, "admin@vaelspire.local", "AdminPass123!");

logInfo("--- 2. Provision alice (ops group) and bob (billing-admin role) ---");
const alice = await apiJson<{ id: string }>(CADDY_URL, CADDY_HOST, adminCookie, "POST", "/scim/v2/Users", {
  userName: "alice@vaelspire.local",
  password: "AlicePass123!",
});
const bob = await apiJson<{ id: string }>(CADDY_URL, CADDY_HOST, adminCookie, "POST", "/scim/v2/Users", {
  userName: "bob@vaelspire.local",
  password: "BobPass123!",
});
const opsGroup = await apiJson<{ id: string }>(CADDY_URL, CADDY_HOST, adminCookie, "POST", "/admin/rbac/groups", {
  name: "ops",
});
await apiJson(CADDY_URL, CADDY_HOST, adminCookie, "POST", `/admin/rbac/groups/${opsGroup.id}/members/${alice.id}`);

const billRole = await apiJson<{ id: string }>(CADDY_URL, CADDY_HOST, adminCookie, "POST", "/admin/rbac/roles", {
  app_id: "billing",
  name: "billing-admin",
  description: "Billing access",
});
await apiJson(CADDY_URL, CADDY_HOST, adminCookie, "POST", `/admin/rbac/users/${bob.id}/roles/${billRole.id}`);

logInfo("--- 3. Register 3 protected apps in Vaelspire ---");
await apiJson(CADDY_URL, CADDY_HOST, adminCookie, "POST", "/admin/proxy/apps", {
  slug: "portal",
  name: "Company Portal",
  external_host: "portal.vaelspire.local",
  path_prefix: "/",
  required_roles: [],
  required_groups: [],
  skip_paths: ["/public"],
  upstream_url: "http://app-portal:8000",
  enabled: true,
});
await apiJson(CADDY_URL, CADDY_HOST, adminCookie, "POST", "/admin/proxy/apps", {
  slug: "grafana",
  name: "Grafana Observability",
  external_host: "grafana.vaelspire.local",
  path_prefix: "/",
  required_roles: [],
  required_groups: ["ops"],
  skip_paths: ["/healthz"],
  upstream_url: "http://app-grafana:8000",
  enabled: true,
});
await apiJson(CADDY_URL, CADDY_HOST, adminCookie, "POST", "/admin/proxy/apps", {
  slug: "billing",
  name: "Billing Console",
  external_host: "billing.vaelspire.local",
  path_prefix: "/",
  app_id: "billing",
  required_roles: ["billing-admin"],
  required_groups: [],
  skip_paths: [],
  upstream_url: "http://app-billing:8000",
  enabled: true,
});

const aliceCookie = await signIn(CADDY_URL, CADDY_HOST, "alice@vaelspire.local", "AlicePass123!");
const bobCookie = await signIn(CADDY_URL, CADDY_HOST, "bob@vaelspire.local", "BobPass123!");

logInfo("--- 4. Verify Caddy forward_auth across 3 apps ---");
await checkHttp("caddy unauth json portal", 401, CADDY_URL, "portal.vaelspire.local:18080", "/dashboard");
await checkHttp("caddy unauth html redirect", 302, CADDY_URL, "portal.vaelspire.local:18080", "/dashboard", undefined, "text/html");
assertIncludes(
  await checkHttp("caddy skip path /public", 200, CADDY_URL, "portal.vaelspire.local:18080", "/public"),
  '"x-vaelspire-auth-method": "public_skip"',
  "caddy skip path",
);
const caddyAlicePortal = await checkHttp("caddy alice portal", 200, CADDY_URL, "portal.vaelspire.local:18080", "/dashboard", aliceCookie);
assertIncludes(caddyAlicePortal, '"app": "portal"', "caddy alice portal app");
assertIncludes(caddyAlicePortal, '"x-vaelspire-email": "alice@vaelspire.local"', "caddy alice portal email");

const caddyAliceGrafana = await checkHttp("caddy alice grafana", 200, CADDY_URL, "grafana.vaelspire.local:18080", "/explore", aliceCookie);
assertIncludes(caddyAliceGrafana, '"x-vaelspire-groups": "ops"', "caddy alice grafana groups");
await checkHttp("caddy alice billing denied", 403, CADDY_URL, "billing.vaelspire.local:18080", "/invoices", aliceCookie);

await checkHttp("non-admin /admin/rbac/roles", 403, CADDY_URL, CADDY_HOST, "/admin/rbac/roles", aliceCookie);
await checkHttp("non-admin /admin/proxy/apps", 403, CADDY_URL, CADDY_HOST, "/admin/proxy/apps", aliceCookie);
await checkHttp("non-admin /scim/v2/Users", 403, CADDY_URL, CADDY_HOST, "/scim/v2/Users", aliceCookie);
assertIncludes(await checkHttp("vaelspire /readyz", 200, CADDY_URL, CADDY_HOST, "/readyz"), '"ready"', "/readyz");
const metrics = await checkHttp("vaelspire /metrics", 200, CADDY_URL, CADDY_HOST, "/metrics");
assertIncludes(metrics, "vaelspire_forward_auth_total", "/metrics");

const caddyBobBilling = await checkHttp("caddy bob billing", 200, CADDY_URL, "billing.vaelspire.local:18080", "/invoices", bobCookie);
assertIncludes(caddyBobBilling, '"x-vaelspire-roles": "billing:billing-admin"', "caddy bob billing roles");
await checkHttp("caddy bob grafana denied", 403, CADDY_URL, "grafana.vaelspire.local:18080", "/explore", bobCookie);

logInfo("--- 5. Verify Traefik forwardAuth across 3 apps ---");
await checkHttp("traefik unauth json portal", 401, TRAEFIK_URL, "portal.vaelspire.local:18081", "/dashboard");
await checkHttp("traefik unauth html redirect", 302, TRAEFIK_URL, "portal.vaelspire.local:18081", "/dashboard", undefined, "text/html");
assertIncludes(
  await checkHttp("traefik skip path /healthz", 200, TRAEFIK_URL, "grafana.vaelspire.local:18081", "/healthz"),
  '"x-vaelspire-auth-method": "public_skip"',
  "traefik skip path",
);
assertIncludes(
  await checkHttp("traefik alice grafana", 200, TRAEFIK_URL, "grafana.vaelspire.local:18081", "/dashboards", aliceCookie),
  '"x-vaelspire-groups": "ops"',
  "traefik alice grafana",
);
await checkHttp("traefik alice billing denied", 403, TRAEFIK_URL, "billing.vaelspire.local:18081", "/invoices", aliceCookie);
assertIncludes(
  await checkHttp("traefik bob billing", 200, TRAEFIK_URL, "billing.vaelspire.local:18081", "/invoices", bobCookie),
  '"x-vaelspire-roles": "billing:billing-admin"',
  "traefik bob billing",
);
await checkHttp("traefik bob grafana denied", 403, TRAEFIK_URL, "grafana.vaelspire.local:18081", "/dashboards", bobCookie);

logInfo("--- 6. Verify Embedded Outpost (/outpost/portal/hello) header stripping ---");
const outpostResp = await fetch(`${CADDY_URL}/outpost/portal/hello`, {
  headers: {
    Host: CADDY_HOST,
    Cookie: aliceCookie,
    "X-Vaelspire-Email": "spoof@evil.test",
  },
  allowPrivateIps: true,
  timeoutMs: 5000,
});
if (outpostResp.status !== 200) {
  throw new Error(`Outpost returned ${outpostResp.status}: ${outpostResp.text()}`);
}
const outpost = outpostResp.json<{ app?: string; path?: string; identity?: Record<string, string> }>();
if (outpost.app !== "portal" || outpost.path !== "/hello" || outpost.identity?.["x-vaelspire-email"] !== "alice@vaelspire.local") {
  throw new Error(`Unexpected outpost identity payload: ${JSON.stringify(outpost)}`);
}
logOk("OK [outpost portal]: verified identity and stripped spoofed header");

logInfo("--- 7. Verify vaelspire-api-app (Users/Groups/Roles/Permissions/Auth + Secret Report) ---");
const uiHome = await fetch(`${API_APP_URL}/`, { allowPrivateIps: true, timeoutMs: 5000 });
if (uiHome.status !== 200) throw new Error(`api-app / returned ${uiHome.status}`);
const unauthRep = await fetch(`${API_APP_URL}/api/secret-report`, { allowPrivateIps: true, timeoutMs: 5000 });
if (unauthRep.status !== 401) throw new Error(`api-app unauth secret-report returned ${unauthRep.status}`);

const charlie = await apiJson<{ id: string }>(API_APP_URL, undefined, adminCookie, "POST", "/api/users", {
  email: "charlie@vaelspire.local",
  password: "CharliePass123!",
});
const userListText = (await fetch(`${API_APP_URL}/api/users`, {
  headers: { Cookie: adminCookie },
  allowPrivateIps: true,
  timeoutMs: 5000,
})).text();
assertIncludes(userListText, "charlie@vaelspire.local", "api-app users list");

const charlieLogin = await fetch(`${API_APP_URL}/api/auth/login`, {
  method: "POST",
  json: { email: "charlie@vaelspire.local", password: "CharliePass123!" },
  allowPrivateIps: true,
  timeoutMs: 5000,
});
if (charlieLogin.status !== 200) throw new Error(`charlie login failed (${charlieLogin.status})`);
const charlieCookies = charlieLogin.headerValues("set-cookie");
const charlieCookie = `neotales.session=${extractCookie(charlieCookies, "neotales.session")}; neotales.csrf=${extractCookie(charlieCookies, "neotales.csrf")}`;

const beforeRole = await fetch(`${API_APP_URL}/api/secret-report`, {
  headers: { Cookie: charlieCookie },
  allowPrivateIps: true,
  timeoutMs: 5000,
});
if (beforeRole.status !== 403) throw new Error(`Expected 403 before role grant, got ${beforeRole.status}`);
logOk("OK [api-app before role]: HTTP 403");

const analysts = await apiJson<{ id: string }>(API_APP_URL, undefined, adminCookie, "POST", "/api/groups", { name: "analysts" });
const reportRole = await apiJson<{ id: string }>(API_APP_URL, undefined, adminCookie, "POST", "/api/roles", {
  name: "report-reader",
  description: "Read secret reports",
});
const reportPerm = await apiJson<{ id: string }>(API_APP_URL, undefined, adminCookie, "POST", "/api/permissions", {
  name: "reports:read",
  description: "Read permission",
});
await apiJson(API_APP_URL, undefined, adminCookie, "POST", `/api/roles/${reportRole.id}/permissions/${reportPerm.id}`);
await apiJson(API_APP_URL, undefined, adminCookie, "POST", `/api/groups/${analysts.id}/members/${charlie.id}`);
await apiJson(API_APP_URL, undefined, adminCookie, "POST", `/api/groups/${analysts.id}/roles/${reportRole.id}`);

const reportCookieResp = await fetch(`${API_APP_URL}/api/secret-report`, {
  headers: { Cookie: charlieCookie },
  allowPrivateIps: true,
  timeoutMs: 5000,
});
if (reportCookieResp.status !== 200) throw new Error(`secret-report session failed (${reportCookieResp.status})`);
const reportCookie = reportCookieResp.json<{ authorized_by?: string; groups?: string[]; roles?: string[]; permissions?: string[] }>();
if (
  reportCookie.authorized_by !== "session" ||
  !reportCookie.groups?.includes("analysts") ||
  !reportCookie.roles?.includes("report-reader") ||
  !reportCookie.permissions?.includes("reports:read")
) {
  throw new Error(`Unexpected session secret-report payload: ${JSON.stringify(reportCookie)}`);
}
logOk("OK [api-app session after group->role]: HTTP 200");

const keyRes = await apiJson<{ key?: string }>(API_APP_URL, undefined, charlieCookie, "POST", "/api/auth/api-keys", {
  user_id: charlie.id,
  scopes: ["reports:read"],
});
if (!keyRes.key) throw new Error("Missing API key from /api/auth/api-keys");

const bearerResp = await fetch(`${CADDY_URL}/api/secret-report`, {
  headers: {
    Host: "api-app.vaelspire.local:18080",
    Authorization: `Bearer ${keyRes.key}`,
  },
  allowPrivateIps: true,
  timeoutMs: 5000,
});
if (bearerResp.status !== 200) throw new Error(`Bearer report via Caddy failed (${bearerResp.status})`);
const bearerJson = bearerResp.json<{ authorized_by?: string; roles?: string[] }>();
if (bearerJson.authorized_by !== "api_key" || !bearerJson.roles?.includes("report-reader")) {
  throw new Error(`Unexpected bearer secret-report payload: ${JSON.stringify(bearerJson)}`);
}
logOk("OK [api-app bearer key via Caddy]: HTTP 200");
logOk("ALL DOCKER + CADDY + TRAEFIK + API-APP CHECKS PASSED");
