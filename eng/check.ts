import { bold } from "vael:ansi";
import { isNotFoundError, readTextFileSync } from "vael:fs";
import { join } from "vael:path";
import { envFlag, logInfo, logOk, repoRoot, runStep } from "./lib/standup.ts";

const root = repoRoot();
const skipUi = envFlag("SKIP_UI", false);
const skipRust = envFlag("SKIP_RUST", false);
const skipVjsTests = envFlag("SKIP_VJS_TESTS", false);
const runE2e = envFlag("RUN_E2E", false);

logInfo(`Running ${bold("Vaelspire")} repository verification gate...`);

const forbidFiles = [
  "crates/vaelspire/vaelspire-app/src/lib.rs",
  "crates/vaelspire/vaelspire-cli/src/lib.rs",
  "crates/vaelspire/vaelspire-cli/src/main.rs",
];
for (const rel of forbidFiles) {
  const full = join(root, rel);
  let source: string;
  try {
    source = readTextFileSync(full);
  } catch (err) {
    if (isNotFoundError(err)) {
      throw new Error(`Missing #![forbid(unsafe_code)] in ${rel}`);
    }
    throw err;
  }
  if (!source.includes("#![forbid(unsafe_code)]")) {
    throw new Error(`Missing #![forbid(unsafe_code)] in ${rel}`);
  }
}
logOk("Verified #![forbid(unsafe_code)] across workspace entrypoints");

if (!skipUi) {
  const uiDir = join(root, "ui");
  runStep("pnpm", ["run", "check"], uiDir);
  runStep("pnpm", ["run", "lint"], uiDir);
  runStep("pnpm", ["run", "test"], uiDir);
  runStep("pnpm", ["run", "build"], uiDir);
  logOk("SvelteKit UI check, lint, test & build passed");
}

if (!skipRust) {
  runStep("cargo", ["fmt", "--all", "--", "--check"], root);
  runStep("cargo", ["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"], root);
  runStep(
    "cargo",
    [
      "clippy",
      "-p",
      "vaelspire-app",
      "-p",
      "vaelspire-cli",
      "--all-targets",
      "--features",
      "passkey,embed-ui",
      "--",
      "-D",
      "warnings",
    ],
    root,
  );
  runStep("cargo", ["test", "--workspace"], root);
  runStep(
    "cargo",
    ["test", "-p", "vaelspire-app", "--features", "passkey,embed-ui"],
    root,
  );
  logOk("Rust fmt, clippy, and test suites passed");
}

if (!skipVjsTests) {
  runStep("vjs", ["test", "eng/standup.test.ts"], root);
  runStep("vjs", ["test", "eng/deploy.test.ts"], root);
  logOk("VaelJS unit test suites passed");
}

if (runE2e) {
  runStep("cargo", ["build", "-p", "vaelspire-cli", "--features", "passkey,embed-ui"], root);
  runStep("npx", ["playwright", "test", "--reporter=list"], join(root, "ui", "e2e"));
  logOk("Playwright E2E suite passed");
}

logOk("Vaelspire verification gate passed.");
