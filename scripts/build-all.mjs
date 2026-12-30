import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

function run(cmd, args, cwd, extraEnv = {}) {
  console.log(`\n==> [${path.basename(cwd)}] ${cmd} ${args.join(" ")}`);
  execFileSync(cmd, args, {
    cwd,
    stdio: "inherit",
    env: { ...process.env, ...extraEnv },
  });
}

// 1) Build .NET 11 CLI (Release)
run(
  "dotnet",
  ["build", "MerkleMountainRange.slnx", "-c", "Release"],
  path.join(root, "libs/MerkleMountainRange.NET"),
  { DOTNET_CLI_TELEMETRY_OPTOUT: "1", MSBUILDDISABLENODEREUSE: "1" },
);

// 2) Build TypeScript via tsup (invoke via Node directly to avoid Windows npm.cmd EINVAL)
const tsDir = path.join(root, "libs/MerkleMountainRange.TS");
const tsupBin = path.join(tsDir, "node_modules", "tsup", "dist", "cli-default.js");
run(process.execPath, [tsupBin], tsDir);

// 3) Build Rust CLI (Release)
run("cargo", ["build", "--release", "--bin", "vmmr"], path.join(root, "libs/MerkleMountainRange.RS"));

console.log("\nAll three implementations built successfully.");
