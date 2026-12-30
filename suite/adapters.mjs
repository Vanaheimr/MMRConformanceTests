import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "..");

const IS_WIN = process.platform === "win32";

export const ALL_ALGORITHMS = [
  "ecdsa-p256",
  "ecdsa-p384",
  "ecdsa-p521",
  "ed25519",
  "ed448",
  "ml-dsa-44",
  "ml-dsa-65",
  "ml-dsa-87",
  "slh-dsa-sha2-128s",
  "slh-dsa-sha2-128f",
  "slh-dsa-sha2-192s",
  "slh-dsa-sha2-192f",
  "slh-dsa-sha2-256s",
  "slh-dsa-sha2-256f",
];

/**
 * Discovers the CLI command + base arguments for each implementation.
 */
export function discoverImplementations() {
  const impls = [];

  // 1) .NET 11
  const netRelDll = path.join(
    REPO_ROOT,
    "libs/MerkleMountainRange.NET/MerkleMountainRange_CLI/bin/Release/net11.0/MerkleMountainRange_CLI.dll",
  );
  const netDbgDll = path.join(
    REPO_ROOT,
    "libs/MerkleMountainRange.NET/MerkleMountainRange_CLI/bin/Debug/net11.0/MerkleMountainRange_CLI.dll",
  );
  const netDll = fs.existsSync(netRelDll) ? netRelDll : fs.existsSync(netDbgDll) ? netDbgDll : null;
  if (netDll) {
    impls.push(
      createAdapter("net", "C# / .NET 11", "dotnet", [netDll], {
        DOTNET_CLI_TELEMETRY_OPTOUT: "1",
        DOTNET_NOLOGO: "1",
      }),
    );
  }

  // 2) TypeScript / Node.js
  const tsMain = path.join(REPO_ROOT, "libs/MerkleMountainRange.TS/dist/src/cli/main.js");
  if (fs.existsSync(tsMain)) {
    impls.push(createAdapter("ts", "TypeScript / Node.js", process.execPath, [tsMain], {}));
  }

  // 3) Rust
  const exe = IS_WIN ? "vmmr.exe" : "vmmr";
  const rsRel = path.join(REPO_ROOT, "libs/MerkleMountainRange.RS/target/release", exe);
  const rsDbg = path.join(REPO_ROOT, "libs/MerkleMountainRange.RS/target/debug", exe);
  const rsBin = fs.existsSync(rsRel) ? rsRel : fs.existsSync(rsDbg) ? rsDbg : null;
  if (rsBin) {
    impls.push(createAdapter("rs", "Rust", rsBin, [], {}));
  }

  return impls;
}

function createAdapter(id, label, command, baseArgs, extraEnv) {
  return {
    id,
    label,
    command,
    baseArgs,
    run(args, options = {}) {
      const res = spawnSync(command, [...baseArgs, ...args], {
        encoding: "utf8",
        env: { ...process.env, ...extraEnv },
        timeout: options.timeoutMs ?? 120_000,
      });
      if (res.error) throw res.error;
      return {
        status: res.status ?? -1,
        stdout: res.stdout ?? "",
        stderr: res.stderr ?? "",
      };
    },
    runOk(args, options = {}) {
      const r = this.run(args, options);
      if (r.status !== 0) {
        throw new Error(
          `[${id}] exited with ${r.status} for args ${JSON.stringify(args)}\nSTDOUT:\n${r.stdout}\nSTDERR:\n${r.stderr}`,
        );
      }
      return r;
    },
    runJson(args, options = {}) {
      const r = this.run(args, options);
      let json = null;
      if (r.stdout.trim().length > 0) {
        try {
          json = JSON.parse(r.stdout);
        } catch (err) {
          throw new Error(
            `[${id}] invalid JSON output (rc=${r.status}): ${err.message}\nSTDOUT:\n${r.stdout}\nSTDERR:\n${r.stderr}`,
          );
        }
      }
      return { ...r, json };
    },
  };
}

export function findOpenSsl() {
  const res = spawnSync("openssl", ["version"], { encoding: "utf8" });
  if (res.error || res.status !== 0) return null;
  return { version: (res.stdout ?? "").trim() };
}
