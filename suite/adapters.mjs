import { execFile, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "..");

const IS_WIN = process.platform === "win32";

export const STANDALONE_ALGORITHMS = [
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

export const HYBRID_ALGORITHMS = [
  "hybrid-ed25519-ml-dsa-44",
  "hybrid-ecdsa-p256-ml-dsa-44",
  "hybrid-ed25519-ml-dsa-65",
  "hybrid-ecdsa-p384-ml-dsa-65",
  "hybrid-ed448-ml-dsa-87",
  "hybrid-ecdsa-p521-ml-dsa-87",
  "hybrid-ed25519-slh-dsa-sha2-128f",
  "hybrid-ecdsa-p256-slh-dsa-sha2-128f",
];

export const ALL_ALGORITHMS = [...STANDALONE_ALGORITHMS, ...HYBRID_ALGORITHMS];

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
  const tsMain = path.join(REPO_ROOT, "libs/MerkleMountainRange.TS/dist/cli/main.js");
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

function parseJsonResult(id, r) {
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
      return parseJsonResult(id, this.run(args, options));
    },
    runAsync(args, options = {}) {
      return new Promise((resolve, reject) => {
        execFile(
          command,
          [...baseArgs, ...args],
          {
            encoding: "utf8",
            env: { ...process.env, ...extraEnv },
            timeout: options.timeoutMs ?? 120_000,
            maxBuffer: 16 * 1024 * 1024,
          },
          (err, stdout, stderr) => {
            if (err && typeof err.code !== "number") {
              // Real spawn error (ENOENT, timeout kill, etc.)
              if (err.killed || err.signal) {
                reject(err);
                return;
              }
            }
            const status = err ? (typeof err.code === "number" ? err.code : 1) : 0;
            resolve({
              status,
              stdout: stdout ?? "",
              stderr: stderr ?? "",
            });
          },
        );
      });
    },
    async runOkAsync(args, options = {}) {
      const r = await this.runAsync(args, options);
      if (r.status !== 0) {
        throw new Error(
          `[${id}] exited with ${r.status} for args ${JSON.stringify(args)}\nSTDOUT:\n${r.stdout}\nSTDERR:\n${r.stderr}`,
        );
      }
      return r;
    },
    async runJsonAsync(args, options = {}) {
      const r = await this.runAsync(args, options);
      return parseJsonResult(id, r);
    },
  };
}

export function findOpenSsl() {
  const res = spawnSync("openssl", ["version"], { encoding: "utf8" });
  if (res.error || res.status !== 0) return null;
  const version = (res.stdout ?? "").trim();
  const match = version.match(/OpenSSL\s+(\d+)\.(\d+)/i);
  const major = match ? Number(match[1]) : 0;
  const minor = match ? Number(match[2]) : 0;
  return {
    version,
    major,
    minor,
    supportsPqc: major > 3 || (major === 3 && minor >= 5),
  };
}

/**
 * Simple concurrency-bounded parallel map helper.
 */
export async function mapWithConcurrency(items, concurrency, fn) {
  const results = new Array(items.length);
  let nextIdx = 0;
  async function worker() {
    while (nextIdx < items.length) {
      const i = nextIdx++;
      results[i] = await fn(items[i], i);
    }
  }
  const count = Math.min(concurrency, items.length);
  await Promise.all(Array.from({ length: count }, () => worker()));
  return results;
}
