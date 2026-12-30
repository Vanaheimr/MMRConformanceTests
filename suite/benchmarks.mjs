import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { SecureLog } from "../libs/MerkleMountainRange.TS/dist/node/index.js";
import { discoverImplementations } from "./adapters.mjs";

const impls = discoverImplementations();
if (impls.length === 0) {
  console.error("No built implementations found. Run `npm run build-all` first.");
  process.exit(1);
}

const RUNS = Number(process.env.MMR_BENCH_RUNS ?? 5);
const WARMUP = Number(process.env.MMR_BENCH_WARMUP ?? 1);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-bench-"));
try {
  // Prepare 1,000-entry and 10,000-entry logs
  const log1k = path.join(tmp, "log-1000");
  {
    const log = SecureLog.open(log1k);
    for (let i = 0; i < 1000; i++) log.append(`benchmark-audit-entry-${i}-payload-data`);
    log.close();
  }

  const log10k = path.join(tmp, "log-10000");
  {
    const log = SecureLog.open(log10k);
    for (let i = 0; i < 10000; i++) log.appendNoFlush(`benchmark-10k-entry-${i}-payload-data`);
    log.flush();
    log.close();
  }

  const measure = (fn, runs = RUNS, warmup = WARMUP) => {
    for (let w = 0; w < warmup; w++) fn();
    const times = [];
    for (let i = 0; i < runs; i++) {
      const t0 = performance.now();
      fn();
      times.push(performance.now() - t0);
    }
    times.sort((a, b) => a - b);
    const median = times[Math.floor(times.length / 2)];
    const min = times[0];
    return { median, min };
  };

  console.log(
    `# MMR Comparative Benchmarks (CLI end-to-end, ${WARMUP} warmup + median of ${RUNS} runs, ms)\n`,
  );
  console.log(
    `> Platform: \`${process.platform}-${process.arch}\` | Node \`${process.version}\` | CPUs: ${os.cpus().length}× ${os.cpus()[0]?.model ?? "unknown"}\n`,
  );

  const printTable = (title, rows) => {
    console.log(`## ${title}\n`);
    const header = `| Operation | ${impls.map((i) => i.label).join(" | ")} |`;
    const sep = `|---|${impls.map(() => "---:").join("|")}|`;
    console.log(header);
    console.log(sep);
    for (const r of rows) {
      const cells = impls.map((impl) => {
        const { median } = measure(() => r.fn(impl), r.runs ?? RUNS, r.warmup ?? WARMUP);
        return `${median.toFixed(1)} ms`;
      });
      console.log(`| ${r.name} | ${cells.join(" | ")} |`);
    }
    console.log();
  };

  // 1) Baseline CLI startup & SecureLog operations
  const appendDirs = new Map();
  for (const impl of impls) {
    appendDirs.set(impl.id, path.join(tmp, `append-${impl.id}`));
  }

  printTable("1. CLI Startup & SecureLog Operations", [
    { name: "`--help` (process startup baseline)", fn: (impl) => impl.runOk(["--help"]) },
    {
      name: "`append` (1 entry + fsync)",
      fn: (impl) =>
        impl.runOk([
          "append",
          appendDirs.get(impl.id),
          "--data",
          "benchmark-single-append-payload",
          "--json",
        ]),
    },
    { name: "`info` (1,000 entries, read-only)", fn: (impl) => impl.runOk(["info", log1k, "--json"]) },
    {
      name: "`verify` (1,000 entries, full re-hash)",
      fn: (impl) => impl.runOk(["verify", log1k, "--json"]),
    },
    {
      name: "`verify` (10,000 entries, full re-hash)",
      fn: (impl) => impl.runOk(["verify", log10k, "--json"]),
      runs: 3,
    },
    { name: "`selftest` (built-in suite)", fn: (impl) => impl.runOk(["selftest"]), runs: 3 },
  ]);

  // 2) Classical, Post-Quantum & Hybrid Signing Operations
  const benchAlgs = [
    "ecdsa-p256",
    "ed25519",
    "ed448",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-sha2-128f",
    "hybrid-ed25519-ml-dsa-44",
    "hybrid-ed25519-ml-dsa-65",
    "hybrid-ecdsa-p384-ml-dsa-65",
    "hybrid-ed448-ml-dsa-87",
    "hybrid-ed25519-slh-dsa-sha2-128f",
  ];

  const sigRows = [];
  for (const alg of benchAlgs) {
    const privs = new Map();
    const pubs = new Map();
    const snaps = new Map();
    const isSlow = alg.includes("slh-dsa");
    const rCount = isSlow ? 3 : RUNS;

    sigRows.push({
      name: `\`keygen\` (\`${alg}\`)`,
      runs: rCount,
      fn: (impl) => {
        const priv = path.join(tmp, `${alg}-${impl.id}.pem`);
        const pub = path.join(tmp, `${alg}-${impl.id}.pub.pem`);
        impl.runOk(["keygen", "--algorithm", alg, "--out", priv, "--pub", pub]);
        privs.set(impl.id, priv);
        pubs.set(impl.id, pub);
      },
    });
    sigRows.push({
      name: `\`sign\` (\`${alg}\`)`,
      runs: rCount,
      fn: (impl) => {
        const snap = path.join(tmp, `${alg}-${impl.id}.snap`);
        impl.runOk([
          "sign",
          log1k,
          "--algorithm",
          alg,
          "--key",
          privs.get(impl.id),
          "--out",
          snap,
        ]);
        snaps.set(impl.id, snap);
      },
    });
    sigRows.push({
      name: `\`verify-snapshot\` (\`${alg}\`)`,
      runs: rCount,
      fn: (impl) => {
        impl.runOk([
          "verify-snapshot",
          snaps.get(impl.id),
          "--public-key",
          pubs.get(impl.id),
          "--json",
        ]);
      },
    });
  }

  printTable("2. Cryptographic Signing & Verification (Classical, Post-Quantum & Hybrid)", sigRows);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
