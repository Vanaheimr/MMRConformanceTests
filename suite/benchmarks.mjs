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

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-bench-"));
try {
  const logDir = path.join(tmp, "log-1000");
  const log = SecureLog.open(logDir);
  for (let i = 0; i < 1000; i++) {
    log.append(`benchmark-audit-entry-${i}-payload-data`);
  }
  log.close();

  const measure = (fn, runs = 3) => {
    const times = [];
    for (let i = 0; i < runs; i++) {
      const t0 = performance.now();
      fn();
      times.push(performance.now() - t0);
    }
    times.sort((a, b) => a - b);
    return times[Math.floor(times.length / 2)].toFixed(1);
  };

  console.log("# MMR Implementation Comparison Benchmark (CLI end-to-end, median of 3 runs, ms)\n");
  const header = `| Operation | ${impls.map((i) => i.label).join(" | ")} |`;
  const sep = `|---|${impls.map(() => "---:").join("|")}|`;
  console.log(header);
  console.log(sep);

  const row = (name, fnForImpl) => {
    const cells = impls.map((impl) => `${measure(() => fnForImpl(impl))} ms`);
    console.log(`| ${name} | ${cells.join(" | ")} |`);
  };

  row("`info` (1,000 entries)", (impl) => impl.runOk(["info", logDir, "--json"]));
  row("`verify` (1,000 entries)", (impl) => impl.runOk(["verify", logDir, "--json"]));

  for (const alg of ["ecdsa-p256", "ed25519", "ml-dsa-65", "slh-dsa-sha2-128f"]) {
    const privs = new Map();
    const pubs = new Map();
    const snaps = new Map();
    row(`\`keygen\` (${alg})`, (impl) => {
      const priv = path.join(tmp, `${alg}-${impl.id}.pem`);
      const pub = path.join(tmp, `${alg}-${impl.id}.pub.pem`);
      impl.runOk(["keygen", "--algorithm", alg, "--out", priv, "--pub", pub]);
      privs.set(impl.id, priv);
      pubs.set(impl.id, pub);
    });
    row(`\`sign\` (${alg})`, (impl) => {
      const snap = path.join(tmp, `${alg}-${impl.id}.snap`);
      impl.runOk(["sign", logDir, "--algorithm", alg, "--key", privs.get(impl.id), "--out", snap]);
      snaps.set(impl.id, snap);
    });
    row(`\`verify-snapshot\` (${alg})`, (impl) => {
      impl.runOk([
        "verify-snapshot",
        snaps.get(impl.id),
        "--public-key",
        pubs.get(impl.id),
        "--json",
      ]);
    });
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
