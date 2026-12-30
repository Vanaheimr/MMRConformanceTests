import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { SecureLog } from "../libs/MerkleMountainRange.TS/dist/node/index.js";
import { discoverImplementations } from "./adapters.mjs";

const impls = discoverImplementations();

/**
 * Deterministic PRNG (Mulberry32) so differential fuzzing is 100% reproducible across CI runs.
 */
function createRng(seed) {
  let state = seed >>> 0;
  return {
    nextU32() {
      state = (state + 0x6d2b79f5) >>> 0;
      let t = Math.imul(state ^ (state >>> 15), 1 | state);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0);
    },
    int(min, maxInclusive) {
      return min + (this.nextU32() % (maxInclusive - min + 1));
    },
    bytes(len) {
      const out = Buffer.alloc(len);
      for (let i = 0; i < len; i++) out[i] = this.nextU32() & 0xff;
      return out;
    },
  };
}

describe("06 - Differential Fuzzing Across .NET, TypeScript, and Rust", () => {
  it("differential crash-recovery fuzzing: randomized log/idx/mmr/producers corruptions recover to identical entry count & root across all 3 implementations", () => {
    const rng = createRng(0x56485201); // "VHR\x01"
    const iterations = 12;

    for (let iter = 0; iter < iterations; iter++) {
      const tplDir = fs.mkdtempSync(path.join(os.tmpdir(), `mmr-fuzz-rec-${iter}-`));
      try {
        const entryCount = rng.int(4, 16);
        const log = SecureLog.open(tplDir);
        for (let i = 0; i < entryCount; i++) {
          const payloadLen = rng.int(1, 96);
          const payload = rng.bytes(payloadLen).toString("hex");
          log.append(payload, {
            producerId: `p${rng.int(0, 3)}`,
            producerSequence: BigInt(iter * 100 + i),
          });
        }
        log.close();

        // Inject a randomized crash pattern (trailing garbage or truncation on log.dat / log.idx / mmr.dat / producers.idx)
        const mode = iter % 4;
        if (mode === 0) {
          // Truncate log.idx mid-record and append random garbage to mmr.dat
          const idxPath = path.join(tplDir, "log.idx");
          const keep = rng.int(1, entryCount - 1);
          fs.truncateSync(idxPath, keep * 8 + rng.int(1, 7));
          fs.appendFileSync(path.join(tplDir, "mmr.dat"), rng.bytes(rng.int(1, 45)));
        } else if (mode === 1) {
          // Truncate log.dat mid-payload of last entry
          const logPath = path.join(tplDir, "log.dat");
          const sz = fs.statSync(logPath).size;
          fs.truncateSync(logPath, Math.max(16, sz - rng.int(1, 20)));
        } else if (mode === 2) {
          // Truncate mmr.dat to a random invalid mid-rollup size + corrupt producers.idx tail
          const mmrPath = path.join(tplDir, "mmr.dat");
          const mmrSz = fs.statSync(mmrPath).size;
          const cut = rng.int(1, Math.min(80, mmrSz - 16));
          fs.truncateSync(mmrPath, mmrSz - cut);
          fs.appendFileSync(path.join(tplDir, "producers.idx"), rng.bytes(rng.int(1, 11)));
        } else {
          // Append trailing uncommitted bytes to log.dat + partial idx + partial producers.idx
          fs.appendFileSync(path.join(tplDir, "log.dat"), rng.bytes(rng.int(3, 50)));
          fs.appendFileSync(path.join(tplDir, "log.idx"), rng.bytes(rng.int(1, 7)));
          fs.appendFileSync(path.join(tplDir, "producers.idx"), rng.bytes(rng.int(1, 9)));
        }

        const outcomes = [];
        for (const impl of impls) {
          const copyDir = fs.mkdtempSync(path.join(os.tmpdir(), `mmr-fuzz-rec-${iter}-${impl.id}-`));
          try {
            for (const f of ["mmr.dat", "log.dat", "log.idx", "producers.idx"]) {
              const src = path.join(tplDir, f);
              if (fs.existsSync(src)) fs.copyFileSync(src, path.join(copyDir, f));
            }
            const res = impl.runJson(["--json", "verify", copyDir, "--recover"]);
            assert.equal(
              res.status,
              0,
              `[iter ${iter} mode ${mode}] [${impl.id}] recover failed: ${res.stderr}`,
            );
            assert.equal(res.json.Verified, true);
            outcomes.push({
              id: impl.id,
              entries: res.json.EntriesChecked,
              root: res.json.RecomputedRoot.toUpperCase(),
            });
          } finally {
            fs.rmSync(copyDir, { recursive: true, force: true });
          }
        }

        // Differential oracle: ALL implementations MUST agree bit-for-bit on recovered entries & root!
        for (const o of outcomes.slice(1)) {
          assert.equal(
            o.entries,
            outcomes[0].entries,
            `[iter ${iter} mode ${mode}] entry count divergence: ${outcomes[0].id}=${outcomes[0].entries} vs ${o.id}=${o.entries}`,
          );
          assert.equal(
            o.root,
            outcomes[0].root,
            `[iter ${iter} mode ${mode}] root divergence: ${outcomes[0].id}=${outcomes[0].root} vs ${o.id}=${o.root}`,
          );
        }
      } finally {
        fs.rmSync(tplDir, { recursive: true, force: true });
      }
    }
  });

  it("differential adversarial parser fuzzing: malformed snapshots & ERS DER never crash any implementation and are rejected identically", () => {
    const rng = createRng(0xdeadbeef);
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-fuzz-parse-"));
    try {
      // Generate a valid keypair + valid snapshot to mutate
      const privPath = path.join(tmp, "k.pem");
      const pubPath = path.join(tmp, "k.pub.pem");
      const logDir = path.join(tmp, "log");
      const validSnap = path.join(tmp, "valid.snap");

      const log = SecureLog.open(logDir);
      log.append("fuzz-seed-entry");
      log.close();

      impls[0].runOk(["keygen", "--algorithm", "ed25519", "--out", privPath, "--pub", pubPath]);
      impls[0].runOk([
        "sign",
        logDir,
        "--algorithm",
        "ed25519",
        "--key",
        privPath,
        "--out",
        validSnap,
      ]);
      const validBytes = fs.readFileSync(validSnap);

      // 1) Adversarial SignedSnapshot corpus (random bytes, truncations, length overflows, trailing bytes, bit flips)
      const snapCorpus = [
        Buffer.alloc(0),
        Buffer.from("VHRSGN01"),
        Buffer.concat([validBytes, Buffer.from([0x00])]), // trailing byte
        validBytes.subarray(0, validBytes.length - 1), // truncated
        Buffer.concat([Buffer.from("VHRSGN01"), Buffer.from([0x7f, 0xff, 0xff, 0xff])]), // huge len
        ...Array.from({ length: 10 }, () => {
          const mut = Buffer.from(validBytes);
          const flips = rng.int(1, 4);
          for (let f = 0; f < flips; f++) {
            mut[rng.int(0, mut.length - 1)] ^= 1 << rng.int(0, 7);
          }
          return mut;
        }),
        ...Array.from({ length: 5 }, () => rng.bytes(rng.int(1, 200))),
      ];

      for (let i = 0; i < snapCorpus.length; i++) {
        const fpath = path.join(tmp, `bad-snap-${i}.bin`);
        fs.writeFileSync(fpath, snapCorpus[i]);
        for (const impl of impls) {
          const res = impl.run(["verify-snapshot", fpath, "--public-key", pubPath]);
          // Must cleanly exit with 1 or 2 — NEVER 0 (false accept) and NEVER panic/signal crash (>2 or <0)!
          assert.ok(
            res.status === 1 || res.status === 2,
            `[snap ${i}] [${impl.id}] unexpected exit status ${res.status}\nSTDOUT:${res.stdout}\nSTDERR:${res.stderr}`,
          );
        }
      }

      // 2) Adversarial DER / ERS corpus (deep nesting, bad lengths, truncated sequences, random bytes)
      let deepDer = Buffer.from([0x04, 0x01, 0x42]);
      for (let d = 0; d < 120; d++) {
        deepDer = Buffer.concat([
          Buffer.from([0x30, 0x82, (deepDer.length >> 8) & 0xff, deepDer.length & 0xff]),
          deepDer,
        ]);
      }
      const ersCorpus = [
        Buffer.alloc(0),
        Buffer.from([0x30, 0x00]),
        Buffer.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xff]),
        deepDer,
        ...Array.from({ length: 8 }, () => rng.bytes(rng.int(2, 180))),
      ];

      for (let i = 0; i < ersCorpus.length; i++) {
        const fpath = path.join(tmp, `bad-ers-${i}.der`);
        fs.writeFileSync(fpath, ersCorpus[i]);
        for (const impl of impls) {
          const res = impl.run(["ers", "verify", fpath, "--data", validSnap]);
          assert.ok(
            res.status === 1 || res.status === 2,
            `[ers ${i}] [${impl.id}] unexpected exit status ${res.status}\nSTDOUT:${res.stdout}\nSTDERR:${res.stderr}`,
          );
        }
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
