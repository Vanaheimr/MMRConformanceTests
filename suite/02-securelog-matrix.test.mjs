import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  DefaultFrameFormat,
  FileMmrStore,
  MerkleMountainRange,
  RotatingSecureLog,
  SecureLog,
  Sha256MmrHasher,
} from "../libs/MerkleMountainRange.TS/dist/node/index.js";
import { discoverImplementations } from "./adapters.mjs";

const impls = discoverImplementations();

describe("02 - SecureLog Wire Format, Read-Only Safety, N×N Append, Rotation & Recovery Matrix", () => {
  it("all implementations fail cleanly on missing directories without creating empty logs (info/verify/verify-chain)", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-missing-"));
    try {
      for (const impl of impls) {
        const missingDir = path.join(tmp, `nonexistent-${impl.id}`);
        const rInfo = impl.run(["info", missingDir, "--json"]);
        assert.notEqual(rInfo.status, 0, `[${impl.id}] info should fail on missing dir`);
        assert.equal(
          fs.existsSync(missingDir),
          false,
          `[${impl.id}] info must NOT create missing directory`,
        );

        const rVer = impl.run(["verify", missingDir, "--json"]);
        assert.notEqual(rVer.status, 0, `[${impl.id}] verify should fail on missing dir`);
        assert.equal(
          fs.existsSync(missingDir),
          false,
          `[${impl.id}] verify must NOT create missing directory`,
        );

        const rChain = impl.run(["verify-chain", missingDir, "--json"]);
        assert.notEqual(rChain.status, 0, `[${impl.id}] verify-chain should fail on missing dir`);
        assert.equal(
          fs.existsSync(missingDir),
          false,
          `[${impl.id}] verify-chain must NOT create missing directory`,
        );
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("N×N cross-implementation SecureLog append & replay protection (each impl appends to the same log)", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-nxn-append-"));
    try {
      let expectedEntries = 0;
      let lastRoot = "";

      // Round-robin appends across .NET -> TS -> Rust (twice)
      for (let round = 0; round < 2; round++) {
        for (const impl of impls) {
          const seq = round * 10 + impls.indexOf(impl);
          const res = impl.runJson([
            "append",
            dir,
            "--data",
            `cross-entry-r${round}-${impl.id}`,
            "--producer",
            `prod-${impl.id}`,
            "--seq",
            String(seq),
            "--json",
          ]);
          assert.equal(res.status, 0, `[${impl.id}] append failed: ${res.stderr}`);
          assert.equal(res.json.LeafIndex, expectedEntries);
          expectedEntries++;
          assert.equal(res.json.LeafCount, expectedEntries);
          lastRoot = res.json.Root.toUpperCase();

          // Replay same (producer, seq) via EVERY other implementation -> idempotent, count unchanged!
          const nextImpl = impls[(impls.indexOf(impl) + 1) % impls.length];
          const dup = nextImpl.runJson([
            "append",
            dir,
            "--data",
            `cross-entry-r${round}-${impl.id}`,
            "--producer",
            `prod-${impl.id}`,
            "--seq",
            String(seq),
            "--json",
          ]);
          assert.equal(dup.status, 0, `[${nextImpl.id}] idempotent replay failed: ${dup.stderr}`);
          assert.equal(dup.json.LeafIndex, expectedEntries - 1);
          assert.equal(dup.json.LeafCount, expectedEntries);
          assert.equal(dup.json.Root.toUpperCase(), lastRoot);
        }
      }

      // Every implementation verifies identical final root
      for (const impl of impls) {
        const ver = impl.runJson(["--json", "verify", dir]);
        assert.equal(ver.status, 0, `[${impl.id}] final verify failed: ${ver.stderr}`);
        assert.equal(ver.json.Verified, true);
        assert.equal(ver.json.EntriesChecked, expectedEntries);
        assert.equal(ver.json.RecomputedRoot.toUpperCase(), lastRoot);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("all implementations detect 1-bit tampering in log.dat and mmr.dat identically", () => {
    for (const targetFile of ["log.dat", "mmr.dat"]) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), `mmr-conf-tamper-${targetFile}-`));
      try {
        const log = SecureLog.open(dir);
        for (let i = 0; i < 12; i++) log.append(`audit-event-${i}`);
        log.close();

        // Baseline: all implementations verify OK
        for (const impl of impls) {
          const r = impl.runJson(["--json", "verify", dir]);
          assert.equal(r.status, 0, `[${impl.id}] baseline verify failed`);
          assert.equal(r.json.Verified, true);
        }

        // Flip 1 bit in targetFile
        const filePath = path.join(dir, targetFile);
        const raw = fs.readFileSync(filePath);
        raw[raw.length - 1] ^= 0x01;
        fs.writeFileSync(filePath, raw);

        // Every implementation must reject with exit code 1 and Verified=false
        for (const impl of impls) {
          const r = impl.runJson(["--json", "verify", dir]);
          assert.equal(
            r.status,
            1,
            `[${impl.id}] did not return exit code 1 on tampered ${targetFile}`,
          );
          assert.equal(
            r.json.Verified,
            false,
            `[${impl.id}] Verified should be false on tampered ${targetFile}`,
          );
        }
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("all implementations read and verify legacy preamble-less log.dat identically", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-legacy-"));
    try {
      const hasher = new Sha256MmrHasher();
      const payload0 = Buffer.from("legacy-v0-entry", "utf8");
      const frame0 = new Uint8Array(DefaultFrameFormat.instance.headerSize + payload0.length);
      DefaultFrameFormat.instance.encodeHeader(frame0, 1_700_000_000_000_000n, payload0.length);
      frame0.set(payload0, DefaultFrameFormat.instance.headerSize);

      fs.writeFileSync(path.join(dir, "log.dat"), frame0);
      fs.writeFileSync(path.join(dir, "log.idx"), new Uint8Array(8));
      const store = FileMmrStore.open(path.join(dir, "mmr.dat"), hasher.hashSize);
      const mmr = new MerkleMountainRange(store, hasher);
      const expectedRoot = Buffer.from(mmr.append(frame0).root).toString("hex").toUpperCase();
      mmr.close();

      for (const impl of impls) {
        const ver = impl.runJson(["--json", "verify", dir]);
        assert.equal(ver.status, 0, `[${impl.id}] legacy verify failed: ${ver.stderr}`);
        assert.equal(ver.json.Verified, true);
        assert.equal(ver.json.EntriesChecked, 1);
        assert.equal(ver.json.RecomputedRoot.toUpperCase(), expectedRoot);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("all implementations perform identical 3-file power-loss recovery (incl. truncated payload) with --recover without mutating on read-only verify", () => {
    const templateDir = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-crash-tpl-"));
    try {
      let rootAt3;
      {
        const log = SecureLog.open(templateDir);
        for (let i = 0; i < 3; i++) {
          log.append(`ok-${i}`, { producerId: "cp1", producerSequence: BigInt(i) });
        }
        rootAt3 = Buffer.from(log.computeRoot()).toString("hex").toUpperCase();
        log.append("uncommitted-4-with-longer-payload", {
          producerId: "cp1",
          producerSequence: 3n,
        });
        log.close();
      }
      // Simulate crash: log.idx truncated to 3*8 + 3 partial bytes, mmr.dat has 17 extra trailing bytes
      fs.truncateSync(path.join(templateDir, "log.idx"), 3 * 8 + 3);
      fs.appendFileSync(path.join(templateDir, "mmr.dat"), Buffer.alloc(17, 0xaa));

      for (const impl of impls) {
        const copyDir = fs.mkdtempSync(path.join(os.tmpdir(), `mmr-conf-crash-${impl.id}-`));
        try {
          for (const f of ["mmr.dat", "log.dat", "log.idx", "producers.idx"]) {
            fs.copyFileSync(path.join(templateDir, f), path.join(copyDir, f));
          }
          const origMmrLen = fs.statSync(path.join(copyDir, "mmr.dat")).size;
          const origIdxLen = fs.statSync(path.join(copyDir, "log.idx")).size;

          // Read-only verify MUST NOT mutate files on disk
          impl.run(["--json", "verify", copyDir]);
          assert.equal(
            fs.statSync(path.join(copyDir, "mmr.dat")).size,
            origMmrLen,
            `[${impl.id}] read-only verify mutated mmr.dat`,
          );
          assert.equal(
            fs.statSync(path.join(copyDir, "log.idx")).size,
            origIdxLen,
            `[${impl.id}] read-only verify mutated log.idx`,
          );

          // Explicit --recover performs identical 3-file recovery
          const ver = impl.runJson(["--json", "verify", copyDir, "--recover"]);
          assert.equal(ver.status, 0, `[${impl.id}] recovery verify failed: ${ver.stderr}`);
          assert.equal(ver.json.Verified, true);
          assert.equal(ver.json.EntriesChecked, 3, `[${impl.id}] recovered entry count`);
          assert.equal(ver.json.RecomputedRoot.toUpperCase(), rootAt3, `[${impl.id}] recovered root`);
        } finally {
          fs.rmSync(copyDir, { recursive: true, force: true });
        }
      }

      // Also test truncated payload in log.dat (while log.idx & mmr.dat have 4 entries)
      const truncTpl = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-trunc-payload-"));
      try {
        let rootAt3b;
        {
          const log = SecureLog.open(truncTpl);
          for (let i = 0; i < 3; i++) log.append(`ok-p-${i}`);
          rootAt3b = Buffer.from(log.computeRoot()).toString("hex").toUpperCase();
          log.append("this-payload-gets-cut-in-half-mid-write");
          log.close();
        }
        const logPath = path.join(truncTpl, "log.dat");
        fs.truncateSync(logPath, fs.statSync(logPath).size - 10);

        for (const impl of impls) {
          const cDir = fs.mkdtempSync(path.join(os.tmpdir(), `mmr-conf-trunc-${impl.id}-`));
          try {
            for (const f of ["mmr.dat", "log.dat", "log.idx"]) {
              fs.copyFileSync(path.join(truncTpl, f), path.join(cDir, f));
            }
            const ver = impl.runJson(["--json", "verify", cDir, "--recover"]);
            assert.equal(
              ver.status,
              0,
              `[${impl.id}] truncated-payload recovery failed: ${ver.stderr}`,
            );
            assert.equal(ver.json.Verified, true);
            assert.equal(ver.json.EntriesChecked, 3);
            assert.equal(ver.json.RecomputedRoot.toUpperCase(), rootAt3b);
          } finally {
            fs.rmSync(cDir, { recursive: true, force: true });
          }
        }
      } finally {
        fs.rmSync(truncTpl, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(templateDir, { recursive: true, force: true });
    }
  });

  it("all implementations verify RotatingSecureLog chains and reject middle-segment deletion", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-rot-"));
    try {
      const rot = RotatingSecureLog.open(dir, { policy: { maxEntriesPerSegment: 3 } });
      for (let i = 0; i < 8; i++) rot.append(`rot-entry-${i}`);
      rot.close();

      // All implementations verify intact 3-segment chain
      for (const impl of impls) {
        const res = impl.runJson(["verify-chain", dir, "--json"]);
        assert.equal(res.status, 0, `[${impl.id}] verify-chain failed: ${res.stderr}`);
        assert.equal(res.json.Verified, true);
        assert.ok(res.json.SegmentCount >= 3);
      }

      // Delete middle segment seg-000001 -> EVERY implementation MUST reject!
      fs.rmSync(path.join(dir, "seg-000001"), { recursive: true, force: true });
      for (const impl of impls) {
        const res = impl.runJson(["verify-chain", dir, "--json"]);
        assert.equal(
          res.status,
          1,
          `[${impl.id}] failed to reject middle-segment deletion in RotatingSecureLog!`,
        );
        assert.equal(res.json.Verified, false);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("N×N cross-implementation CLI prove & verify-proof (inclusion, historical inclusion, consistency, tamper rejection)", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-proofs-"));
    try {
      const logDir = path.join(tmp, "log");
      const log = SecureLog.open(logDir);
      let snapAt5;
      for (let i = 0; i < 12; i++) {
        log.append(`proof-event-${i}`);
        if (i === 4) snapAt5 = log.currentSnapshot();
      }
      const snapAt12 = log.currentSnapshot();
      log.close();

      const root5 = Buffer.from(snapAt5.root).toString("hex").toUpperCase();
      const root12 = Buffer.from(snapAt12.root).toString("hex").toUpperCase();

      for (const producer of impls) {
        // 1) Current inclusion proof (leaf 7 at current size)
        const incPath = path.join(tmp, `inc-${producer.id}.json`);
        producer.runOk(["prove", logDir, "--leaf", "7", "--out", incPath]);

        // 2) Historical inclusion proof (leaf 2 at historical size of 5 leaves)
        const histPath = path.join(tmp, `hist-${producer.id}.json`);
        producer.runOk([
          "prove",
          logDir,
          "--leaf",
          "2",
          "--at-size",
          String(snapAt5.mmrSize),
          "--out",
          histPath,
        ]);

        // 3) Consistency proof (size at 5 leaves -> current size at 12 leaves)
        const consPath = path.join(tmp, `cons-${producer.id}.json`);
        producer.runOk([
          "prove",
          logDir,
          "--consistency",
          "--from-size",
          String(snapAt5.mmrSize),
          "--to-size",
          String(snapAt12.mmrSize),
          "--out",
          consPath,
        ]);

        // Every consumer verifies all 3 proofs completely offline!
        for (const consumer of impls) {
          const rInc = consumer.runJson(["verify-proof", incPath, "--root", root12, "--json"]);
          assert.equal(rInc.status, 0, `[inc ${producer.id}->${consumer.id}] ${rInc.stderr}`);
          assert.equal(rInc.json.Verified, true);
          assert.equal(rInc.json.Type, "inclusion");
          assert.equal(rInc.json.LeafIndex, 7);

          const rHist = consumer.runJson(["verify-proof", histPath, "--root", root5, "--json"]);
          assert.equal(rHist.status, 0, `[hist ${producer.id}->${consumer.id}] ${rHist.stderr}`);
          assert.equal(rHist.json.Verified, true);
          assert.equal(rHist.json.LeafIndex, 2);

          const rCons = consumer.runJson([
            "verify-proof",
            consPath,
            "--old-root",
            root5,
            "--new-root",
            root12,
            "--json",
          ]);
          assert.equal(rCons.status, 0, `[cons ${producer.id}->${consumer.id}] ${rCons.stderr}`);
          assert.equal(rCons.json.Verified, true);
          assert.equal(rCons.json.Type, "consistency");

          // Negative check: wrong root MUST fail!
          const rBad = consumer.runJson(["verify-proof", incPath, "--root", root5, "--json"]);
          assert.equal(rBad.status, 1, `[bad-root ${producer.id}->${consumer.id}] should fail`);
          assert.equal(rBad.json.Verified, false);
        }
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
