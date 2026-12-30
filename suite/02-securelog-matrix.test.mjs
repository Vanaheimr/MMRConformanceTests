import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  DefaultFrameFormat,
  FileMmrStore,
  MerkleMountainRange,
  SecureLog,
  Sha256MmrHasher,
} from "../libs/MerkleMountainRange.TS/dist/node/index.js";
import { discoverImplementations } from "./adapters.mjs";

const impls = discoverImplementations();

describe("02 - SecureLog Wire Format, Tamper Detection, Legacy & Power-Loss Recovery Matrix", () => {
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
          assert.equal(r.status, 1, `[${impl.id}] did not return exit code 1 on tampered ${targetFile}`);
          assert.equal(r.json.Verified, false, `[${impl.id}] Verified should be false on tampered ${targetFile}`);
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

  it("all implementations perform identical 3-file power-loss recovery", () => {
    // Prepare a snapshot of a crashed directory where log.idx is truncated mid-record
    // and mmr.dat has an incomplete peak rollup, then let EACH implementation recover its own copy!
    const templateDir = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-crash-tpl-"));
    try {
      let rootAt3;
      {
        const log = SecureLog.open(templateDir);
        for (let i = 0; i < 3; i++) {
          log.append(`ok-${i}`, { producerId: "cp1", producerSequence: BigInt(i) });
        }
        rootAt3 = Buffer.from(log.computeRoot()).toString("hex").toUpperCase();
        log.append("uncommitted-4", { producerId: "cp1", producerSequence: 3n });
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
          const ver = impl.runJson(["--json", "verify", copyDir]);
          assert.equal(ver.status, 0, `[${impl.id}] recovery verify failed: ${ver.stderr}`);
          assert.equal(ver.json.Verified, true);
          assert.equal(ver.json.EntriesChecked, 3, `[${impl.id}] recovered entry count`);
          assert.equal(ver.json.RecomputedRoot.toUpperCase(), rootAt3, `[${impl.id}] recovered root`);
        } finally {
          fs.rmSync(copyDir, { recursive: true, force: true });
        }
      }
    } finally {
      fs.rmSync(templateDir, { recursive: true, force: true });
    }
  });
});
