import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { discoverImplementations, REPO_ROOT } from "./adapters.mjs";

const vectorsPath = path.join(REPO_ROOT, "vectors/golden-vectors.json");
const vectors = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
const impls = discoverImplementations();

describe("01 - Golden Binary Test Vectors (All Implementations)", () => {
  it("discovers .NET, TypeScript, and Rust implementations", () => {
    const ids = impls.map((i) => i.id).sort();
    assert.deepEqual(ids, ["net", "rs", "ts"], `Expected net, rs, ts — found: ${ids.join(", ")}`);
  });

  it("all implementations pass their built-in selftest", () => {
    for (const impl of impls) {
      const res = impl.run(["selftest"]);
      assert.equal(res.status, 0, `[${impl.id}] selftest failed:\n${res.stdout}\n${res.stderr}`);
    }
  });

  it("all implementations verify ALL golden vector sections (positionMath, hashVectors, mmrRoots, wireFormats, hybridVector)", () => {
    for (const impl of impls) {
      const res = impl.runJson(["check-vectors", vectorsPath, "--json"]);
      assert.equal(
        res.status,
        0,
        `[${impl.id}] check-vectors failed:\n${res.stdout}\n${res.stderr}`,
      );
      assert.equal(res.json.Verified, true, `[${impl.id}] Verified should be true`);
      assert.ok(res.json.ChecksRun >= 80, `[${impl.id}] expected >= 80 checks, got ${res.json.ChecksRun}`);
      assert.deepEqual(res.json.Failures, [], `[${impl.id}] unexpected failures`);
    }
  });

  it("all implementations compute the exact golden root from frozen mmr.dat/log.dat/log.idx/producers.idx bytes", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-golden-"));
    try {
      const v = vectors.secureLogVector;
      fs.writeFileSync(path.join(dir, "mmr.dat"), Buffer.from(v.mmrDatHex, "hex"));
      fs.writeFileSync(path.join(dir, "log.dat"), Buffer.from(v.logDatHex, "hex"));
      fs.writeFileSync(path.join(dir, "log.idx"), Buffer.from(v.logIdxHex, "hex"));
      fs.writeFileSync(path.join(dir, "producers.idx"), Buffer.from(v.producersIdxHex, "hex"));

      for (const impl of impls) {
        const info = impl.runJson(["info", dir, "--json"]);
        assert.equal(info.status, 0, `[${impl.id}] info failed: ${info.stderr}`);
        assert.equal(info.json.Entries, v.entryCount, `[${impl.id}] Entries`);
        assert.equal(info.json.MmrSize, v.mmrSize, `[${impl.id}] MmrSize`);
        assert.equal(info.json.LeafCount, v.entryCount, `[${impl.id}] LeafCount`);
        assert.equal(info.json.FrameFormat, "default", `[${impl.id}] FrameFormat`);
        assert.equal(info.json.Root.toUpperCase(), v.root, `[${impl.id}] Root`);

        const ver = impl.runJson(["--json", "verify", dir]);
        assert.equal(ver.status, 0, `[${impl.id}] verify failed: ${ver.stderr}`);
        assert.equal(ver.json.Verified, true, `[${impl.id}] Verified`);
        assert.equal(ver.json.EntriesChecked, v.entryCount, `[${impl.id}] EntriesChecked`);
        assert.equal(ver.json.EntriesFailed, 0, `[${impl.id}] EntriesFailed`);
        assert.equal(ver.json.InternalConsistency, true, `[${impl.id}] InternalConsistency`);
        assert.equal(ver.json.RecomputedRoot.toUpperCase(), v.root, `[${impl.id}] RecomputedRoot`);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
