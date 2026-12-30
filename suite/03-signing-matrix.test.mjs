import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { SecureLog } from "../libs/MerkleMountainRange.TS/dist/node/index.js";
import {
  ALL_ALGORITHMS,
  discoverImplementations,
  HYBRID_ALGORITHMS,
  mapWithConcurrency,
} from "./adapters.mjs";

const impls = discoverImplementations();
const CONCURRENCY = Math.max(2, Math.min(os.cpus().length, 6));

describe("03 - Full N x N x 22 Cryptographic Signing & Verification Matrix (14 Standalone + 8 Hybrid)", () => {
  let tmp;
  let logDir;
  let expectedRoot;

  before(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-sign-"));
    logDir = path.join(tmp, "log");
    const log = SecureLog.open(logDir);
    for (let i = 0; i < 11; i++) log.append(`sig-event-${i}`);
    expectedRoot = Buffer.from(log.computeRoot()).toString("hex").toUpperCase();
    log.close();
  });

  after(() => {
    if (tmp) fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
  });

  for (const alg of ALL_ALGORITHMS) {
    const isHybrid = HYBRID_ALGORITHMS.includes(alg);

    it(`[${alg}] N×N keygen, sign, verify, tamper rejection, and PKCS#8 cross-load across .NET, TS, and Rust`, async () => {
      // 1) Generate & sign in parallel across producers
      await mapWithConcurrency(impls, CONCURRENCY, async (producer) => {
        const privPath = path.join(tmp, `${alg}-${producer.id}.pem`);
        const pubPath = path.join(tmp, `${alg}-${producer.id}.pub.pem`);
        const snapPath = path.join(tmp, `${alg}-${producer.id}.snap`);

        await producer.runOkAsync(["keygen", "--algorithm", alg, "--out", privPath, "--pub", pubPath]);
        await producer.runOkAsync([
          "sign",
          logDir,
          "--algorithm",
          alg,
          "--key",
          privPath,
          "--signer-id",
          `conformance-${producer.id}`,
          "--operator",
          "alice@vanaheimr",
          "--attr",
          `producer=${producer.id}`,
          "--attr",
          `algorithm=${alg}`,
          "--out",
          snapPath,
        ]);
      });

      // 2) Cross-verify every producer's snapshot with every consumer
      const pairs = [];
      for (const producer of impls) {
        for (const consumer of impls) {
          pairs.push({ producer, consumer });
        }
      }

      await mapWithConcurrency(pairs, CONCURRENCY, async ({ producer, consumer }) => {
        const pubPath = path.join(tmp, `${alg}-${producer.id}.pub.pem`);
        const snapPath = path.join(tmp, `${alg}-${producer.id}.snap`);

        const ver = await consumer.runJsonAsync([
          "--json",
          "verify",
          logDir,
          "--snapshot",
          snapPath,
          "--public-key",
          pubPath,
        ]);
        assert.equal(
          ver.status,
          0,
          `[${alg}] ${producer.id} -> ${consumer.id} verify failed:\n${ver.stdout}\n${ver.stderr}`,
        );
        assert.equal(ver.json.Verified, true);
        assert.equal(ver.json.RecomputedRoot.toUpperCase(), expectedRoot);
        assert.equal(ver.json.SnapshotCheck.RootMatches, true);
        assert.equal(ver.json.SnapshotCheck.LocalSignatureValid, true);

        const vs = await consumer.runJsonAsync([
          "verify-snapshot",
          "--json",
          snapPath,
          "--public-key",
          pubPath,
        ]);
        assert.equal(
          vs.status,
          0,
          `[${alg}] ${producer.id} -> ${consumer.id} verify-snapshot failed:\n${vs.stdout}\n${vs.stderr}`,
        );
        assert.equal(vs.json.Verified, true);
        assert.equal(vs.json.SignerId, `conformance-${producer.id}`);
        assert.equal(vs.json.Root.toUpperCase(), expectedRoot);
        assert.equal(vs.json.Attributes.producer, producer.id);
        assert.equal(vs.json.Attributes.algorithm, alg);
      });

      // 3) Tampered snapshot bytes must be rejected by every implementation
      // For hybrids, tamper BOTH the classical half (near start of sig) AND the PQC half (near end of sig)!
      const producer0 = impls[0];
      const snap0 = path.join(tmp, `${alg}-${producer0.id}.snap`);
      const pub0 = path.join(tmp, `${alg}-${producer0.id}.pub.pem`);
      const raw0 = fs.readFileSync(snap0);

      const badEnd = Buffer.from(raw0);
      badEnd[badEnd.length - 6] ^= 0xff;
      const badEndPath = path.join(tmp, `${alg}-bad-end.snap`);
      fs.writeFileSync(badEndPath, badEnd);

      const tamperedPaths = [badEndPath];
      if (isHybrid) {
        // Locate "VHRHYB01" magic inside the signed snapshot envelope and flip a byte in the classical signature
        const hybIdx = raw0.indexOf(Buffer.from("VHRHYB01", "ascii"));
        assert.ok(hybIdx > 0, `[${alg}] VHRHYB01 magic not found in snapshot`);
        const badClassical = Buffer.from(raw0);
        badClassical[hybIdx + 8 + 4 + 2] ^= 0xff; // 2 bytes into classical signature
        const badClassicalPath = path.join(tmp, `${alg}-bad-classical.snap`);
        fs.writeFileSync(badClassicalPath, badClassical);
        tamperedPaths.push(badClassicalPath);
      }

      await mapWithConcurrency(impls, CONCURRENCY, async (consumer) => {
        for (const badPath of tamperedPaths) {
          const badRes = await consumer.runJsonAsync([
            "verify-snapshot",
            "--json",
            badPath,
            "--public-key",
            pub0,
          ]);
          assert.equal(
            badRes.status,
            1,
            `[${alg}] ${consumer.id} failed to reject tampered snapshot ${path.basename(badPath)}`,
          );
          assert.equal(badRes.json.Verified, false);
        }
      });

      // 4) Cross-load PKCS#8 private key across implementations
      const ownerPriv = path.join(tmp, `${alg}-${producer0.id}.pem`);
      await mapWithConcurrency(impls.slice(1), CONCURRENCY, async (otherSigner) => {
        const crossSnap = path.join(tmp, `${alg}-cross-${producer0.id}-by-${otherSigner.id}.snap`);
        await otherSigner.runOkAsync([
          "sign",
          logDir,
          "--algorithm",
          alg,
          "--key",
          ownerPriv,
          "--out",
          crossSnap,
        ]);
        const check = await producer0.runJsonAsync([
          "verify-snapshot",
          "--json",
          crossSnap,
          "--public-key",
          pub0,
        ]);
        assert.equal(
          check.status,
          0,
          `[${alg}] cross-loaded PKCS#8 from ${producer0.id} signed by ${otherSigner.id} failed verify`,
        );
        assert.equal(check.json.Verified, true);
      });
    });
  }

  it("cross-loads BouncyCastle RFC 9881/9909 PKCS#8 keys (ML-DSA, SLH-DSA, and Hybrid) across .NET, TS, and Rust", async () => {
    const net = impls.find((i) => i.id === "net");
    assert.ok(net, ".NET implementation required for BouncyCastle PKCS#8 interop test");

    const bcAlgs = [
      "ml-dsa-44",
      "ml-dsa-65",
      "ml-dsa-87",
      "slh-dsa-sha2-128f",
      "hybrid-ed25519-ml-dsa-65",
      "hybrid-ecdsa-p256-slh-dsa-sha2-128f",
    ];

    await mapWithConcurrency(bcAlgs, CONCURRENCY, async (alg) => {
      const privPath = path.join(tmp, `${alg}-bc.pem`);
      const pubPath = path.join(tmp, `${alg}-bc.pub.pem`);
      await net.runOkAsync([
        "keygen",
        "--algorithm",
        alg,
        "--pqc-backend",
        "bouncycastle",
        "--out",
        privPath,
        "--pub",
        pubPath,
      ]);

      for (const consumer of impls) {
        const snapPath = path.join(tmp, `${alg}-bc-signed-by-${consumer.id}.snap`);
        await consumer.runOkAsync([
          "sign",
          logDir,
          "--algorithm",
          alg,
          "--key",
          privPath,
          "--out",
          snapPath,
        ]);
        for (const verifier of impls) {
          const res = await verifier.runJsonAsync([
            "verify-snapshot",
            "--json",
            snapPath,
            "--public-key",
            pubPath,
          ]);
          assert.equal(
            res.status,
            0,
            `[bc-pkcs8 ${alg}] signed by ${consumer.id}, verified by ${verifier.id}: ${res.stderr}`,
          );
          assert.equal(res.json.Verified, true);
        }
      }
    });
  });
});
