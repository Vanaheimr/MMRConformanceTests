import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { SecureLog } from "../libs/MerkleMountainRange.TS/dist/node/index.js";
import { ALL_ALGORITHMS, discoverImplementations } from "./adapters.mjs";

const impls = discoverImplementations();

describe("03 - Full N x N x 14 Cryptographic Signing & Verification Matrix", () => {
  it("cross-verifies snapshots and cross-loads PKCS#8 keys across .NET, TypeScript, and Rust for all 14 algorithms", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-sign-"));
    try {
      const logDir = path.join(tmp, "log");
      const log = SecureLog.open(logDir);
      for (let i = 0; i < 11; i++) log.append(`sig-event-${i}`);
      const expectedRoot = Buffer.from(log.computeRoot()).toString("hex").toUpperCase();
      log.close();

      for (const alg of ALL_ALGORITHMS) {
        for (const producer of impls) {
          const privPath = path.join(tmp, `${alg}-${producer.id}.pem`);
          const pubPath = path.join(tmp, `${alg}-${producer.id}.pub.pem`);
          const snapPath = path.join(tmp, `${alg}-${producer.id}.snap`);

          // 1) Producer generates keypair and signs snapshot with audit attributes
          producer.runOk(["keygen", "--algorithm", alg, "--out", privPath, "--pub", pubPath]);
          producer.runOk([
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

          // 2) Every implementation verifies BOTH `verify --snapshot` and `verify-snapshot`
          for (const consumer of impls) {
            const ver = consumer.runJson([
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

            const vs = consumer.runJson([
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
          }

          // 3) Tampered snapshot bytes must be rejected by every implementation
          const badSnap = path.join(tmp, `${alg}-${producer.id}.bad.snap`);
          const raw = fs.readFileSync(snapPath);
          // Flip last byte of local signature (near end before empty 4-byte cert len)
          raw[raw.length - 6] ^= 0xff;
          fs.writeFileSync(badSnap, raw);
          for (const consumer of impls) {
            const badRes = consumer.runJson([
              "verify-snapshot",
              "--json",
              badSnap,
              "--public-key",
              pubPath,
            ]);
            assert.equal(
              badRes.status,
              1,
              `[${alg}] ${consumer.id} failed to reject tampered snapshot from ${producer.id}`,
            );
            assert.equal(badRes.json.Verified, false);
          }
        }

        // 4) Cross-load PKCS#8 private key across implementations (first impl's key signed by every other impl)
        const keyOwner = impls[0];
        const ownerPriv = path.join(tmp, `${alg}-${keyOwner.id}.pem`);
        const ownerPub = path.join(tmp, `${alg}-${keyOwner.id}.pub.pem`);
        for (const otherSigner of impls.slice(1)) {
          const crossSnap = path.join(tmp, `${alg}-cross-${keyOwner.id}-by-${otherSigner.id}.snap`);
          otherSigner.runOk([
            "sign",
            logDir,
            "--algorithm",
            alg,
            "--key",
            ownerPriv,
            "--out",
            crossSnap,
          ]);
          const check = keyOwner.runJson([
            "verify-snapshot",
            "--json",
            crossSnap,
            "--public-key",
            ownerPub,
          ]);
          assert.equal(
            check.status,
            0,
            `[${alg}] cross-loaded PKCS#8 from ${keyOwner.id} signed by ${otherSigner.id} failed verify`,
          );
          assert.equal(check.json.Verified, true);
        }
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
