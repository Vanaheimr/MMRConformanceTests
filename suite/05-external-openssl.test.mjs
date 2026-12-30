import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { SecureLog } from "../libs/MerkleMountainRange.TS/dist/node/index.js";
import { discoverImplementations, findOpenSsl } from "./adapters.mjs";

const impls = discoverImplementations();
const openssl = findOpenSsl();

describe("05 - External Tool Interoperability (OpenSSL CLI)", () => {
  it(
    "all implementations load OpenSSL-generated classical keys (ECDSA P-256/P-384/P-521, Ed25519, Ed448) & X.509 certificates and cross-verify",
    { skip: !openssl && "openssl CLI not found on PATH" },
    () => {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-openssl-"));
      try {
        const logDir = path.join(tmp, "log");
        const log = SecureLog.open(logDir);
        for (let i = 0; i < 5; i++) log.append(`openssl-event-${i}`);
        log.close();

        const cases = [
          {
            alg: "ecdsa-p256",
            genArgs: ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1"],
            withCert: true,
          },
          {
            alg: "ecdsa-p384",
            genArgs: ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1"],
            withCert: false,
          },
          {
            alg: "ecdsa-p521",
            genArgs: ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp521r1"],
            withCert: false,
          },
          {
            alg: "ed25519",
            genArgs: ["genpkey", "-algorithm", "ED25519"],
            withCert: false,
          },
          {
            alg: "ed448",
            genArgs: ["genpkey", "-algorithm", "ED448"],
            withCert: false,
          },
        ];

        for (const c of cases) {
          const priv = path.join(tmp, `${c.alg}.pem`);
          const pub = path.join(tmp, `${c.alg}.pub.pem`);
          const cert = path.join(tmp, `${c.alg}.cert.pem`);

          execFileSync("openssl", [...c.genArgs, "-out", priv]);
          execFileSync("openssl", ["pkey", "-in", priv, "-pubout", "-out", pub]);
          if (c.withCert) {
            execFileSync("openssl", [
              "req",
              "-new",
              "-x509",
              "-key",
              priv,
              "-out",
              cert,
              "-days",
              "30",
              "-subj",
              `/CN=OpenSSL-MMR-${c.alg}`,
              "-addext",
              "basicConstraints=critical,CA:TRUE",
              "-addext",
              "keyUsage=critical,digitalSignature,keyCertSign",
            ]);
          }

          for (const producer of impls) {
            const snap = path.join(tmp, `openssl-${c.alg}-${producer.id}.snap`);
            const signArgs = [
              "sign",
              logDir,
              "--algorithm",
              c.alg,
              "--key",
              priv,
              "--out",
              snap,
            ];
            if (c.withCert) signArgs.push("--cert", cert);
            producer.runOk(signArgs);

            for (const consumer of impls) {
              const verifyArgs = ["verify-snapshot", "--json", snap, "--public-key", pub];
              if (c.withCert) verifyArgs.push("--signer-trust", cert);
              const r = consumer.runJson(verifyArgs);
              assert.equal(
                r.status,
                0,
                `[openssl ${c.alg}] ${producer.id} -> ${consumer.id}: ${r.stderr}`,
              );
              assert.equal(r.json.Verified, true);
              if (c.withCert) assert.equal(r.json.SignerCertificateTrusted, true);
            }
          }
        }
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    },
  );

  it(
    "all implementations load OpenSSL 3.5+ PQC keys (ML-DSA-65, SLH-DSA-SHA2-128f) and cross-verify",
    {
      skip:
        (!openssl && "openssl CLI not found on PATH") ||
        (!openssl.supportsPqc && `OpenSSL 3.5+ required (found ${openssl.version})`),
    },
    () => {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-openssl-pqc-"));
      try {
        const logDir = path.join(tmp, "log");
        const log = SecureLog.open(logDir);
        for (let i = 0; i < 4; i++) log.append(`openssl-pqc-${i}`);
        log.close();

        for (const [alg, osslAlg] of [
          ["ml-dsa-65", "ML-DSA-65"],
          ["slh-dsa-sha2-128f", "SLH-DSA-SHA2-128f"],
        ]) {
          const priv = path.join(tmp, `${alg}.pem`);
          const pub = path.join(tmp, `${alg}.pub.pem`);
          execFileSync("openssl", ["genpkey", "-algorithm", osslAlg, "-out", priv]);
          execFileSync("openssl", ["pkey", "-in", priv, "-pubout", "-out", pub]);

          for (const producer of impls) {
            const snap = path.join(tmp, `${alg}-${producer.id}.snap`);
            producer.runOk(["sign", logDir, "--algorithm", alg, "--key", priv, "--out", snap]);
            for (const consumer of impls) {
              const r = consumer.runJson([
                "verify-snapshot",
                "--json",
                snap,
                "--public-key",
                pub,
              ]);
              assert.equal(
                r.status,
                0,
                `[openssl ${osslAlg}] ${producer.id} -> ${consumer.id}: ${r.stderr}`,
              );
              assert.equal(r.json.Verified, true);
            }
          }
        }
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    },
  );
});
