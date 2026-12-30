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
    "all implementations load OpenSSL-generated keys & X.509 certificates and cross-verify",
    { skip: !openssl && "openssl CLI not found on PATH" },
    () => {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-openssl-"));
      try {
        const logDir = path.join(tmp, "log");
        const log = SecureLog.open(logDir);
        for (let i = 0; i < 5; i++) log.append(`openssl-event-${i}`);
        log.close();

        // 1) ECDSA P-256 key + self-signed X.509 cert via openssl
        const ecPriv = path.join(tmp, "ec.pem");
        const ecPub = path.join(tmp, "ec.pub.pem");
        const ecCert = path.join(tmp, "ec.cert.pem");
        execFileSync("openssl", [
          "genpkey",
          "-algorithm",
          "EC",
          "-pkeyopt",
          "ec_paramgen_curve:prime256v1",
          "-out",
          ecPriv,
        ]);
        execFileSync("openssl", ["pkey", "-in", ecPriv, "-pubout", "-out", ecPub]);
        execFileSync("openssl", [
          "req",
          "-new",
          "-x509",
          "-key",
          ecPriv,
          "-out",
          ecCert,
          "-days",
          "30",
          "-subj",
          "/CN=OpenSSL-MMR-Signer",
          "-addext",
          "basicConstraints=critical,CA:TRUE",
          "-addext",
          "keyUsage=critical,digitalSignature,keyCertSign",
        ]);

        // 2) Ed25519 key via openssl
        const edPriv = path.join(tmp, "ed25519.pem");
        const edPub = path.join(tmp, "ed25519.pub.pem");
        execFileSync("openssl", ["genpkey", "-algorithm", "ED25519", "-out", edPriv]);
        execFileSync("openssl", ["pkey", "-in", edPriv, "-pubout", "-out", edPub]);

        for (const producer of impls) {
          const snapEc = path.join(tmp, `openssl-ec-${producer.id}.snap`);
          producer.runOk([
            "sign",
            logDir,
            "--algorithm",
            "ecdsa-p256",
            "--key",
            ecPriv,
            "--cert",
            ecCert,
            "--out",
            snapEc,
          ]);

          const snapEd = path.join(tmp, `openssl-ed-${producer.id}.snap`);
          producer.runOk([
            "sign",
            logDir,
            "--algorithm",
            "ed25519",
            "--key",
            edPriv,
            "--out",
            snapEd,
          ]);

          for (const consumer of impls) {
            const rEc = consumer.runJson([
              "verify-snapshot",
              "--json",
              snapEc,
              "--public-key",
              ecPub,
              "--signer-trust",
              ecCert,
            ]);
            assert.equal(rEc.status, 0, `[openssl EC] ${producer.id} -> ${consumer.id}: ${rEc.stderr}`);
            assert.equal(rEc.json.Verified, true);
            assert.equal(rEc.json.SignerCertificateTrusted, true);

            const rEd = consumer.runJson([
              "verify-snapshot",
              "--json",
              snapEd,
              "--public-key",
              edPub,
            ]);
            assert.equal(rEd.status, 0, `[openssl Ed25519] ${producer.id} -> ${consumer.id}: ${rEd.stderr}`);
            assert.equal(rEd.json.Verified, true);
          }
        }
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    },
  );
});
