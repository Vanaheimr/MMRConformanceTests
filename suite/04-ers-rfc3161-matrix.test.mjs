import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  EvidenceRecord,
  hashData,
  oidForHashAlg,
  SecureLog,
  SignatureAlgorithmInfo,
  SignedSnapshot,
  SnapshotRecord,
} from "../libs/MerkleMountainRange.TS/dist/node/index.js";
import {
  derAlgorithmIdentifier,
  derBoolean,
  derContextTag,
  derInteger,
  derOctetString,
  derOid,
  derSequence,
  derSet,
  derWrap,
  encodePem,
  parseDer,
  TAG_BIT_STRING,
  TAG_GENERALIZED_TIME,
  TAG_UTF8_STRING,
} from "../libs/MerkleMountainRange.TS/dist/asn1/index.js";
import { discoverImplementations } from "./adapters.mjs";

const impls = discoverImplementations();

function encodeGenTime(d) {
  const pad = (n, len = 2) => String(n).padStart(len, "0");
  const s =
    `${pad(d.getUTCFullYear(), 4)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return derWrap(TAG_GENERALIZED_TIME, Buffer.from(s, "ascii"));
}

function createSelfSignedCert({ cn, notBefore, notAfter, isTsa = false, isCa = false }) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = new Uint8Array(publicKey.export({ type: "spki", format: "der" }));
  const serial = BigInt(crypto.randomBytes(6).readUIntBE(0, 6)) + 1n;

  const rdn = derSet([
    derSequence([derOid("2.5.4.3"), derWrap(TAG_UTF8_STRING, Buffer.from(cn, "utf8"))]),
  ]);
  const name = derSequence([rdn]);
  const sigAlg = derAlgorithmIdentifier("1.2.840.10045.4.3.2", false);
  const validity = derSequence([encodeGenTime(notBefore), encodeGenTime(notAfter)]);

  // X.509 v3 extensions (BasicConstraints, KeyUsage, optional critical id-kp-timeStamping EKU)
  const exts = [
    derSequence([
      derOid("2.5.29.19"), // BasicConstraints
      derBoolean(true),
      derOctetString(derSequence(isCa ? [derBoolean(true)] : [])),
    ]),
    derSequence([
      derOid("2.5.29.15"), // KeyUsage: digitalSignature (bit 0 -> 0x80) [+ keyCertSign (0x04) if CA]
      derBoolean(true),
      derOctetString(
        derWrap(TAG_BIT_STRING, new Uint8Array(isCa ? [2, 0x84] : [7, 0x80])),
      ),
    ]),
  ];
  if (isTsa) {
    // RFC 3161 §2.3: critical ExtendedKeyUsage id-kp-timeStamping (1.3.6.1.5.5.7.3.8)
    exts.push(
      derSequence([
        derOid("2.5.29.37"),
        derBoolean(true),
        derOctetString(derSequence([derOid("1.3.6.1.5.5.7.3.8")])),
      ]),
    );
  }

  const tbs = derSequence([
    derContextTag(0, true, derInteger(2)), // v3
    derInteger(serial),
    sigAlg,
    name,
    validity,
    name,
    spki,
    derContextTag(3, true, derSequence(exts)),
  ]);
  const sig = new Uint8Array(crypto.sign("sha256", tbs, { key: privateKey, dsaEncoding: "der" }));
  const certDer = derSequence([
    tbs,
    sigAlg,
    derWrap(TAG_BIT_STRING, Buffer.concat([Buffer.from([0]), sig])),
  ]);
  return {
    privateKey,
    publicKey,
    certDer,
    certPem: encodePem("CERTIFICATE", certDer),
    pubPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    issuerDer: name,
    serial,
  };
}

function issueMockTsaToken(tsa, hash, hashAlg, genTime, serial) {
  const hashOid = oidForHashAlg(hashAlg);
  const tstInfoDer = derSequence([
    derInteger(1),
    derOid("1.2.3.4.5.6.7"),
    derSequence([derAlgorithmIdentifier(hashOid, false), derOctetString(hash)]),
    derInteger(serial),
    encodeGenTime(genTime),
  ]);

  const sha256Oid = oidForHashAlg("SHA256");
  const tstDigest = hashData(tstInfoDer, "SHA256");
  const certSha256 = hashData(tsa.certDer, "SHA256");

  // RFC 5035 ESS SigningCertificateV2 (required by .NET Rfc3161TimestampToken!)
  const essCertV2 = derSequence([derSequence([derSequence([derOctetString(certSha256)])])]);

  const attrCt = derSequence([
    derOid("1.2.840.113549.1.9.3"),
    derSet([derOid("1.2.840.113549.1.9.16.1.4")]),
  ]);
  const attrMd = derSequence([
    derOid("1.2.840.113549.1.9.4"),
    derSet([derOctetString(tstDigest)]),
  ]);
  const attrEss = derSequence([
    derOid("1.2.840.113549.1.9.16.2.47"),
    derSet([essCertV2]),
  ]);

  const signedAttrsSet = derSet([attrCt, attrMd, attrEss]);
  const signedAttrsContent = parseDer(signedAttrsSet).content;
  const sig = new Uint8Array(
    crypto.sign("sha256", signedAttrsSet, { key: tsa.privateKey, dsaEncoding: "der" }),
  );

  const signerInfo = derSequence([
    derInteger(1),
    derSequence([tsa.issuerDer, derInteger(tsa.serial)]),
    derAlgorithmIdentifier(sha256Oid, false),
    derContextTag(0, true, signedAttrsContent),
    derAlgorithmIdentifier("1.2.840.10045.4.3.2", false),
    derOctetString(sig),
  ]);

  const encap = derSequence([
    derOid("1.2.840.113549.1.9.16.1.4"),
    derContextTag(0, true, derOctetString(tstInfoDer)),
  ]);

  const sd = derSequence([
    derInteger(3),
    derSet([derAlgorithmIdentifier(sha256Oid, false)]),
    encap,
    derContextTag(0, true, tsa.certDer),
    derSet([signerInfo]),
  ]);

  return derSequence([derOid("1.2.840.113549.1.7.2"), derContextTag(0, true, sd)]);
}

describe("04 - Cross-Implementation RFC 3161 TSA, X.509 Signer Cert & RFC 4998 ERS Verification", () => {
  it("all implementations identically verify a signed snapshot with embedded RFC 3161 token, signer cert trust anchor, multi-chain ERS, global --json ordering, and fail-closed revocation", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mmr-conf-ers-"));
    try {
      const now = Date.now();
      const day = 86_400_000;
      const min = 60_000;

      const signerCert = createSelfSignedCert({
        cn: "Conformance Log Signer",
        notBefore: new Date(now - 5 * day),
        notAfter: new Date(now + 30 * day),
        isCa: true,
      });
      const wrongAnchor = createSelfSignedCert({
        cn: "Untrusted Root",
        notBefore: new Date(now - 5 * day),
        notAfter: new Date(now + 30 * day),
        isCa: true,
      });
      const tsa1 = createSelfSignedCert({
        cn: "Conformance TSA 1",
        notBefore: new Date(now - 10 * day),
        notAfter: new Date(now + 30 * day),
        isTsa: true,
      });
      const tsa2 = createSelfSignedCert({
        cn: "Conformance TSA 2",
        notBefore: new Date(now - 5 * day),
        notAfter: new Date(now + 60 * day),
        isTsa: true,
      });

      const logDir = path.join(tmp, "log");
      const log = SecureLog.open(logDir);
      for (let i = 0; i < 8; i++) log.append(`ers-event-${i}`);
      const snap = log.currentSnapshot();
      log.close();

      // Build SignedSnapshot with local ECDSA signature, signer cert, and embedded RFC 3161 token
      const record = new SnapshotRecord({
        mmrSize: snap.mmrSize,
        leafCount: snap.leafCount,
        hashAlgorithmId: SnapshotRecord.HASH_ALG_SHA256,
        root: snap.root,
        createdAt: new Date(now - 25 * min),
        nonce: new Uint8Array(crypto.randomBytes(16)),
        signerId: "ers-conformance-node",
        attributes: { operator: "auditor@vanaheimr" },
      });
      const canonical = record.toCanonicalBytes();
      const localSig = new Uint8Array(
        crypto.sign("sha256", canonical, { key: signerCert.privateKey, dsaEncoding: "der" }),
      );
      const tst0 = issueMockTsaToken(
        tsa1,
        hashData(canonical, "SHA256"),
        "SHA256",
        new Date(now - 25 * min),
        1n,
      );

      const signed = new SignedSnapshot({
        record,
        rfc3161Token: tst0,
        localSignatureAlgorithmOid: SignatureAlgorithmInfo.OID_ECDSA_WITH_SHA256,
        localSignature: localSig,
        signerCertificateDer: signerCert.certDer,
      });

      const snapPath = path.join(tmp, "snapshot.bin");
      const pubPath = path.join(tmp, "signer.pub.pem");
      const signerTrustPath = path.join(tmp, "signer-trust.pem");
      const tsaTrustPath = path.join(tmp, "tsa-trust.pem");
      const wrongTrustPath = path.join(tmp, "wrong-trust.pem");

      fs.writeFileSync(snapPath, signed.serialize());
      fs.writeFileSync(pubPath, signerCert.pubPem, "utf8");
      fs.writeFileSync(signerTrustPath, signerCert.certPem, "utf8");
      fs.writeFileSync(tsaTrustPath, tsa1.certPem + "\n" + tsa2.certPem, "utf8");
      fs.writeFileSync(wrongTrustPath, wrongAnchor.certPem, "utf8");

      // Build RFC 4998 EvidenceRecord: initial ATS (SHA-256) -> §5.1 renewal (SHA-256) -> §5.2 hash-tree renewal (SHA-512)
      let er = EvidenceRecord.fromSignedSnapshot(signed, "SHA256");
      const tst1 = issueMockTsaToken(
        tsa1,
        hashData(tst0, "SHA256"),
        "SHA256",
        new Date(now - 15 * min),
        2n,
      );
      er = er.appendTimestampRenewal(tst1);

      const { rootHash, reducedHashtree } = er.prepareHashTreeRenewal(canonical, "SHA512");
      const tst2 = issueMockTsaToken(tsa2, rootHash, "SHA512", new Date(now - 5 * min), 3n);
      er = er.appendHashTreeRenewal(tst2, "SHA512", reducedHashtree);

      const erPath = path.join(tmp, "evidence.ers");
      fs.writeFileSync(erPath, er.encode());

      // Verify across ALL implementations (.NET, TS, Rust)
      for (const impl of impls) {
        // 1) verify-snapshot with both --tsa-trust and --signer-trust
        const vs = impl.runJson([
          "verify-snapshot",
          "--json",
          snapPath,
          "--public-key",
          pubPath,
          "--tsa-trust",
          tsaTrustPath,
          "--signer-trust",
          signerTrustPath,
        ]);
        assert.equal(
          vs.status,
          0,
          `[${impl.id}] verify-snapshot with TSA+signer trust failed:\n${vs.stdout}\n${vs.stderr}`,
        );
        assert.equal(vs.json.Verified, true);
        assert.equal(vs.json.Rfc3161TokenValid, true);
        assert.equal(vs.json.SignerCertificateTrusted, true);

        // 2) verify-snapshot with WRONG signer trust anchor must fail
        const vsBad = impl.runJson([
          "verify-snapshot",
          "--json",
          snapPath,
          "--public-key",
          pubPath,
          "--signer-trust",
          wrongTrustPath,
        ]);
        assert.equal(vsBad.status, 1, `[${impl.id}] accepted untrusted signer cert`);
        assert.equal(vsBad.json.Verified, false);

        // 3) ers verify with global --json BEFORE 'ers' subcommand (tests flag-position invariance!)
        const ev = impl.runJson([
          "--json",
          "ers",
          "verify",
          erPath,
          "--data",
          snapPath,
          "--tsa-trust",
          tsaTrustPath,
        ]);
        assert.equal(
          ev.status,
          0,
          `[${impl.id}] --json ers verify failed:\n${ev.stdout}\n${ev.stderr}`,
        );
        assert.equal(ev.json.Verified, true);
        assert.equal(ev.json.ChainCount, 2);
        assert.equal(ev.json.ArchiveTimeStamps.length, 3);

        // 4) ers verify with WRONG --tsa-trust must fail
        const evBad = impl.runJson([
          "ers",
          "verify",
          erPath,
          "--data",
          snapPath,
          "--tsa-trust",
          wrongTrustPath,
          "--json",
        ]);
        assert.equal(evBad.status, 1, `[${impl.id}] accepted untrusted TSA anchor in ERS`);
        assert.equal(evBad.json.Verified, false);

        // 5) TS and Rust MUST fail-closed on --check-revocation (never silently ignore!)
        if (impl.id === "ts" || impl.id === "rs") {
          const revRes = impl.run([
            "verify-snapshot",
            snapPath,
            "--public-key",
            pubPath,
            "--signer-trust",
            signerTrustPath,
            "--check-revocation",
          ]);
          assert.notEqual(
            revRes.status,
            0,
            `[${impl.id}] --check-revocation must fail-closed instead of silently passing`,
          );
        }
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
