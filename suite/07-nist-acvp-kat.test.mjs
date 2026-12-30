import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "../libs/MerkleMountainRange.TS/node_modules/@noble/post-quantum/ml-dsa.js";
import {
  slh_dsa_sha2_128f,
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256f,
  slh_dsa_sha2_256s,
} from "../libs/MerkleMountainRange.TS/node_modules/@noble/post-quantum/slh-dsa.js";
import {
  LocalVerifierFactory,
  SignatureAlgorithm,
  SignatureAlgorithmInfo,
} from "../libs/MerkleMountainRange.TS/dist/node/index.js";
import {
  derAlgorithmIdentifier,
  derSequence,
  derWrap,
  TAG_BIT_STRING,
} from "../libs/MerkleMountainRange.TS/dist/asn1/index.js";
import { REPO_ROOT } from "./adapters.mjs";

const katPath = path.join(REPO_ROOT, "vectors/nist-acvp-kat.json");
const kat = JSON.parse(fs.readFileSync(katPath, "utf8"));

const hexToBytes = (h) => new Uint8Array(Buffer.from(h, "hex"));
const bytesToHex = (b) => Buffer.from(b).toString("hex").toUpperCase();

const ML_DSA_MAP = {
  "ML-DSA-44": { impl: ml_dsa44, alg: SignatureAlgorithm.MlDsa44 },
  "ML-DSA-65": { impl: ml_dsa65, alg: SignatureAlgorithm.MlDsa65 },
  "ML-DSA-87": { impl: ml_dsa87, alg: SignatureAlgorithm.MlDsa87 },
};

const SLH_DSA_MAP = {
  "SLH-DSA-SHA2-128s": { impl: slh_dsa_sha2_128s, alg: SignatureAlgorithm.SlhDsaSha2_128s },
  "SLH-DSA-SHA2-128f": { impl: slh_dsa_sha2_128f, alg: SignatureAlgorithm.SlhDsaSha2_128f },
  "SLH-DSA-SHA2-192s": { impl: slh_dsa_sha2_192s, alg: SignatureAlgorithm.SlhDsaSha2_192s },
  "SLH-DSA-SHA2-192f": { impl: slh_dsa_sha2_192f, alg: SignatureAlgorithm.SlhDsaSha2_192f },
  "SLH-DSA-SHA2-256s": { impl: slh_dsa_sha2_256s, alg: SignatureAlgorithm.SlhDsaSha2_256s },
  "SLH-DSA-SHA2-256f": { impl: slh_dsa_sha2_256f, alg: SignatureAlgorithm.SlhDsaSha2_256f },
};

function wrapRawPublicKeyAsSpki(oid, rawPk) {
  const bitString = new Uint8Array(1 + rawPk.length);
  bitString[0] = 0x00;
  bitString.set(rawPk, 1);
  return derSequence([derAlgorithmIdentifier(oid, false), derWrap(TAG_BIT_STRING, bitString)]);
}

describe("07 - Official NIST ACVP FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA) Known-Answer Tests", () => {
  it("ML-DSA FIPS 204 keyGen vectors match byte-for-byte (ML-DSA-44, 65, 87)", () => {
    assert.equal(kat.mlDsa.keyGen.length, 3);
    for (const tc of kat.mlDsa.keyGen) {
      const { impl } = ML_DSA_MAP[tc.parameterSet];
      const kp = impl.keygen(hexToBytes(tc.seed));
      assert.equal(bytesToHex(kp.publicKey), tc.pk.toUpperCase(), `${tc.parameterSet} tc=${tc.tcId} pk`);
      assert.equal(bytesToHex(kp.secretKey), tc.sk.toUpperCase(), `${tc.parameterSet} tc=${tc.tcId} sk`);
    }
  });

  it("ML-DSA FIPS 204 deterministic sigGen & sigVer vectors match byte-for-byte", () => {
    assert.equal(kat.mlDsa.sigGen.length, 3);
    for (const tc of kat.mlDsa.sigGen) {
      const { impl, alg } = ML_DSA_MAP[tc.parameterSet];
      const msg = hexToBytes(tc.message);
      const sk = hexToBytes(tc.sk);
      const sig = impl.sign(msg, sk, { extraEntropy: false });
      assert.equal(
        bytesToHex(sig),
        tc.signature.toUpperCase(),
        `${tc.parameterSet} tc=${tc.tcId} deterministic sig`,
      );
      if (tc.pk) {
        const oid = SignatureAlgorithmInfo.getOid(alg);
        const verifier = LocalVerifierFactory.fromSpkiDer(
          wrapRawPublicKeyAsSpki(oid, hexToBytes(tc.pk)),
          oid,
        );
        assert.equal(verifier.verify(msg, sig), true, `${tc.parameterSet} tc=${tc.tcId} verify`);
      }
    }

    for (const tc of kat.mlDsa.sigVer) {
      const { alg } = ML_DSA_MAP[tc.parameterSet];
      const oid = SignatureAlgorithmInfo.getOid(alg);
      const verifier = LocalVerifierFactory.fromSpkiDer(
        wrapRawPublicKeyAsSpki(oid, hexToBytes(tc.pk)),
        oid,
      );
      const actual = verifier.verify(hexToBytes(tc.message), hexToBytes(tc.signature));
      assert.equal(actual, tc.testPassed, `${tc.parameterSet} sigVer tc=${tc.tcId}`);
    }
  });

  it("SLH-DSA FIPS 205 keyGen vectors match byte-for-byte (all 6 SHA2 parameter sets)", () => {
    assert.equal(kat.slhDsa.keyGen.length, 6);
    for (const tc of kat.slhDsa.keyGen) {
      const { impl } = SLH_DSA_MAP[tc.parameterSet];
      const seed = Buffer.concat([
        Buffer.from(tc.skSeed, "hex"),
        Buffer.from(tc.skPrf, "hex"),
        Buffer.from(tc.pkSeed, "hex"),
      ]);
      const kp = impl.keygen(new Uint8Array(seed));
      assert.equal(bytesToHex(kp.publicKey), tc.pk.toUpperCase(), `${tc.parameterSet} tc=${tc.tcId} pk`);
      assert.equal(bytesToHex(kp.secretKey), tc.sk.toUpperCase(), `${tc.parameterSet} tc=${tc.tcId} sk`);
    }
  });

  it("SLH-DSA FIPS 205 deterministic sigGen & sigVer vectors match byte-for-byte (all 6 SHA2 parameter sets)", () => {
    assert.equal(kat.slhDsa.sigGen.length, 6);
    for (const tc of kat.slhDsa.sigGen) {
      const { impl, alg } = SLH_DSA_MAP[tc.parameterSet];
      const msg = hexToBytes(tc.message);
      const sk = hexToBytes(tc.sk);
      const sig = impl.sign(msg, sk, { extraEntropy: false }); // FIPS 205 deterministic mode
      assert.equal(
        bytesToHex(sig),
        tc.signature.toUpperCase(),
        `${tc.parameterSet} tc=${tc.tcId} deterministic sig`,
      );

      const oid = SignatureAlgorithmInfo.getOid(alg);
      const verifier = LocalVerifierFactory.fromSpkiDer(
        wrapRawPublicKeyAsSpki(oid, hexToBytes(tc.pk)),
        oid,
      );
      assert.equal(verifier.verify(msg, sig), true, `${tc.parameterSet} tc=${tc.tcId} verify`);
    }

    for (const tc of kat.slhDsa.sigVer) {
      const { alg } = SLH_DSA_MAP[tc.parameterSet];
      const oid = SignatureAlgorithmInfo.getOid(alg);
      const verifier = LocalVerifierFactory.fromSpkiDer(
        wrapRawPublicKeyAsSpki(oid, hexToBytes(tc.pk)),
        oid,
      );
      const actual = verifier.verify(hexToBytes(tc.message), hexToBytes(tc.signature));
      assert.equal(actual, tc.testPassed, `${tc.parameterSet} sigVer tc=${tc.tcId}`);
    }
  });
});
