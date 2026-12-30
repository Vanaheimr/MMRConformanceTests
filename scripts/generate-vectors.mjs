import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  EvidenceRecord,
  InMemoryMmrStore,
  LocalSignerFactory,
  MerkleMountainRange,
  MmrPosition,
  SecureLog,
  SegmentGenesisAnchor,
  Sha256MmrHasher,
  SignatureAlgorithm,
  SignatureAlgorithmInfo,
  SignedSnapshot,
  SnapshotRecord,
} from "../libs/MerkleMountainRange.TS/dist/node/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const outPath = path.join(root, "vectors/golden-vectors.json");

const hex = (b) => Buffer.from(b).toString("hex").toUpperCase();

// 1) Position math vectors
const positionMath = {
  heights: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 22, 31, 32, 63].map((p) => ({
    position: p,
    height: MmrPosition.height(BigInt(p)),
  })),
  leafCountToSize: [0, 1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17, 23, 64, 100].map((lc) => ({
    leafCount: lc,
    mmrSize: Number(MmrPosition.leafCountToSize(BigInt(lc))),
    peaks: MmrPosition.peaks(MmrPosition.leafCountToSize(BigInt(lc))).map(Number),
  })),
  validSizes: Array.from({ length: 24 }, (_, sz) => ({
    size: sz,
    isValid: MmrPosition.isValidSize(BigInt(sz)),
    largestValidAtOrBelow: Number(MmrPosition.largestValidSizeAtOrBelow(BigInt(sz))),
  })),
};

// 2) Domain-separated SHA-256 hash vectors
const hasher = new Sha256MmrHasher();
const left32 = new Uint8Array(32).fill(0x11);
const right32 = new Uint8Array(32).fill(0x22);
const hashVectors = {
  leafPos1Hello: hex(hasher.hashLeaf(1n, Buffer.from("hello", "utf8"))),
  internalPos3: hex(hasher.hashInternal(3n, left32, right32)),
  bagSize11: hex(hasher.hashBag(11n, left32, right32)),
  rootEmpty: hex(hasher.hashRoot(0n, new Uint8Array(0))),
  rootSize11: hex(hasher.hashRoot(11n, left32)),
};

// 3) MMR progression roots for "event-0" .. "event-22"
const store = new InMemoryMmrStore(hasher.hashSize);
const mmr = new MerkleMountainRange(store, hasher);
const mmrRoots = [{ leafCount: 0, mmrSize: 0, root: hex(mmr.computeRoot()) }];
for (let i = 0; i < 23; i++) {
  const r = mmr.append(Buffer.from(`event-${i}`, "utf8"));
  mmrRoots.push({
    leafCount: i + 1,
    mmrSize: Number(r.newSize),
    leafPosition: Number(r.leafPosition),
    leafHash: hex(r.leafHash),
    root: hex(r.root),
  });
}
mmr.close();

// 4) Deterministic SecureLog files (fixed timestamps, replay protection)
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-vec-"));
let secureLogVector;
try {
  let ts = 1_700_000_000_000_000n;
  const log = SecureLog.open(tmp, {
    timestampSource: () => {
      const cur = ts;
      ts += 1_000_000n;
      return cur;
    },
  });
  for (let i = 0; i < 5; i++) {
    log.append(`golden-entry-${i}`, {
      producerId: i % 2 === 0 ? "cp-alpha" : "cp-beta",
      producerSequence: BigInt(100 + i),
    });
  }
  const snap = log.currentSnapshot();
  log.close();

  secureLogVector = {
    entryCount: Number(snap.leafCount),
    mmrSize: Number(snap.mmrSize),
    root: hex(snap.root),
    mmrDatHex: hex(fs.readFileSync(path.join(tmp, "mmr.dat"))),
    logDatHex: hex(fs.readFileSync(path.join(tmp, "log.dat"))),
    logIdxHex: hex(fs.readFileSync(path.join(tmp, "log.idx"))),
    producersIdxHex: hex(fs.readFileSync(path.join(tmp, "producers.idx"))),
  };
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

// 5) Wire-format vectors: SegmentGenesisAnchor, SnapshotRecord V2, SignedSnapshot, EvidenceRecord
const genesisAnchor = new SegmentGenesisAnchor(
  7,
  26n,
  15n,
  new Uint8Array(Buffer.from(secureLogVector.root, "hex")),
);

const snapRecord = new SnapshotRecord({
  mmrSize: BigInt(secureLogVector.mmrSize),
  leafCount: BigInt(secureLogVector.entryCount),
  hashAlgorithmId: SnapshotRecord.HASH_ALG_SHA256,
  root: new Uint8Array(Buffer.from(secureLogVector.root, "hex")),
  createdAt: new Date(1_700_000_000_000),
  nonce: new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]),
  signerId: "golden-signer@vanaheimr",
  attributes: {
    z_last: "omega",
    a_first: "alpha",
    operator: "alice@oca.example",
    unicode: "Ladesäule-42",
  },
});

const dummySigned = new SignedSnapshot({
  record: snapRecord,
  rfc3161Token: null,
  localSignatureAlgorithmOid: SignatureAlgorithmInfo.OID_ED25519,
  localSignature: new Uint8Array(64).fill(0xcd),
  signerCertificateDer: null,
});

const er = new EvidenceRecord(
  [
    {
      archiveTimeStamps: [
        {
          timeStampToken: new Uint8Array([0x04, 0x04, 0xde, 0xad, 0xbe, 0xef]),
          digestAlgorithmOid: EvidenceRecord.oidForHashAlg("SHA256"),
        },
      ],
    },
    {
      archiveTimeStamps: [
        {
          timeStampToken: new Uint8Array([0x04, 0x04, 0xca, 0xfe, 0xba, 0xbe]),
          digestAlgorithmOid: EvidenceRecord.oidForHashAlg("SHA512"),
          reducedHashtree: [[new Uint8Array([1, 2, 3, 4]), new Uint8Array([5, 6, 7, 8])]],
        },
      ],
    },
  ],
  [EvidenceRecord.oidForHashAlg("SHA256"), EvidenceRecord.oidForHashAlg("SHA512")],
);

// 6) Frozen Hybrid Signature Vector (Ed25519 + ML-DSA-65, VHRHYB01)
const hybridSigner = LocalSignerFactory.generate(SignatureAlgorithm.HybridEd25519MlDsa65);
const hybridMsg = snapRecord.toCanonicalBytes();
const hybridSig = hybridSigner.sign(hybridMsg);
const hybridVector = {
  algorithm: "hybrid-ed25519-ml-dsa-65",
  algorithmOid: SignatureAlgorithmInfo.getOid(SignatureAlgorithm.HybridEd25519MlDsa65),
  messageHex: hex(hybridMsg),
  publicKeyPem: LocalSignerFactory.exportPublicKeyPem(hybridSigner),
  signatureHex: hex(hybridSig),
};
hybridSigner.close?.();

const vectors = {
  schemaVersion: 2,
  description:
    "Frozen golden test vectors for Vanaheimr Merkle Mountain Range conformance testing (incl. VHRHYB01 hybrid signature).",
  positionMath,
  hashVectors,
  mmrRoots,
  secureLogVector,
  wireFormats: {
    segmentGenesisAnchorHex: hex(genesisAnchor.toBytes()),
    snapshotRecordV2Hex: hex(snapRecord.toCanonicalBytes()),
    signedSnapshotHex: hex(dummySigned.serialize()),
    evidenceRecordDerHex: hex(er.encode()),
  },
  hybridVector,
};

fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(vectors, null, 2) + "\n", "utf8");
console.log(`Wrote golden vectors (schema v${vectors.schemaVersion}) to ${outPath}`);
