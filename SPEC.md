# Vanaheimr Merkle Mountain Range (MMR) — Formal Specification (v1.1)

This document defines the canonical binary wire formats, cryptographic domain separation, crash-recovery invariants, Hybrid (Classical + Post-Quantum) signature profile, RFC 3161 / RFC 4998 profiles, and CLI conformance contract shared by all Vanaheimr MMR implementations (`.NET`, `TypeScript`, `Rust`, and future ports).

> **Normative keywords:** `MUST`, `MUST NOT`, `SHOULD`, `MAY` follow RFC 2119.
> **Byte order:** All fixed-width integers are **Big-Endian** unless explicitly noted otherwise.

---

## 1. MMR Position Math (`MmrPosition`)

- Positions are **1-based canonical post-order** 64-bit signed integers (`pos >= 1`).
- Leaves sit at height `0`. Parent of siblings `(left, right)` at height `h` sits at `pos = right + 1` with height `h + 1`.
- For `leafCount` leaves (`leafCount >= 0`):
  - `leafCountToSize(n) = 2*n - popcount(n)` (checked against signed 64-bit overflow).
  - `leafIndexToPosition(i) = leafCountToSize(i + 1) - trailingOnes(i + 1)` for 0-based `i >= 0`.
  - Valid MMR sizes are strictly those reachable by `leafCountToSize(n)` (equivalently: no incomplete peak merges).
- **Peaks** of a valid MMR of size `S` are ordered strictly **left-to-right** (descending height).
- **Peak bagging** folds peaks **right-to-left**:
  - If `peaks.length == 0`: root is `H_root(0, empty)`.
  - If `peaks.length == 1`: `bagged = peaks[0]`.
  - Otherwise: start with `acc = peaks[last]` and fold `acc = H_bag(S, peaks[k], acc)` for `k = last-1` down to `0`.
  - Final root is `H_root(S, bagged)`.

---

## 2. Hash Domain Separation (`Sha256MmrHasher`)

All MMR digests use SHA-256 (32 bytes, `hashAlgorithmId = 1`) with 1-byte domain tags and 8-byte Big-Endian positions/sizes:

| Operation | Input Layout |
|---|---|
| Leaf hash | `[0x00] \|\| uint64_be(pos) \|\| data` |
| Internal node | `[0x01] \|\| uint64_be(pos) \|\| left[32] \|\| right[32]` |
| Peak bagging | `[0x02] \|\| uint64_be(mmrSize) \|\| left[32] \|\| right[32]` |
| Root finalization | `[0x03] \|\| uint64_be(mmrSize) \|\| bagged` (`bagged` is empty when `mmrSize == 0`, else 32 bytes) |

All hash and digest comparisons MUST use constant-time equality.

---

## 3. On-Disk Storage Wire Formats

### 3.1 `mmr.dat` (`FileMmrStore`)

```text
Offset  Size  Field
0       8     Magic ASCII "VHRMMR01"
8       4     Version = 1 (uint32 BE)
12      4     HashSize = 32 (uint32 BE)
16      N*H   Flat array of N hashes (1-based pos p at offset 16 + (p - 1) * H)
```

On open (read-write mode):
1. Partial trailing bytes (`(len - 16) % H != 0`) MUST be truncated.
2. If node count `N` is not a valid MMR size (`!isValidSize(N)`), truncate to `largestValidSizeAtOrBelow(N)` (incomplete peak rollup recovery).

### 3.2 `log.dat` & `FrameFormat`

- **Preamble (16 bytes):** `Magic ASCII "VHRLOG01"` (8B) + `formatId` (1B, `0` = `DefaultFrameFormat`) + 7 reserved zero bytes.
- **Legacy compatibility:** Files without `VHRLOG01` preamble MUST be readable as `DefaultFrameFormat` (`firstFrameOffset = 0`). Partial preambles (`0 < len < 16` starting with prefix of `VHRLOG01` or `< 8` bytes when non-empty) MUST be handled safely without corrupting offsets.
- **`DefaultFrameFormat` (`formatId = 0`, header = 12 bytes):**
  ```text
  [timestampMicrosUtc : int64 BE (8B)]
  [payloadLength      : int32 BE (4B, >= 0)]
  [payload            : payloadLength bytes]
  ```
  The entire serialized frame (`header || payload`) is the leaf data hashed into the MMR.

### 3.3 `log.idx`

Flat array of 8-byte Big-Endian offsets into `log.dat`, indexed by 0-based `leafIndex` (`fileLen == entryCount * 8`).

### 3.4 `producers.idx` (`ReplayProtectionStore`)

Append-only sequence of records:
```text
[producerIdLen    : uint16 BE (2B, 1..=1024)]
[producerId       : UTF-8 bytes]
[producerSequence : int64 BE (8B)]
[leafIndex        : int64 BE (8B)]
```
- Partial trailing record on open MUST be truncated in read-write mode (or ignored in read-only mode).
- Compaction and recovery pruning MUST rewrite via **temp file + `fsync` + atomic rename** (never in-place `truncate(0)`).

### 3.5 Three-File Power-Loss Recovery

When opening `SecureLog` in read-write mode:
1. Compute `idxEntries = floor(logIdxLen / 8)` and `mmrEntries = sizeToLeafCount(mmrSize)`.
2. `consistentCount = min(idxEntries, mmrEntries)`.
3. **Full-frame validation loop:** While `consistentCount > 0`, read `lastOffset` from `log.idx` at `(consistentCount - 1) * 8`:
   - Verify `lastOffset >= firstFrameOffset` and `lastOffset + headerSize <= logDatLen`.
   - Decode `lastPayloadLen` from header at `lastOffset`.
   - Verify `lastPayloadLen >= 0` and **`lastOffset + headerSize + lastPayloadLen <= logDatLen`** (using checked arithmetic).
   - If any check fails, decrement `consistentCount` and repeat.
4. Truncate `mmr.dat` to `leafCountToSize(consistentCount)`, truncate `log.idx` to `consistentCount * 8`, truncate `log.dat` to `expectedLogEnd` (or `firstFrameOffset` when `consistentCount == 0`), and prune `producers.idx` entries with `leafIndex >= consistentCount`.
5. **Read-Only Mode (`openReadOnly`):** MUST fail if the directory or required files do not exist, MUST open files read-only, and MUST NOT create or mutate any files on disk.

### 3.6 `RotatingSecureLog` & `SegmentGenesisAnchor` (`VHRSEG01`)

- Segments reside in subdirectories `seg-000000`, `seg-000001`, …
- Every segment after the first (`segId > 0`) MUST start at `leafIndex = 0` with a `SegmentGenesisAnchor` payload:
  ```text
  [8B  Magic ASCII "VHRSEG01"]
  [4B  previousSegmentId : int32 BE]
  [8B  previousMmrSize   : int64 BE]
  [8B  previousLeafCount : int64 BE]
  [4B  rootLen           : int32 BE]
  [rootLen bytes         : previousRoot]
  ```
- **Chain Verification Invariant (`verifyChain`):**
  - Segments MUST be strictly contiguous (`segIds[i] == segIds[i-1] + 1`). Any missing intermediate segment MUST cause `verifyChain()` to return `false`! (Retention pruning only ever deletes oldest segments from the front, never creating interior gaps.)
  - Every segment after the lowest retained segment MUST have `leafIndex 0` parse as `SegmentGenesisAnchor` matching the previous segment's `(id, mmrSize, leafCount, root)` in constant time.
- **Rotation Safety:** Rotation MUST NOT close/dispose the active segment until the next segment directory is initialized and its genesis anchor is durably written; on failure, the active segment MUST remain usable.

---

## 4. Snapshot & Signature Wire Formats

### 4.1 `SnapshotRecord` (`VHRSNAP2` / legacy `VHRSNAP1`)

Canonical V2 layout (`VHRSNAP2`):
```text
[8B  Magic "VHRSNAP2"]
[8B  mmrSize         : int64 BE]
[8B  leafCount       : int64 BE]
[4B  hashAlgorithmId : int32 BE (1 = SHA-256)]
[4B  rootLen][root bytes]
[8B  createdAtUnixMs : int64 BE]
[4B  nonceLen][nonce bytes]
[4B  signerIdLen][signerId UTF-8]
[4B  attrBlockLen]
  [2B attrCount : uint16 BE]
  For each attribute sorted by UTF-16 code units (.NET StringComparer.Ordinal):
    [2B keyLen : uint16 BE][key UTF-8]
    [4B valLen : int32 BE][val UTF-8]
```
Readers MUST also parse legacy `VHRSNAP1` (identical layout without the trailing `attrBlockLen` field).

### 4.2 `SignedSnapshot` (`VHRSGN01`)

```text
[8B  Magic "VHRSGN01"]
[4B  len][recordBytes]          -- canonical VHRSNAP1 or VHRSNAP2 bytes
[4B  len][rfc3161Token]         -- 0-length if absent
[4B  len][algorithmOidAscii]    -- ASCII dotted OID
[4B  len][localSignature]
[4B  len][signerCertificateDer] -- 0-length if absent
```
- No trailing bytes are permitted.
- **V1 Preservation Invariant:** `SignedSnapshot.Parse` MUST preserve the exact `recordBytes` parsed from the envelope so verification checks the signature and RFC 3161 token over the original signed bytes (including genuine `VHRSNAP1` snapshots), rather than re-serializing V1 as V2.
- **Algorithm Binding Invariant:** During verification, if `verifier.AlgorithmOid != signed.LocalSignatureAlgorithmOid`, verification MUST fail (not warn-only).

---

## 5. Signature Algorithms & Hybrid (Composite) Profile (`VHRHYB01`)

### 5.1 Standalone Algorithms (14)

| CLI Name | Enum Name | OID |
|---|---|---|
| `ecdsa-p256` | `EcdsaP256Sha256` | `1.2.840.10045.4.3.2` |
| `ecdsa-p384` | `EcdsaP384Sha384` | `1.2.840.10045.4.3.3` |
| `ecdsa-p521` | `EcdsaP521Sha512` | `1.2.840.10045.4.3.4` |
| `ed25519` | `Ed25519` | `1.3.101.112` |
| `ed448` | `Ed448` | `1.3.101.113` |
| `ml-dsa-44` | `MlDsa44` | `2.16.840.1.101.3.4.3.17` |
| `ml-dsa-65` | `MlDsa65` | `2.16.840.1.101.3.4.3.18` |
| `ml-dsa-87` | `MlDsa87` | `2.16.840.1.101.3.4.3.19` |
| `slh-dsa-sha2-128s` | `SlhDsaSha2_128s` | `2.16.840.1.101.3.4.3.20` |
| `slh-dsa-sha2-128f` | `SlhDsaSha2_128f` | `2.16.840.1.101.3.4.3.21` |
| `slh-dsa-sha2-192s` | `SlhDsaSha2_192s` | `2.16.840.1.101.3.4.3.22` |
| `slh-dsa-sha2-192f` | `SlhDsaSha2_192f` | `2.16.840.1.101.3.4.3.23` |
| `slh-dsa-sha2-256s` | `SlhDsaSha2_256s` | `2.16.840.1.101.3.4.3.24` |
| `slh-dsa-sha2-256f` | `SlhDsaSha2_256f` | `2.16.840.1.101.3.4.3.25` |

### 5.2 Hybrid (Classical + Post-Quantum) Algorithms (8)

| CLI Name | Enum Name | Classical | Post-Quantum | OID |
|---|---|---|---|---|
| `hybrid-ed25519-ml-dsa-44` | `HybridEd25519MlDsa44` | `Ed25519` | `MlDsa44` | `1.3.6.1.4.1.62850.1.1` |
| `hybrid-ecdsa-p256-ml-dsa-44` | `HybridEcdsaP256MlDsa44` | `EcdsaP256Sha256` | `MlDsa44` | `1.3.6.1.4.1.62850.1.2` |
| `hybrid-ed25519-ml-dsa-65` | `HybridEd25519MlDsa65` | `Ed25519` | `MlDsa65` | `1.3.6.1.4.1.62850.1.3` |
| `hybrid-ecdsa-p384-ml-dsa-65` | `HybridEcdsaP384MlDsa65` | `EcdsaP384Sha384` | `MlDsa65` | `1.3.6.1.4.1.62850.1.4` |
| `hybrid-ed448-ml-dsa-87` | `HybridEd448MlDsa87` | `Ed448` | `MlDsa87` | `1.3.6.1.4.1.62850.1.5` |
| `hybrid-ecdsa-p521-ml-dsa-87` | `HybridEcdsaP521MlDsa87` | `EcdsaP521Sha512` | `MlDsa87` | `1.3.6.1.4.1.62850.1.6` |
| `hybrid-ed25519-slh-dsa-sha2-128f` | `HybridEd25519SlhDsaSha2_128f` | `Ed25519` | `SlhDsaSha2_128f` | `1.3.6.1.4.1.62850.1.7` |
| `hybrid-ecdsa-p256-slh-dsa-sha2-128f` | `HybridEcdsaP256SlhDsaSha2_128f` | `EcdsaP256Sha256` | `SlhDsaSha2_128f` | `1.3.6.1.4.1.62850.1.8` |

### 5.3 Hybrid Signing & Verification (`VHRHYB01`)

To prevent component stripping and cross-protocol replay, BOTH component signers sign a domain-separated pre-image `M'`:

```text
M' = ASCII("VHRHYB01")             (8 bytes)
  || uint16_be(len(hybridOidAscii)) (2 bytes)
  || ASCII(hybridOidAscii)          (variable)
  || SHA-512(message)               (64 bytes)
```

- **Sign:**
  1. Compute `M'` from `(hybridOid, message)`.
  2. `sigClassical = classicalSigner.Sign(M')`
  3. `sigPqc = pqcSigner.Sign(M')`
  4. Encode hybrid signature:
     ```text
     [8B Magic "VHRHYB01"]
     [4B classicalSigLen : uint32 BE][sigClassical]
     [4B pqcSigLen       : uint32 BE][sigPqc]
     ```
- **Verify:**
  1. Parse magic `"VHRHYB01"`, `sigClassical`, `sigPqc`; reject trailing bytes or invalid lengths.
  2. Compute `M'` from `(hybridOid, message)`.
  3. Return `classicalVerifier.Verify(M', sigClassical) && pqcVerifier.Verify(M', sigPqc)` (BOTH MUST succeed).

### 5.4 Hybrid Key Encoding (PKCS#8 & SPKI PEM)

- **Private Key (`-----BEGIN PRIVATE KEY-----`):**
  ```asn1
  PrivateKeyInfo ::= SEQUENCE {
    version             INTEGER (0),
    privateKeyAlgorithm AlgorithmIdentifier { algorithm = <hybridOid> },
    privateKey          OCTET STRING -- DER of CompositePrivateKey
  }
  CompositePrivateKey ::= SEQUENCE {
    classicalPkcs8      OCTET STRING, -- standard DER PKCS#8 of classical component
    pqcPkcs8            OCTET STRING  -- standard DER PKCS#8 of PQC component
  }
  ```
- **Public Key (`-----BEGIN PUBLIC KEY-----`):**
  ```asn1
  SubjectPublicKeyInfo ::= SEQUENCE {
    algorithm           AlgorithmIdentifier { algorithm = <hybridOid> },
    subjectPublicKey    BIT STRING -- 0 unused bits, DER of CompositePublicKey
  }
  CompositePublicKey ::= SEQUENCE {
    classicalSpki       OCTET STRING, -- standard DER SPKI of classical component
    pqcSpki             OCTET STRING  -- standard DER SPKI of PQC component
  }
  ```

### 5.5 Key Interoperability Requirements

- **ML-DSA PKCS#8 (RFC 9881):** Readers MUST accept seed-only (`[0] OCTET STRING (32B)`), expanded-only (`OCTET STRING`), and `both` (`SEQUENCE { seed, expandedKey }`, as emitted by BouncyCastle).
- **SLH-DSA PKCS#8 (RFC 9909):** Readers MUST accept raw `4*n` private key octets as well as legacy inner-OCTET-STRING-wrapped keys.
- **Zeroization:** Implementations SHOULD zeroize secret key buffers on dispose/close/drop and write generated private key PEM files with `0600` permissions on Unix.

---

## 6. RFC 3161 TSA, X.509 & RFC 4998 ERS Verification Profile

- **RFC 3161:**
  - When a request includes a nonce, the TSA response MUST include the exact same nonce (omitted nonce MUST be rejected).
  - HTTP response size MUST be bounded (default max 4 MiB).
  - CMS `SignedData` MUST validate `contentType == id-ct-TSTInfo` (`1.2.840.113549.1.9.16.1.4`) and `messageDigest == H(TSTInfo)`.
  - TSA signer certificate MUST include ExtendedKeyUsage `id-kp-timeStamping` (`1.3.6.1.5.5.7.3.8`) when X.509 validation is performed.
  - RSA-PSS verification MUST parse `RSASSA-PSS-params` (hash algorithm, MGF1 hash, salt length) rather than assuming SHA-256.
  - Signer certificate matching MUST match `IssuerAndSerialNumber` or `SubjectKeyIdentifier` (no blind fallback to `certs[0]`).
- **X.509 Chain Validation:**
  - Validate validity window at target timestamp, issuer/subject chain, signatures, `BasicConstraints.cA` and `pathLenConstraint` on CAs, `KeyUsage` (`keyCertSign` on CAs, `digitalSignature` on leaf when present), and reject unrecognized critical extensions.
  - **Revocation (`--check-revocation`):** Implementations that do not support online CRL/OCSP revocation MUST fail closed with a clear error (`NotSupported`) rather than silently ignoring the flag.
- **RFC 4998 ERS:**
  - `EvidenceRecord` uses DER `IMPLICIT TAGS`: `[0] digestAlgorithm`, `[2] reducedHashtree`.
  - Trailing bytes after the top-level `SEQUENCE` MUST be rejected; ASN.1 nesting depth MUST be bounded (e.g., max 64 levels).
  - All `ArchiveTimeStamp` entries within a single `ArchiveTimeStampChain` MUST share the same digest algorithm.
  - In `reduceHashTree`, a 1-element `PartialHashtree` at level 0 containing only `hData` MUST pass `hData` through without double-hashing (RFC 4998 §4.2).
  - Each renewal timestamp MUST be monotonic and issued before the previous TSA certificate's `notAfter` expiry.

---

## 7. CLI Conformance Contract (`vmmr` / `MerkleMountainRange_CLI`)

- **Global flags (`--json`, `--quiet`, `--verbose`)** MUST work in any position (before or after command and subcommand, including `--json ers verify ...`).
- **Exit codes:** `0` = success/verified, `1` = verification/data/I/O failure, `2` = CLI usage/argument/unsupported error.
- **Commands:**
  - `selftest`
  - `info <dir> [--json]` (read-only; fails if `<dir>` does not exist)
  - `verify <dir> [--recover] [--snapshot <file>] [--public-key <pem>] [--tsa-trust <pem>] [--signer-trust <pem>] [--check-revocation] [--json]` (read-only by default; `--recover` runs 3-file recovery before verifying)
  - `append <dir> --data <utf8> [--producer <id> --seq <int64>] [--json]`
  - `prove <dir> --leaf <index> [--at-size <mmrSize>] [--out <proof.json>] [--json]` (read-only; generates an inclusion proof)
  - `prove <dir> --consistency --from-size <oldSize> [--to-size <newSize>] [--out <proof.json>] [--json]` (read-only; generates an append-only consistency proof)
  - `verify-proof <proof.json> [--root <hex>] [--old-root <hex>] [--new-root <hex>] [--json]` (offline verification without needing the log directory)
  - `verify-chain <root-dir> [--json]` (read-only `RotatingSecureLog` chain verification)
  - `keygen --algorithm <alg> --out <priv.pem> [--pub <pub.pem>] [--pqc-backend <auto|native|bouncycastle>]`
  - `sign <dir> --algorithm <alg> --key <priv.pem> --out <snap> [--cert <cert.pem>] [--signer-id <id>] [--operator <op>] [--attr <k=v>] [--tsa <url>] [--tsa-hash <alg>] [--pqc-backend <...>]`
  - `verify-snapshot <snap> --public-key <pem> [--tsa-trust <pem>] [--signer-trust <pem>] [--check-revocation] [--json]`
  - `ers {create|renew-ts|renew-hash|verify} ...`
  - `check-vectors <golden-vectors.json> [--json]` (verifies all sections of the frozen golden vector file)

### 7.1 Interchangeable Proof JSON Schema (`VHRPRF01`)

All hashes are uppercase hex strings.

- **Inclusion Proof:**
  ```json
  {
    "Format": "VHRPRF01",
    "Type": "inclusion",
    "LeafIndex": 3,
    "LeafPosition": 5,
    "MmrSize": 11,
    "Root": "HEX...",
    "LeafHash": "HEX...",
    "Path": ["HEX..."],
    "Peaks": ["HEX..."],
    "PeakIndex": 0
  }
  ```
- **Consistency Proof:**
  ```json
  {
    "Format": "VHRPRF01",
    "Type": "consistency",
    "OldSize": 4,
    "NewSize": 11,
    "OldRoot": "HEX...",
    "NewRoot": "HEX...",
    "OldPeaks": ["HEX..."],
    "NewPeaks": ["HEX..."],
    "ClimbHashes": ["HEX..."]
  }
  ```
- **`verify-proof --json` Output:**
  - Inclusion: `{ "Command": "verify-proof", "Type": "inclusion", "Verified": true, "LeafIndex": 3, "LeafPosition": 5, "MmrSize": 11, "ExpectedRoot": "HEX..." }`
  - Consistency: `{ "Command": "verify-proof", "Type": "consistency", "Verified": true, "OldSize": 4, "NewSize": 11, "OldRoot": "HEX...", "NewRoot": "HEX..." }`

### 7.2 Cross-Process Writer Locking

When opening a `SecureLog` in **read-write** mode, implementations MUST prevent concurrent writers from opening the same directory simultaneously:
- **.NET:** OS-level exclusive writer share (`FileShare.Read`) on `log.dat` / `log.idx` / `mmr.dat`.
- **Rust:** OS-level non-blocking exclusive file lock (`File::try_lock()` on `mmr.dat` / `log.dat`).
- **TypeScript (Node.js):** Atomic exclusive lockfile (`.vmmr.lock` via `O_CREAT | O_EXCL` containing PID + timestamp, released on `close()` / process exit, with stale-PID recovery when the owning process is no longer alive).
Read-only opens (`openReadOnly`) MUST NOT acquire exclusive writer locks and MUST NOT fail when a live writer holds the lock.
