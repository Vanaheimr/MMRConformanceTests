# Merkle Mountain Range Conformance Tests

[![CI](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/nightly.yml)

Cross-implementation conformance test suite, formal wire-format specification ([SPEC.md](SPEC.md)), frozen binary golden test vectors, differential fuzzing, external-tool interoperability checks, and comparative benchmarks ([BENCHMARKS.md](BENCHMARKS.md)) for the Vanaheimr **Merkle Mountain Range (MMR)** implementations:

| Implementation | Repository | Runtime / Crypto |
|---|---|---|
| **C# / .NET 11** | [Vanaheimr/MerkleMountainRange.NET](https://github.com/Vanaheimr/MerkleMountainRange.NET) | .NET 11 (`ECDsa`, native `MLDsa`/`SlhDsa`, BouncyCastle 2.7, `System.Security.Cryptography.Pkcs`, `VHRHYB01` hybrids) |
| **TypeScript** | [Vanaheimr/MerkleMountainRange.TS](https://github.com/Vanaheimr/MerkleMountainRange.TS) | Node.js 24.11+ & zero-dep Browser ESM / pure-TS `@noble/*` (`@noble/hashes`, `@noble/curves`, `@noble/post-quantum` — ECDSA, EdDSA, ML-DSA, SLH-DSA, `VHRHYB01` hybrids, pure-TS X.509/CMS) |
| **Rust** | [Vanaheimr/MerkleMountainRange.RS](https://github.com/Vanaheimr/MerkleMountainRange.RS) | Rust 2024, 0 `unsafe` (`p256`/`p384`/`p521`, `ed25519-dalek`, `ed448-goldilocks-plus`, `ml-dsa`, pure-Rust FIPS 205 SLH-DSA, `VHRHYB01` hybrids) |
| **Browser WebApp** | [Vanaheimr/MMRValidator](https://github.com/Vanaheimr/MMRValidator) ([Live](https://vanaheimr.github.io/MMRValidator/)) | Static client-side validator (`apps/MMRValidator`) running `@vanaheimr/mmr/browser` + independent **Rust/WASM (`wasm32`) Second Opinion** for `VHRPRF01` proofs, `VHRSGN01`/`VHRHYB01` snapshots (with color-coded hexdump), RFC 3161/4998 ERS, `SecureLog` inspection, and `.mmrbundle` ZIP archives |

## Documentation & Specifications

- **[SPEC.md](SPEC.md)** — Normative formal specification of MMR position math, hash domain separation, `VHRMMR01` / `VHRLOG01` / `VHRSEG01` / `VHRSNAP1` / `VHRSNAP2` / `VHRSGN01` binary layouts, `VHRHYB01` hybrid signatures, 3-file power-loss recovery, RFC 3161 / RFC 4998 verification profiles, and CLI contract.
- **[BENCHMARKS.md](BENCHMARKS.md)** — Measured end-to-end CLI & incremental throughput benchmark tables across `.NET 11`, `TypeScript`, and `Rust`.

## Conformance Suites

1. **`suite/01-golden-vectors.test.mjs`** — Verifies all implementations against **every section** of `vectors/golden-vectors.json` (`positionMath`, `hashVectors`, `mmrRoots`, `secureLogVector`, `wireFormats`: `VHRSEG01`/`VHRSNAP2`/`VHRSGN01`/RFC 4998 DER, and `hybridVector` `VHRHYB01`) via `check-vectors` and runs each implementation's built-in `selftest`.
2. **`suite/02-securelog-matrix.test.mjs`** — Read-only `info`/`verify`/`verify-chain` missing-directory safety, N×N cross-implementation `append` + replay protection, N×N CLI `prove` / `verify-proof` (inclusion, historical inclusion, consistency, offline tamper rejection), 1-bit tamper detection across `log.dat` and `mmr.dat`, legacy preamble-less `log.dat`, read-only non-mutating verify + explicit `--recover` 3-file power-loss recovery (incl. mid-payload truncation), and `RotatingSecureLog` `verify-chain` + middle-segment deletion rejection.
3. **`suite/03-signing-matrix.test.mjs`** — Full **N × N × 22** cryptographic signing & verification matrix covering all **14 standalone** (`ecdsa-p256/384/521`, `ed25519`, `ed448`, `ml-dsa-44/65/87`, `slh-dsa-sha2-128s/f/192s/f/256s/f`) and **8 Hybrid (`VHRHYB01`)** algorithms (`hybrid-ed25519-ml-dsa-44/65`, `hybrid-ecdsa-p256-ml-dsa-44`, `hybrid-ecdsa-p384-ml-dsa-65`, `hybrid-ed448-ml-dsa-87`, `hybrid-ecdsa-p521-ml-dsa-87`, `hybrid-ed25519/ecdsa-p256-slh-dsa-sha2-128f`), including classical/PQC half-tamper rejection, PKCS#8 cross-loading, and BouncyCastle RFC 9881/9909 interop.
4. **`suite/04-ers-rfc3161-matrix.test.mjs`** — Cross-implementation RFC 3161 `TimeStampToken` verification, X.509 signer certificate trust-anchor chain validation, multi-chain RFC 4998 `EvidenceRecord` verification (§5.1 + §5.2), global `--json ers verify` flag-order invariance, and fail-closed `--check-revocation`.
5. **`suite/05-external-openssl.test.mjs`** — Interoperability against external **OpenSSL CLI** (ECDSA P-256/P-384/P-521, Ed25519, Ed448, X.509 certificates, and automatic OpenSSL 3.5+ ML-DSA/SLH-DSA PQC testing).
6. **`suite/06-differential-fuzz.test.mjs`** — Seeded deterministic **differential fuzzing** across `.NET`, `TypeScript`, and `Rust` (randomized 4-file crash/truncation recovery equivalence + adversarial malformed `SignedSnapshot`/DER/ERS corpus asserting zero crashes/panics).
7. **`suite/07-nist-acvp-kat.test.mjs`** — Official **NIST ACVP FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA)** Known-Answer Tests (`vectors/nist-acvp-kat.json`: `keyGen`, deterministic `sigGen`, and `sigVer` across all 3 ML-DSA and all 6 SLH-DSA-SHA2 parameter sets).
8. **`suite/benchmarks.mjs`** — Comparative end-to-end CLI benchmarks (1 warmup + median of 5 runs) across `.NET`, `TypeScript`, and `Rust`.

## Quick Start

```bash
git clone --recursive https://github.com/Vanaheimr/MMRConformanceTests.git
cd MMRConformanceTests

# Build .NET 11, TypeScript, and Rust in Release mode
npm run build-all

# Run the full 3-way conformance + differential fuzzing suite
npm test

# Run only differential fuzzing
npm run fuzz

# Run comparison benchmarks
npm run bench
```
