# MMR Conformance Tests

[![Conformance CI](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/ci.yml)
[![Conformance Nightly](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/nightly.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Cross-implementation conformance test suite, frozen binary golden test vectors, external-tool interoperability checks, and comparative benchmarks for the Vanaheimr **Merkle Mountain Range (MMR)** implementations:

| Implementation | Repository | Runtime / Crypto |
|---|---|---|
| **C# / .NET 11** | [Vanaheimr/MerkleMountainRange.NET](https://github.com/Vanaheimr/MerkleMountainRange.NET) | .NET 11 (`ECDsa`, native `MLDsa`/`SlhDsa`, BouncyCastle 2.7, `System.Security.Cryptography.Pkcs`) |
| **TypeScript** | [Vanaheimr/MerkleMountainRange.TS](https://github.com/Vanaheimr/MerkleMountainRange.TS) | Node.js 26+ `node:crypto` (OpenSSL 3.5+ native ECDSA, EdDSA, ML-DSA, SLH-DSA; zero runtime deps) |
| **Rust** | [Vanaheimr/MerkleMountainRange.RS](https://github.com/Vanaheimr/MerkleMountainRange.RS) | Rust 2024 (`p256`/`p384`/`p521`, `ed25519-dalek`, `ed448-goldilocks-plus`, `ml-dsa`, pure-Rust FIPS 205 SLH-DSA) |

## Conformance Suites

1. **`suite/01-golden-vectors.test.mjs`** — Verifies all implementations against frozen binary golden test vectors (`vectors/golden-vectors.json`: `mmr.dat` `VHRMMR01`, `log.dat` `VHRLOG01`, `log.idx`, `producers.idx`, `VHRSEG01`, `VHRSNAP2`, `VHRSGN01`, RFC 4998 DER) and runs each implementation's built-in `selftest`.
2. **`suite/02-securelog-matrix.test.mjs`** — 1-bit tamper detection across `log.dat` and `mmr.dat`, legacy preamble-less `log.dat` compatibility, and identical 3-file (+ `producers.idx`) power-loss crash recovery across all implementations.
3. **`suite/03-signing-matrix.test.mjs`** — Full **N × N × 14** cryptographic signing & verification matrix covering all 14 algorithms (`ecdsa-p256/384/521`, `ed25519`, `ed448`, `ml-dsa-44/65/87`, `slh-dsa-sha2-128s/f/192s/f/256s/f`), including audit attributes, tamper rejection, and cross-loading PKCS#8 private keys across implementations.
4. **`suite/04-ers-rfc3161-matrix.test.mjs`** — Cross-implementation RFC 3161 `TimeStampToken` verification, X.509 signer certificate trust-anchor chain validation, and multi-chain RFC 4998 `EvidenceRecord` verification (§5.1 time-stamp renewal + §5.2 hash-tree renewal + negative trust-anchor checks).
5. **`suite/05-external-openssl.test.mjs`** — Interoperability against external **OpenSSL CLI** (OpenSSL-generated ECDSA/Ed25519 PKCS#8 keys and X.509 certificates signed and verified by all three MMR implementations).
6. **`suite/benchmarks.mjs`** — Comparative end-to-end CLI latency benchmarks across `.NET`, `TypeScript`, and `Rust`.

## External Libraries & Standards for Extended Testing

- **Wire-level standards interoperability** (shared binary/ASN.1/PEM standards):
  - **OpenSSL 3.5+ CLI / `libcrypto`** (`openssl genpkey`, `openssl x509`, `openssl ts -query/-reply/-verify` for ECDSA, EdDSA, ML-DSA, SLH-DSA, X.509, and RFC 3161 CMS tokens)
  - **BouncyCastle (Java `bcpkix` / .NET)** — independent RFC 3161 & RFC 4998 (`ERSEvidenceRecord`) reference implementation
  - **NIST ACVP / FIPS 204 & FIPS 205 Known Answer Tests** & **RFC 8032 / RFC 6979** vectors
  - **Python `cryptography` / `asn1crypto`** and **Go `crypto/*` + Cloudflare `circl`** (independent PQC/ASN.1 verifiers)
  - **Public RFC 3161 TSAs** (`freetsa.org`, DigiCert, Sectigo) and **EU DSS** (eIDAS RFC 4998 validation)
- **MMR algorithmic / position-math comparison**:
  - **Tari / Grin `tari_mmr`** (1-based post-order MMR indexing — identical height/peak/sibling math)
  - **Nervos `ckb-merkle-mountain-range`** (pluggable `Merge` trait for structural & proof-path comparison)
  - **IETF SCITT / `draft-ietf-cose-merkle-tree-proofs`** (`go-datatrails-merklelog` — 0-based MMR proof topology)

## Quick Start

```bash
git clone --recursive https://github.com/Vanaheimr/MMRConformanceTests.git
cd MMRConformanceTests

# Build .NET 11, TypeScript, and Rust in Release mode
npm run build-all

# Run the full 3-way conformance test suite
npm test

# Run comparison benchmarks
npm run bench
```
