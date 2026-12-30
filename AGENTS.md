# AGENTS.md

Guidance for AI coding agents working in `Vanaheimr/MMRConformanceTests`.

## Project Overview

`MMRConformanceTests` is the cross-implementation conformance suite, formal wire-format specification ([SPEC.md](SPEC.md)), frozen binary golden vectors, official NIST ACVP KATs, differential fuzzing harness, and comparative benchmark runner for all Vanaheimr **Merkle Mountain Range (MMR)** implementations:

- `libs/MerkleMountainRange.NET` — C# / .NET 11 (`Vanaheimr.Mmr`)
- `libs/MerkleMountainRange.TS` — TypeScript Node + Zero-Dep Browser ESM (`@vanaheimr/mmr`)
- `libs/MerkleMountainRange.RS` — Rust 2024, 0 `unsafe` (`vanaheimr-mmr`)
- `apps/MMRValidator` — Static client-side Browser Validator WebApp (`Vanaheimr/MMRValidator`)

## Repository Layout

```text
├── SPEC.md                              # Normative v1.1 protocol, wire formats, VHRHYB01, VHRPRF01 & CLI contract
├── BENCHMARKS.md                        # Measured end-to-end CLI & incremental throughput tables
├── scripts/
│   ├── build-all.mjs                    # Builds .NET (Release), TypeScript (tsup), and Rust (Release)
│   └── generate-vectors.mjs             # Regenerates frozen vectors/golden-vectors.json (schema v2)
├── vectors/
│   ├── golden-vectors.json              # Frozen binary test vectors (positionMath, hashes, roots, logs, wire formats, VHRHYB01)
│   └── nist-acvp-kat.json               # Official NIST ACVP FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA) KATs
├── suite/
│   ├── adapters.mjs                     # CLI discovery & sync/async runner adapters for net, ts, rs
│   ├── 01-golden-vectors.test.mjs       # selftest + check-vectors + frozen SecureLog bytes
│   ├── 02-securelog-matrix.test.mjs     # Read-only safety, N×N append/replay, prove/verify-proof, tamper, recovery, rotation
│   ├── 03-signing-matrix.test.mjs       # Full N×N×22 signing matrix (14 standalone + 8 VHRHYB01 hybrids + BC PKCS#8)
│   ├── 04-ers-rfc3161-matrix.test.mjs   # RFC 3161 TSA, X.509 trust anchors, multi-chain RFC 4998 ERS, fail-closed revocation
│   ├── 05-external-openssl.test.mjs     # OpenSSL CLI classical & OpenSSL 3.5+ ML-DSA/SLH-DSA interop
│   ├── 06-differential-fuzz.test.mjs    # Seeded differential crash-recovery & adversarial parser fuzzing
│   ├── 07-nist-acvp-kat.test.mjs        # Official NIST ACVP FIPS 204 & 205 byte-exact KATs
│   └── benchmarks.mjs                   # Comparative CLI benchmarks across .NET, TS, Rust
├── libs/                                # Git submodules: .NET, TS, RS
└── apps/                                # Git submodule: MMRValidator WebApp
```

## Build, Test & Benchmark Commands

```bash
# Build .NET 11, TypeScript, and Rust in Release mode
npm run build-all

# Run all 7 conformance suites (01..07)
npm test

# Run only differential fuzzing
npm run fuzz

# Run comparative benchmarks
npm run bench

# Regenerate frozen golden vectors (ONLY when intentionally bumping schema/spec)
npm run generate-vectors
```

## Normative Invariants & Conventions

- **[SPEC.md](SPEC.md) is the single source of truth.** Never change wire formats (`VHRMMR01`, `VHRLOG01`, `VHRSEG01`, `VHRSNAP1`/`2`, `VHRSGN01`, `VHRHYB01`, `VHRPRF01`), domain-separation tags (`0x00`–`0x03`), OIDs, or CLI JSON/exit-code contracts without updating `SPEC.md` and preserving backward-compatible readers across all 3 implementations.
- **Do not overwrite `vectors/golden-vectors.json`** unless intentionally adding new sections or bumping `schemaVersion` — existing frozen bytes must remain valid forever.
- **Submodule update discipline:** Always commit and push changes inside the respective sub-repository (`libs/*` or `apps/*`) to all configured remotes (`origin`, `git1`, `git2`) *before* committing and pushing updated submodule pointers in this root repository.
- **Clean temp isolation:** Every suite test must create isolated `os.tmpdir()` directories and remove them in `finally` / `after`.

## Verification Checklist Before Finishing Changes

1. `npm run build-all` succeeds across `.NET`, `TypeScript`, and `Rust`.
2. `npm test` passes with 0 failures across all active suites.
3. All submodule pointers point to commits pushed to `origin` (and `git1`/`git2` mirrors).
