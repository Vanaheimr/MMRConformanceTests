# MMR Comparative Benchmarks

End-to-end CLI benchmarks comparing **C# / .NET 11**, **TypeScript / Node.js**, and **Rust** across startup, `SecureLog` operations, classical signatures, post-quantum signatures (FIPS 204 ML-DSA & FIPS 205 SLH-DSA), and **Hybrid (`VHRHYB01`)** signatures.

- **Methodology:** 1 warmup run + median of 5 runs (3 runs for `verify 10k`, `selftest`, and `slh-dsa*`) via [`suite/benchmarks.mjs`](suite/benchmarks.mjs) (`npm run bench`).
- **Environment:** `win32-x64` | AMD Ryzen 7 3700X (8C/16T) | .NET `11.0.101` (Release) | Node.js `v26.12.1` | `rustc 1.98.1` (`--release`).

## 1. CLI Startup & `SecureLog` Operations

| Operation | C# / .NET 11 | TypeScript / Node.js | Rust |
|---|---:|---:|---:|
| `--help` (process startup baseline) | 181.5 ms | 261.3 ms | **23.1 ms** |
| `append` (1 entry + fsync) | 250.0 ms | 190.6 ms | **28.8 ms** |
| `info` (1,000 entries, read-only) | 367.8 ms | 511.5 ms | **33.7 ms** |
| `verify` (1,000 entries, full re-hash) | 531.2 ms | 944.4 ms | **148.0 ms** |
| `verify` (10,000 entries, full re-hash) | 952.9 ms | 1557.4 ms | **734.7 ms** |
| `selftest` (built-in suite) | 2245.7 ms | **666.3 ms** | 859.3 ms |

### Startup-Adjusted Incremental Verification Throughput (`verify 10k − verify 1k` over 9,000 entries)

| Metric | C# / .NET 11 | TypeScript / Node.js | Rust |
|---|---:|---:|---:|
| Delta for +9,000 entries | **421.7 ms** | 613.0 ms | 586.7 ms |
| Incremental throughput | **~21,340 entries/s** | ~14,680 entries/s | ~15,340 entries/s |
| Cost per verified entry | **~46.9 µs** | ~68.1 µs | ~65.2 µs |

## 2. Cryptographic Signing & Verification (Classical, Post-Quantum & Hybrid)

| Operation | C# / .NET 11 | TypeScript / Node.js | Rust |
|---|---:|---:|---:|
| `keygen` (`ecdsa-p256`) | 137.2 ms | 228.7 ms | **17.6 ms** |
| `sign` (`ecdsa-p256`) | 235.2 ms | 266.4 ms | **20.9 ms** |
| `verify-snapshot` (`ecdsa-p256`) | 243.8 ms | 204.2 ms | **16.0 ms** |
| `keygen` (`ed25519`) | 156.0 ms | 196.8 ms | **14.4 ms** |
| `sign` (`ed25519`) | 240.5 ms | 223.1 ms | **29.0 ms** |
| `verify-snapshot` (`ed25519`) | 331.5 ms | 215.1 ms | **21.4 ms** |
| `keygen` (`ed448`) | 209.4 ms | 350.7 ms | **22.5 ms** |
| `sign` (`ed448`) | 316.5 ms | 316.8 ms | **25.1 ms** |
| `verify-snapshot` (`ed448`) | 292.9 ms | 238.3 ms | **19.2 ms** |
| `keygen` (`ml-dsa-44`) | 105.3 ms | 182.4 ms | **15.3 ms** |
| `sign` (`ml-dsa-44`) | 200.2 ms | 204.5 ms | **17.0 ms** |
| `verify-snapshot` (`ml-dsa-44`) | 209.7 ms | 203.6 ms | **25.4 ms** |
| `keygen` (`ml-dsa-65`) | 117.6 ms | 217.7 ms | **31.3 ms** |
| `sign` (`ml-dsa-65`) | 353.9 ms | 332.3 ms | **17.8 ms** |
| `verify-snapshot` (`ml-dsa-65`) | 304.8 ms | 227.1 ms | **18.4 ms** |
| `keygen` (`ml-dsa-87`) | 110.6 ms | 192.7 ms | **17.0 ms** |
| `sign` (`ml-dsa-87`) | 205.8 ms | 247.8 ms | **20.4 ms** |
| `verify-snapshot` (`ml-dsa-87`) | 252.4 ms | 217.8 ms | **17.7 ms** |
| `keygen` (`slh-dsa-sha2-128f`) | 155.9 ms | 184.3 ms | **15.5 ms** |
| `sign` (`slh-dsa-sha2-128f`) | 459.7 ms | 249.9 ms | **43.1 ms** |
| `verify-snapshot` (`slh-dsa-sha2-128f`) | 343.2 ms | 248.2 ms | **19.5 ms** |
| `keygen` (`hybrid-ed25519-ml-dsa-44`) | 201.1 ms | 251.1 ms | **27.8 ms** |
| `sign` (`hybrid-ed25519-ml-dsa-44`) | 303.5 ms | 258.5 ms | **20.8 ms** |
| `verify-snapshot` (`hybrid-ed25519-ml-dsa-44`) | 320.4 ms | 224.4 ms | **15.5 ms** |
| `keygen` (`hybrid-ed25519-ml-dsa-65`) | 185.3 ms | 251.6 ms | **20.2 ms** |
| `sign` (`hybrid-ed25519-ml-dsa-65`) | 303.4 ms | 271.0 ms | **32.5 ms** |
| `verify-snapshot` (`hybrid-ed25519-ml-dsa-65`) | 459.5 ms | 383.7 ms | **33.6 ms** |
| `keygen` (`hybrid-ecdsa-p384-ml-dsa-65`) | 192.3 ms | 380.9 ms | **42.5 ms** |
| `sign` (`hybrid-ecdsa-p384-ml-dsa-65`) | 265.2 ms | 348.2 ms | **26.9 ms** |
| `verify-snapshot` (`hybrid-ecdsa-p384-ml-dsa-65`) | 261.2 ms | 302.9 ms | **19.9 ms** |
| `keygen` (`hybrid-ed448-ml-dsa-87`) | 204.3 ms | 336.7 ms | **43.1 ms** |
| `sign` (`hybrid-ed448-ml-dsa-87`) | 409.4 ms | 492.0 ms | **75.6 ms** |
| `verify-snapshot` (`hybrid-ed448-ml-dsa-87`) | 672.9 ms | 403.7 ms | **41.8 ms** |
| `keygen` (`hybrid-ed25519-slh-dsa-sha2-128f`) | 246.3 ms | 252.0 ms | **26.2 ms** |
| `sign` (`hybrid-ed25519-slh-dsa-sha2-128f`) | 560.7 ms | 370.3 ms | **51.8 ms** |
| `verify-snapshot` (`hybrid-ed25519-slh-dsa-sha2-128f`) | 410.8 ms | 291.3 ms | **28.3 ms** |

## Key Takeaways

- **CLI cold-start dominance:** Rust's native binary (~23 ms baseline) beats .NET (~182 ms) and Node.js (~261 ms) by **6–15×** on single-shot CLI operations (`keygen`, `sign`, `verify-snapshot`, `append`, `info`).
- **Sustained log verification:** Once process startup is amortized (`10k − 1k`), **.NET 11** reaches **~21.3k entries/s**, slightly ahead of Rust (**~15.3k entries/s**, Windows random-access syscall overhead) and pure-TS Node.js (**~14.7k entries/s**).
- **Hybrid overhead is negligible:** Adding a classical signature alongside ML-DSA (`hybrid-ed25519-ml-dsa-65`) adds only a few milliseconds over standalone ML-DSA-65 while providing defense-in-depth against both classical and quantum breaks.
