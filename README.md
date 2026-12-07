# QuasarPQ Contracts

Post-Quantum Smart Wallet & Merkle WOTS+ Signature Verifier for Stellar Soroban (`quasarpq-labs`).

## Overview

`quasarpq-contracts` implements a Soroban custom account contract (`CustomAccountInterface`) that verifies **Merkle-authenticated Winternitz One-Time Signatures (WOTS+)** using Stellar's native `env.crypto().sha256()` host function, with optional **Hybrid (Ed25519 + WOTS+)** dual-signature enforcement and persistent spent-leaf anti-reuse tracking.

## Prerequisites

- Rust 1.85+ with `wasm32v1-none` or `wasm32-unknown-unknown` target
- Soroban / Stellar CLI (optional, for Testnet deployment)

## Build & Test

```bash
cargo test
cargo build --target wasm32v1-none --release
```

## License

MIT
