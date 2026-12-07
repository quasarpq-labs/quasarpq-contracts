# QuasarPQ Contracts

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Stellar Soroban](https://img.shields.io/badge/Stellar-Soroban%20SDK%2030-7c3aed.svg)](https://soroban.stellar.org/)
[![Drips Wave](https://img.shields.io/badge/Drips-Wave%20Open%20Source-0ea5e9.svg)](https://drips.network/wave)

**Post-Quantum Smart Wallet & Merkle WOTS+ Signature Verifier for Stellar Soroban.**

`quasarpq-contracts` is the on-chain smart-account layer of the **QuasarPQ** ecosystem (`quasarpq-labs`). It implements Soroban's `CustomAccountInterface` (`__check_auth`) using **Merkle-authenticated Winternitz One-Time Signatures (WOTS+)** powered by Stellar's native `env.crypto().sha256()` host function, with optional **Hybrid (Ed25519 + WOTS+)** dual-signature enforcement.

---

## Ecosystem Repositories

| Repository | Purpose | Stack |
| :--- | :--- | :--- |
| **[quasarpq-contracts](https://github.com/quasarpq-labs/quasarpq-contracts)** | Soroban `__check_auth` PQ Smart Vault & WOTS+ verifier | Rust, Soroban SDK 30, WASM |
| **[quasarpq-backend](https://github.com/quasarpq-labs/quasarpq-backend)** | Quantum-Exposure Scanner API, WOTS+ SDK & atomic leaf store | TypeScript, Hono, SQLite |
| **[quasarpq-frontend](https://github.com/quasarpq-labs/quasarpq-frontend)** | Dark Quantum/Aerospace Web UI & client-side keygen | Next.js 15, Tailwind, WalletKit |

---

## What It Does

`quasarpq-contracts` is the on-chain smart-account layer of **QuasarPQ** (`quasarpq-labs`). It lets any Stellar user or organization deploy a **quantum-resistant smart wallet** on Soroban that verifies **Merkle-authenticated Winternitz One-Time Signatures (WOTS+)**—with optional **Hybrid (Ed25519 + WOTS+)** dual-signature enforcement—using Stellar's native `SHA-256` host function.

## The Problem It Solves

Every standard Stellar account relies on classical **Ed25519** elliptic-curve cryptography. Once a user broadcasts a signed transaction, their public key and signature are permanently visible on the public ledger—leaving long-term vaults vulnerable to **"harvest-now, forge-later"** attacks by future fault-tolerant quantum computers running Shor's algorithm. Until now, Stellar developers had no Soroban-compatible, CPU-budget-safe post-quantum signature verifier or anti-reuse one-time-signature account contract.

## Who It Is For

- **Long-Term Stellar Holders & Treasuries** protecting high-value XLM or Soroban Asset Contract (SAC) reserves against future quantum key-recovery attacks.
- **DAO & Institutional Custody Teams** wanting **Hybrid (Ed25519 + WOTS+)** defense-in-depth without giving up existing wallet workflows.
- **Soroban & Cryptography Developers** building post-quantum account abstraction (`__check_auth`) and hash-based signature schemes on Stellar.
- **Drips Wave Open-Source Contributors** looking for well-scoped Rust, Soroban, and post-quantum cryptography issues.

---

## Quickstart

### Prerequisites
- Rust `1.85+` with `wasm32v1-none` target (`rustup target add wasm32v1-none`)
- Optional: `stellar-cli` v30+ for Testnet deployment

### Run Tests
```bash
cargo test
```

### Build Release WASM
```bash
STELLAR_CLI_VERSION=30.0.0 cargo build --target wasm32v1-none --release
```
The compiled contract artifact is output to `target/wasm32v1-none/release/quasarpq_account.wasm`.

---

## Contributing & Drips Wave

We welcome open-source contributors via **[Drips Wave](https://drips.network/wave)**!
- Browse open issues labeled `good first issue` or `ready-for-agent`.
- Read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a Pull Request.
- Review [SECURITY.md](./SECURITY.md) for responsible disclosure of cryptographic or smart-contract issues.

## License

MIT — see [LICENSE](./LICENSE).
