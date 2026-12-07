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

## Why Post-Quantum on Stellar?

Classical Stellar accounts rely on Ed25519 elliptic-curve signatures. A sufficiently powerful fault-tolerant quantum computer running Shor's algorithm can derive Ed25519 private keys from exposed public keys on the ledger.

`QuasarAccount` solves this on Soroban today without protocol forks:
- **Native SHA-256 WOTS+ (`w=16`, `n=32`, `len=67`)**: Fits comfortably within Soroban's transaction CPU and memory budgets.
- **Domain-Separated Hashing**: Explicit prefixes (`QPQ1`, `QPQ_PK`, `QPQ_NODE`) prevent multi-target and leaf/internal-node confusion attacks.
- **Atomic Initialization (`__constructor`)**: Prevents deploy-to-init front-running.
- **Anti-Reuse Guard**: Permanently marks each spent `(generation, leaf_index)` in Soroban persistent storage with TTL extension.
- **Hybrid Mode**: Requires both a classical Ed25519 signature (e.g. Freighter/hardware wallet) and a WOTS+ proof for defense-in-depth.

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
