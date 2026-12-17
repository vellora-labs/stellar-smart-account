# Stellar smart accounts for VELLORA

Gasless Soroban smart accounts for the users of [VELLORA](https://appvellora.com), a PIX-to-crypto wallet in Brazil.
Each user controls a smart account with the Ed25519 key they already have in the app, never holds XLM, and never
needs a seed phrase or a new login. A relayer submits every transaction and pays every fee.

This repository is pre-award groundwork for VELLORA's Stellar Community Fund submission: it was built before any
award and is not billed to it. It runs on **testnet only** and is **not audited**.

## What works today

| Part | What it does | Status |
| --- | --- | --- |
| [`contracts/`](contracts/) | A per-user smart account on OpenZeppelin [`stellar-accounts`](https://crates.io/crates/stellar-accounts) 0.8.0, a shared Ed25519 verifier and a shared daily spending-limit policy | 11 Rust tests; deployed on testnet |
| [`demo/`](demo/) | End to end on testnet: deploy a user's account, deliver funds to it, transfer with the user's signature only, block a transfer over the daily limit, measure every fee | Run on 2026-12-17; results below |
| [`results/`](results/) | Every transaction of the demo run with its fee and a stellar.expert link | [`results/README.md`](results/README.md) |
| [`packages/stellar-classic/`](packages/stellar-classic/) | Classic XLM payments without the Stellar SDK: StrKey with checksum, XDR building, Ed25519 signing, a small Horizon client | 76 tests; written earlier for VELLORA's router, not yet reachable by users |

## How an account works

The constructor installs two OpenZeppelin context rules:

1. **daily-spend**: the user's key alone can call `transfer` on one token, up to a limit per rolling day, enforced
   by the spending-limit policy.
2. **admin**: everything else (transfers above the limit, other contracts, key rotation, upgrades) needs every
   admin signer, for example the user's key plus a recovery key the user enrolls.

Signers are `Signer::External(verifier, public_key)`: signatures are checked by one shared, stateless Ed25519
verifier contract, so a new user adds no new code. The signature covers the account, the payload and the chosen
rule, so a relayer cannot swap the rule after the user signed. Details: [`contracts/README.md`](contracts/README.md).

## Measured fees (testnet, 2026-12-17)

What the network charged the relayer, after the refund of unused resource fees. 1 XLM = 10,000,000 stroops.

| Cost | Paid | XLM |
| --- | --- | ---: |
| Smart account deployment | once per user | 0.1448 |
| Transfer signed by the user's key (steady state, policy enforced) | per transaction | 0.0190 |
| First transfer after deployment (tops up the account's rent to 30 days) | once per user per renewal | 0.2475 |
| Transfer signed by the user's and the recovery key (admin rule) | per transaction | 0.0936 |
| First delivery of funds to the account (creates its balance entry) | per user | 0.0499 |
| WASM uploads and the two shared deployments | once per network | 18.49 |
| Keeping the shared code and instances alive (about 23 days in this run) | per network, per renewal | 60.68 |

The transfer over the daily limit failed in simulation with `Error(Contract, #3221)` (`SpendingLimitExceeded`) and
was never submitted, so it cost nothing. Shared upkeep does not grow with the number of users; it is mostly rent on
the smart account WASM. Testnet fee and rent parameters can differ from mainnet's, so these are measured estimates,
not a mainnet quote. Every transaction and contract address: [`results/README.md`](results/README.md).

## How this maps to the submission

| Deliverable | What this repository already shows | What the award builds |
| --- | --- | --- |
| D1: smart account with the existing Web3Auth signer | Ed25519 external signer through a shared verifier, deployed and used on testnet | The production key path: the app's existing Web3Auth Ed25519 key signing the auth digest, and the backend deployer |
| D2: self hosted OpenZeppelin Relayer and core wallet | A relayer account as the source of every transaction; the user holds zero XLM | The self hosted OpenZeppelin Relayer with rate limit policies; send, receive and balances in the app |
| D3: daily spending limit | OpenZeppelin's spending-limit policy on the daily-spend rule, enforced on testnet | The time delayed limit increase |
| D15: relayer budget | Per-user and per-transaction fees measured above | Mainnet measurement and the per user daily sponsorship cap |

## Run it

Requirements: Rust (pinned in [`rust-toolchain.toml`](rust-toolchain.toml)) with the `wasm32v1-none` target, Node
22.18 or later, and `stellar-cli` 30 for the demo.

```sh
cargo test --workspace --locked          # contracts

cd packages/stellar-classic
npm ci && npm test && npm run typecheck  # classic payments

cd ../../demo
npm ci && npm run demo                   # testnet demo, see demo/README.md
```

The demo keeps its testnet keys outside the repository. Using one Ed25519 key on several chains is only safe if the
app never signs raw bytes supplied by someone else; see [`demo/README.md`](demo/README.md).

## Security

Unaudited, testnet only. Please report vulnerabilities privately: [`SECURITY.md`](SECURITY.md).

## License

Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
