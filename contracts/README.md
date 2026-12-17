# Soroban contracts

Three small contracts that give every user a Stellar smart account controlled
by the Ed25519 key they already have, with a daily spending limit. All
authorization logic comes from OpenZeppelin's
[`stellar-accounts`](https://crates.io/crates/stellar-accounts) library; the
code in this directory wires it together and adds no cryptography of its own.

| Crate | Deployed | What it does |
|-------|----------|--------------|
| [`smart-account`](./smart-account/src/lib.rs) | once per user | The user's account (`C...` address). Holds assets and implements `__check_auth` with OpenZeppelin's `do_check_auth`. |
| [`ed25519-verifier`](./ed25519-verifier/src/lib.rs) | once per network | Stateless verifier for `Signer::External` Ed25519 keys (OpenZeppelin's `verifiers::ed25519`). |
| [`spending-limit-policy`](./spending-limit-policy/src/lib.rs) | once per network | Rolling-window spending limit (OpenZeppelin's `policies::spending_limit`), storing state per account and rule. |

Versions: `stellar-accounts` 0.8.0, `stellar-contract-utils` 0.8.0,
`soroban-sdk` 28.0.0 (the version `stellar-accounts` 0.8.0 requires), Rust
1.93.1 (pinned in `rust-toolchain.toml`), target `wasm32v1-none`. The contracts
were deployed and exercised on testnet running protocol 30.

## How the user signs

The signer is `Signer::External(verifier, public_key)`, where `public_key` is
the raw 32-byte Ed25519 public key. In production this is the user's existing
Web3Auth key, the same Ed25519 key the app already uses to sign Solana
transactions, so the user gets a Stellar account with no seed phrase, no new
login and no XLM. The user never has a `G...` account: a relayer submits the
transaction and pays the fee, and the smart account only checks the user's
signature inside `__check_auth`.

For each authorization the key signs a 32-byte digest defined by OpenZeppelin:

```text
signature_payload = sha256(HashIdPreimage::SorobanAuthorization...)   // from the host
digest = sha256(XDR(AuthDigestPreimage {
    account,            // this smart account
    context_rule_ids,   // the rule chosen for each auth context
    signature_payload,
}))
```

Binding `account` and `context_rule_ids` means a relayer can neither replay the
signature on another account nor move it to a weaker rule. The client side of
this (TypeScript) is in [`demo/src/smart-account.ts`](../demo/src/smart-account.ts),
and the Rust tests build the same entries.

## Authorization model

The constructor creates two OpenZeppelin context rules:

| id | name | scope | signers | policies |
|----|------|-------|---------|----------|
| 0 | `daily-spend` | `CallContract(token)` | `owner` | spending limit (`spending_limit` per `period_ledgers`) |
| 1 | `admin` | `Default` (any call) | `admin_signers` | none, so every admin signer must sign |

```rust
pub fn __constructor(
    e: &Env,
    owner: Signer,
    admin_signers: Vec<Signer>,
    token: Address,
    spending_limit_policy: Address,
    spending_limit: i128,
    period_ledgers: u32,
)
```

- Rule 0 lets the owner key alone call `transfer` on one token (the native XLM
  Stellar Asset Contract in the demo; a stablecoin SAC in production), up to the
  limit in a rolling window of `period_ledgers` (17,280 ledgers = 1 day at
  5 seconds per ledger). The OpenZeppelin policy rejects any other function on
  that token, such as `approve` or `burn`, and rejects a transfer that would
  exceed the window total with `SpendingLimitExceeded` (error 3221).
- Rule 1 covers everything else: amounts above the limit, other tokens and
  contracts, and account management (`add_signer`, `remove_signer`,
  `add_context_rule`, the policy's `set_spending_limit`, `upgrade`). Every
  write function requires the account's own authorization, which only this
  rule can give.

With `admin_signers = [owner, recovery]` a leaked owner key can move at most
the daily limit, and anything else needs the second key as well. This is the
configuration the demo deploys. With `admin_signers = [owner]` the owner can
pick rule 1 and skip the limit, so the limit is only a guard rail in the
client. The choice is made per account at deployment.

The account also implements OpenZeppelin's `SmartAccount` (rule, signer and
policy management, plus the `auth_digest` view), `ExecutionEntryPoint`
(`execute`) and `Upgradeable` (`upgrade`), all with OpenZeppelin's default
implementations.

## Rent

Soroban entries pay rent to stay live. The deployment prepays the minimum TTL
of the network for the account's entries (7 days on testnet). After that:

- the smart account extends its own instance in `__check_auth` (to 30 days once
  fewer than 29 are left, the same window OpenZeppelin uses), and
  OpenZeppelin extends the rules, signers and policy data it reads, so an active
  account pays its rent through ordinary transactions;
- the extension covers the instance only, not the WASM code entry. The code is
  shared by every account, so the operator keeps it alive with one
  `ExtendFootprintTtl` transaction (the demo's "shared upkeep" step) and user
  transactions never pay for it;
- an account left idle past its TTL is archived, not deleted, and can be
  restored with a `RestoreFootprint` transaction.

Measured numbers are in [`results/`](../results/README.md).

## Build and test

```sh
rustup target add wasm32v1-none   # done automatically by rust-toolchain.toml
cargo test                        # unit tests (no network)
stellar contract build            # stellar-cli 30.0.1; WASMs in target/wasm32v1-none/release/
```

Expected output of `stellar contract build` with the pinned toolchain:

| WASM | Size |
|------|-----:|
| `smart_account.wasm` | 48,699 bytes |
| `spending_limit_policy.wasm` | 16,443 bytes |
| `ed25519_verifier.wasm` | 1,544 bytes |

The tests in [`smart-account/src/test.rs`](./smart-account/src/test.rs) sign
real Soroban authorization entries with Ed25519 keys and let the host run
`__check_auth`, the verifier and the policy while moving a Stellar Asset
Contract token. Nothing in the smart account path is mocked; only the token
issuer's `mint` is.

| Test | Proves |
|------|--------|
| `constructor_installs_spend_and_admin_rules` | the two rules and their signers and policy |
| `owner_signature_authorizes_sac_transfer` | a valid Ed25519 signature authorizes a SAC transfer |
| `transfers_up_to_the_daily_limit_succeed` | the full allowance can be spent |
| `signature_from_another_key_is_rejected` | a signature made by the wrong key fails in the verifier |
| `signer_not_in_the_rule_is_rejected` | a key the account does not know fails (`UnauthorizedSigner`, 3016) |
| `transfer_over_the_daily_limit_is_rejected` | one transfer above the limit fails (`SpendingLimitExceeded`, 3221) |
| `cumulative_transfers_over_the_daily_limit_are_rejected` | the limit applies to the window total |
| `rejected_transfer_moves_no_funds` | balances are unchanged after a rejection |
| `allowance_is_restored_after_one_day` | the window rolls after 17,280 ledgers |
| `owner_alone_cannot_use_the_admin_rule` | choosing rule 1 does not bypass the limit (`UnvalidatedContext`, 3002) |
| `owner_and_recovery_keys_can_exceed_the_limit` | both admin keys together can |

## Scope and caveats

- This code has not been audited. OpenZeppelin publishes the audit reports of
  its library in the `audits` directory of
  [OpenZeppelin/stellar-contracts](https://github.com/OpenZeppelin/stellar-contracts).
- The spending limit tracks one token per rule and counts `transfer` amounts in
  that token's base units. Limiting several tokens means one `CallContract` rule
  (and one policy installation) per token.
- Removing the last rule that covers calls to the account itself locks the
  account; see "Losing the Last Administrative Rule" in OpenZeppelin's
  `stellar-accounts` README.
- With `admin_signers = [owner, recovery]`, losing the recovery key leaves the
  owner able to spend up to the daily limit but unable to change the account,
  including rotating keys. More admin signers behind one of OpenZeppelin's
  threshold policies (k of n) avoid that single point of failure.
