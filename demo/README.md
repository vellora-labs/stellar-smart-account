# Testnet demo: relayer-paid smart account with measured fees

An end-to-end run on Stellar testnet of the contracts in [`contracts/`](../contracts/README.md).
A user who only has an Ed25519 key gets a smart account, receives XLM, and
sends a transfer that only their signature authorizes, while a relayer submits
every transaction and pays every fee. Every fee is read back from the network
and written to [`results/`](../results/README.md).

## Run it

Requirements: Node.js 22.18 or later (it runs the TypeScript sources directly),
and, to build the contracts, Rust with the `wasm32v1-none` target and
[stellar-cli](https://github.com/stellar/stellar-cli) 30.0.1.

```sh
npm run build:contracts   # once: `stellar contract build` at the repository root
npm ci
npm run demo
npm run typecheck         # tsc --noEmit
```

The demo needs network access to `https://soroban-testnet.stellar.org` and
friendbot, and nothing else: no environment variables, no API keys.

Keys are generated locally and kept outside the repository, in
`~/.config/vellora-stellar-demo/` (override with `DEMO_STATE_DIR`), with mode
`0600`: the relayer's and the recipient's secret seeds in `state.json`, and
each demo user's seeds in `users/`. They are testnet keys, but they are still
never written to the repository or to `results/`.

The run is idempotent where that makes sense. The relayer is reused, WASMs
already on the network are not uploaded again, the shared verifier and policy
are deployed once at deterministic addresses, and the shared upkeep only runs
when a shared entry has fewer than 29 days of TTL left. Each run creates a new
user and a new smart account, so the per-user and per-transaction numbers are
measured fresh on every run. After a testnet reset the demo rebuilds everything
from scratch.

## What each step proves

| Step | What happens | What it proves |
|------|--------------|----------------|
| 1. Relayer | A friendbot-funded `G...` account, plus a second one used as the transfer recipient. | One operator account is the source of every transaction and pays every fee. |
| 2. User key | A fresh Ed25519 key pair (and a second one for recovery). No `G...` account is created for them and they never hold XLM. | The user needs nothing but a key. |
| 3a. Upload WASMs | `uploadContractWasm` for the three contracts, skipped if the hash is already on the network. | One-time cost per network. |
| 3b. Shared contracts | Deploy the Ed25519 verifier and the spending-limit policy once. | Every account reuses them, so adding a user deploys no verifier or policy. |
| 3c. Shared upkeep | One `ExtendFootprintTtl` for the three code entries and the two shared instances. | Rent for shared code is an operator cost that does not grow with users. |
| 3d. Smart account | `createCustomContract` with the constructor arguments: the user's key as `owner`, `[owner, recovery]` as admin signers, the XLM SAC as the limited token, 10 XLM per 17,280 ledgers. The salt is the user's public key, so the address is known in advance. | The per-user deployment cost. |
| 4. Fund | The relayer transfers 15 XLM to the account through the native XLM Stellar Asset Contract. | Stand-in for a PIX purchase being delivered to the user. |
| 5. Transfers | Two 2.5 XLM transfers from the smart account to the recipient, each authorized by the user's Ed25519 signature over the Soroban auth entry. | The per-transaction cost. The first one also tops up the account's rent to 30 days; the second one is the steady state. |
| 6. Over the limit | An 8 XLM transfer signed by the same key: 5 + 8 is above the 10 XLM limit. | The policy rejects it in simulation with `Error(Contract, #3221)` (`SpendingLimitExceeded`), after the verifier accepted the signature. Nothing is submitted, so nothing is paid. |
| 7. Admin rule | The same 8 XLM signed by owner + recovery keys under rule 1. | Larger amounts remain possible with the second key, which is what makes the limit meaningful against a leaked owner key. |

The script ends by checking that the account holds exactly 15 − 2.5 − 2.5 − 8 = 2 XLM.

## How a transfer from the smart account is authorized

[`src/smart-account.ts`](./src/smart-account.ts) is the client side of the
OpenZeppelin smart account; [`src/demo.ts`](./src/demo.ts) uses it like this:

1. Build `transfer(account, recipient, amount)` on the XLM SAC with the relayer
   as the transaction source, and simulate it in recording mode. The simulation
   returns one Soroban authorization entry, for the smart account.
2. `authorizeEntry` (from `@stellar/stellar-sdk`) computes the host's
   `signature_payload` for that entry and sets its expiration (about 5 minutes).
   The callback wraps the payload into OpenZeppelin's
   `AuthDigestPreimage { account, context_rule_ids, signature_payload }`,
   hashes its XDR, signs the 32-byte digest with the user's key, and returns
   the `AuthPayload { context_rule_ids: [0], signers: { External(verifier, key): signature } }`.
3. Simulate again in enforcing mode. This runs `__check_auth`, the verifier and
   the policy for real, so the footprint is complete and a bad signature or a
   spent allowance fails here, before anything is paid.
4. The relayer signs the envelope and submits it.

## Where the Web3Auth key goes

In production the user's key is the Ed25519 key that the app already obtains
from Web3Auth to sign Solana transactions. Two places change:

- Step 2 in [`src/demo.ts`](./src/demo.ts): instead of `Keypair.random()`, use
  `Keypair.fromRawEd25519Seed(seed)` with the 32-byte seed of that key (the
  first half of the 64-byte Ed25519 secret key that Solana tooling uses). The
  public key passed to the constructor is the same 32 bytes the app uses as the
  Solana address.
- [`src/smart-account.ts`](./src/smart-account.ts) only calls
  `keypair.rawPublicKey()` and `keypair.sign(digest)`. If the key stays inside
  the app or a signing service, replace the `Keypair` with anything that
  signs a 32-byte digest; the relayer only ever sees the signature.

Using one key on two chains is safe as long as the app never signs raw bytes
chosen by someone else with it (for example a generic "sign this message"
request): a signature over a 32-byte Stellar auth digest is all it takes to
authorize a transfer within the daily limit.

The recovery key of step 2 stands for the account's second admin signer (for
example a device passkey through OpenZeppelin's WebAuthn verifier, or a
recovery key). It is never needed for transfers within the daily limit.

## Why no fee bump

The user does not sign the transaction envelope at all: they authorize through
a Soroban authorization entry (address credentials) inside the operation. The
relayer is the transaction source, signs the envelope and pays the fee
directly, so a fee-bump wrapper would add a second envelope and signature for
no benefit. A fee bump becomes useful when the inner transaction's source is a
different account, for example a pool of channel accounts that lets the
relayer submit many transactions in parallel while one funded account pays.

## Files

| File | Contents |
|------|----------|
| [`src/demo.ts`](./src/demo.ts) | The steps above and the results writer. |
| [`src/smart-account.ts`](./src/smart-account.ts) | Signer and constructor encoding, the OpenZeppelin auth digest, auth entry signing. |
| [`src/chain.ts`](./src/chain.ts) | RPC helpers: simulate, restore archived state if needed, submit, read the charged fees (`rpc.inspectChargedFees`). |
| [`src/config.ts`](./src/config.ts) | Network constants, demo amounts and local state handling. |

Pinned dependencies: `@stellar/stellar-sdk` 17.5.0, `typescript` 5.9.3,
`@types/node` 22.20.7.
