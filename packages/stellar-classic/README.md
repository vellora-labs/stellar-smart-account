# @vellora/stellar-classic

A small, dependency-light TypeScript toolkit for **native XLM payments on
Stellar classic**: StrKey addresses, the transaction XDR, ed25519 signing and a
minimal Horizon client.

> **Pre-award work, published as-is.** This code was written for VELLORA's
> private routing service **before** the Stellar Community Fund award. It is
> not funded by the award. It is built and unit-tested but **not activated in
> production**: the router has the Stellar provider wired in, but the VELLORA
> wallet does not create Stellar accounts yet, so no user payment can reach it.
> This package is a standalone port of that code with the router-specific parts
> removed. It is published so reviewers can see the existing Stellar work, and
> as the classic-payment base the funded work builds on.

## What it does

| Module | Purpose |
| --- | --- |
| `strkey.ts` | SEP-0023 StrKey codec for ed25519 account IDs (`G…`) and secret seeds (`S…`), with CRC16-XMODEM checksum and version-byte checks. |
| `xdr.ts` | Hand-written XDR encoder for a single native `Payment` or `CreateAccount` operation, memos (none, text, id, hash), the signing hash and the signed `TransactionEnvelope`. |
| `signer.ts` | Ed25519 key derivation, signing and verification over the 32-byte signing hash, for local keys or for a signature produced on another device. |
| `payment.ts` | Payment planner: picks `Payment` or `CreateAccount`, prices the fee, checks the sender's balance against amount + fee + reserve, and builds the unsigned transaction. Also maps a submitted hash to `submitted` / `completed` / `failed`. |
| `horizon.ts` | Horizon REST client: load account, fee stats, submit (form-encoded), transaction lookup. Uses `fetch`, which can be injected. |
| `memo.ts`, `amount.ts`, `networks.ts`, `bytes.ts` | Memo parsing, stroop conversion, public network constants, byte helpers. |

Runtime dependencies: `@noble/hashes` (SHA-256), `@noble/curves` (ed25519) and
`@scure/base` (base32/base64). Nothing else.

### Out of scope

Issued assets and trustlines, muxed accounts (`M…`), Soroban contract calls,
fee-bump envelopes, multi-operation transactions and time bounds. Transactions
are built with `PRECOND_NONE`, so they are meant to be signed and submitted right
away.

## Signing model

The only thing a signer ever signs is the 32-byte signing hash:

```
signingHash = sha256( sha256(networkPassphrase) || ENVELOPE_TYPE_TX || transactionXdr )
```

This is the same value Horizon reports as the transaction hash, so a payment
can be tracked before it is submitted. Because the signer only needs those 32
bytes, the key can stay on the user's phone: a server plans the payment, the
device signs `plan.signingHash` with its ed25519 key, and the server assembles
the envelope with `attachSignature` and submits it. Stellar accounts use plain
ed25519 keys, the same key type the VELLORA wallet already holds for Solana and
Sui.

## Usage

```ts
import {
  HORIZON_URL,
  NETWORK_PASSPHRASE,
  StellarHorizonClient,
  getPaymentStatus,
  keypairFromSecretSeed,
  prepareNativePayment,
  signTransaction,
} from '@vellora/stellar-classic';

const horizon = new StellarHorizonClient({ horizonUrl: HORIZON_URL.TESTNET });
const sender = keypairFromSecretSeed(secretSeedFromYourKeyStore);

const prepared = await prepareNativePayment(horizon, {
  from: sender.address,
  to: 'G…',
  amountStroops: 15_000_000n, // 1.5 XLM
  memo: '12345', // numeric memos are sent as MEMO_ID
  networkPassphrase: NETWORK_PASSPHRASE.TESTNET,
});
if (!prepared.ok) throw new Error(prepared.reason);

const signed = signTransaction({
  txBody: prepared.plan.txBody,
  networkPassphrase: NETWORK_PASSPHRASE.TESTNET,
  keypair: sender,
});
const { hash } = await horizon.submitTransaction(signed.envelopeBase64);
console.log(await getPaymentStatus(horizon, hash));
```

## Testnet example

`examples/testnet-payment.ts` runs the whole flow against the public testnet
with two throwaway keypairs: Friendbot funding, a `CreateAccount` of 2 XLM, a
`Payment` of 1.5 XLM with a memo, and ledger confirmation. It also checks that
the hash Horizon returns equals the locally computed signing hash.

```sh
npm ci
npm run example:testnet
```

A run on 2026-12-17 produced testnet transactions
`a76b4cae693b72a3721c238a2bd84172d8908bd9f2320ffee0edce0b196df461` (create account)
and `f603e9c1bcbb27ab0804d3eaabe1aef9a0c4520519cb68a5305b21fa45f1533b` (payment).
The testnet is reset from time to time, so old hashes may disappear from
explorers; run the script again for fresh ones.

## Tests

```sh
npm ci
npm test          # vitest, no network access
npm run typecheck # tsc --noEmit, strict
```

- The original router tests (StrKey, XDR layout, memo parsing, balance parsing)
  are kept unchanged in substance, marked "ported from the router".
- New tests cover the parts the port restructured: the payment planner (each
  rejection, the reserve check to the stroop, fee fallback), the Horizon client
  against a mocked `fetch` (404 handling, form-encoded submit, result codes,
  timeouts), secret-seed StrKeys and signing.
- `test/conformance.test.ts` cross-checks against the official
  `@stellar/stellar-sdk` (dev dependency only): StrKey encodings, transaction
  XDR byte-for-byte for every memo x operation combination, and a signed
  envelope that the SDK parses with the same hash, fields and a valid signature.

## Changes from the router original

The XDR encoder, StrKey codec, memo and amount parsing, fee and reserve rules,
and Horizon request/response handling behave as in the router. Structural
changes:

- The router's route-provider class, quote/route DTOs, provider context,
  configuration loading, logger and shared HTTP helper are removed. Their logic
  is now plain functions with plain parameters: `planNativePayment` (pure),
  `prepareNativePayment` (loads state, then plans), `attachSignature` and
  `getPaymentStatus`.
- Rejections that the router logged and turned into "no route" are returned
  as `{ ok: false, reason, detail }`.
- Added: secret-seed StrKeys, `isValidStellarAccountId` (checksum-verified),
  local ed25519 signing and verification, `formatStroops`, an injectable
  `fetch`, and strict hex parsing.
- Base64 uses `@scure/base` instead of Node's `Buffer`, so the code also runs
  in React Native and browsers.
- `isLikelyXlmAddress` is renamed `isLikelyStellarAccountId`; same check.

## Security

Unaudited. The examples use the testnet only. Keep secret seeds out of logs and
source control; this package never logs, and its errors never echo a secret
seed. See the repository's `SECURITY.md` for how to report a vulnerability.

## License

Apache-2.0. See `LICENSE` and `NOTICE` at the repository root.
