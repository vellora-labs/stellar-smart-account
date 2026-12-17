// Client side of the smart account: how a wallet encodes the account's
// constructor arguments and signs a Soroban authorization entry for it.
//
// Everything here follows the OpenZeppelin stellar-accounts 0.8.0 encoding:
//
//   Signer::External(verifier, public_key)
//     -> ScVal::Vec([Symbol("External"), Address(verifier), Bytes(public_key)])
//
//   AuthDigestPreimage { account, context_rule_ids, signature_payload }
//     -> ScVal::Map with Symbol keys in this (sorted) order
//   digest = sha256(preimage XDR)            <- what each Ed25519 key signs
//
//   AuthPayload { context_rule_ids, signers: Map<Signer, Bytes> }
//     -> ScVal::Map, placed in the entry's credentials `signature` field

import {
  Address,
  authorizeEntry,
  hash,
  type Keypair,
  nativeToScVal,
  scvSortedMap,
  xdr,
} from "@stellar/stellar-sdk";

/** An Ed25519 key registered on the account as `Signer::External(verifier, key)`. */
export interface Ed25519Signer {
  verifier: string;
  /**
   * In the demo this is a freshly generated key. In production it is built
   * from the user's existing Web3Auth Ed25519 key:
   * `Keypair.fromRawEd25519Seed(seed)`, or a remote signer that returns
   * `sign(digest)` without exposing the seed.
   */
  keypair: Keypair;
}

const sym = (name: string): xdr.ScVal => xdr.ScVal.scvSymbol(name);
const entry = (key: xdr.ScVal, val: xdr.ScVal): xdr.ScMapEntry => new xdr.ScMapEntry({ key, val });

/** `Signer::External(verifier, ed25519_public_key)` as an ScVal. */
export function externalSigner(verifier: string, publicKey: Uint8Array): xdr.ScVal {
  return xdr.ScVal.scvVec([sym("External"), new Address(verifier).toScVal(), xdr.ScVal.scvBytes(publicKey)]);
}

/** Arguments of `SmartAccountContract::__constructor`, in order. */
export function constructorArgs(opts: {
  owner: Ed25519Signer;
  adminSigners: Ed25519Signer[];
  token: string;
  spendingLimitPolicy: string;
  spendingLimit: bigint;
  periodLedgers: number;
}): xdr.ScVal[] {
  const asScVal = (s: Ed25519Signer) => externalSigner(s.verifier, s.keypair.rawPublicKey());
  return [
    asScVal(opts.owner),
    xdr.ScVal.scvVec(opts.adminSigners.map(asScVal)),
    new Address(opts.token).toScVal(),
    new Address(opts.spendingLimitPolicy).toScVal(),
    nativeToScVal(opts.spendingLimit, { type: "i128" }),
    xdr.ScVal.scvU32(opts.periodLedgers),
  ];
}

/**
 * The 32-byte message every `External` signer signs:
 * `sha256(AuthDigestPreimage { account, context_rule_ids, signature_payload }.to_xdr())`.
 * Binding the account and the rule ids means a relayer can neither replay the
 * signature on another account nor switch it to a weaker rule.
 */
export function authDigest(
  account: string,
  signaturePayload: Uint8Array,
  contextRuleIds: number[],
): Uint8Array {
  const preimage = xdr.ScVal.scvMap([
    entry(sym("account"), new Address(account).toScVal()),
    entry(sym("context_rule_ids"), xdr.ScVal.scvVec(contextRuleIds.map((id) => xdr.ScVal.scvU32(id)))),
    entry(sym("signature_payload"), xdr.ScVal.scvBytes(signaturePayload)),
  ]);
  return hash(preimage.toXdr());
}

/**
 * Signs the smart account's authorization entry returned by simulation.
 *
 * `authorizeEntry` computes the host's `signature_payload` for the entry (the
 * hash of the network id, nonce, expiration ledger, invocation tree and, for
 * protocol 28+ v2 credentials, the account address) and sets the expiration;
 * the callback wraps it into the OpenZeppelin digest, signs it with every key
 * and returns the `AuthPayload` that `__check_auth` decodes.
 */
export async function signAuthEntry(opts: {
  authEntry: xdr.SorobanAuthorizationEntry;
  account: string;
  contextRuleId: number;
  signers: Ed25519Signer[];
  validUntilLedger: number;
  networkPassphrase: string;
}): Promise<xdr.SorobanAuthorizationEntry> {
  const { account, contextRuleId, signers } = opts;
  return authorizeEntry(
    opts.authEntry,
    async (_preimage, signaturePayload) => {
      const digest = authDigest(account, signaturePayload, [contextRuleId]);
      const signatures = signers.map((s) =>
        entry(externalSigner(s.verifier, s.keypair.rawPublicKey()), xdr.ScVal.scvBytes(s.keypair.sign(digest))),
      );
      const authPayload = xdr.ScVal.scvMap([
        entry(sym("context_rule_ids"), xdr.ScVal.scvVec([xdr.ScVal.scvU32(contextRuleId)])),
        entry(sym("signers"), scvSortedMap(signatures)),
      ]);
      return { signatureScVal: authPayload, address: account };
    },
    opts.validUntilLedger,
    opts.networkPassphrase,
    account,
  );
}
