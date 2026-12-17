/**
 * Ed25519 signing for Stellar transactions.
 *
 * Stellar accounts use plain ed25519 keys: the `S…` secret seed is the
 * 32-byte RFC 8032 secret key, and the `G…` address is its public key. The
 * signature covers the 32-byte signing hash from `computeSigningHash`.
 *
 * Two flows are supported:
 *   - local signing: `signTransaction` (tests, scripts, server-held keys);
 *   - external signing: the device signs `plan.signingHash` on its own and
 *     returns the 64-byte signature as hex; `attachSignature` assembles the
 *     envelope. The secret never leaves the device.
 */
import { ed25519 } from '@noble/curves/ed25519.js';

import { bytesToBase64, hexToBytes } from './bytes.ts';
import { decodeStellarSecretSeed, encodeStellarAccountId } from './strkey.ts';
import { computeSigningHash, serializeSignedEnvelope } from './xdr.ts';

export interface StellarKeypair {
  /** 32-byte ed25519 public key. */
  readonly publicKey: Uint8Array;
  /** 32-byte ed25519 secret seed. Keep it out of logs and storage. */
  readonly secretSeed: Uint8Array;
  /** `G…` address of `publicKey`. */
  readonly address: string;
}

/** Derive a keypair from an `S…` StrKey or a raw 32-byte seed. */
export function keypairFromSecretSeed(seed: string | Uint8Array): StellarKeypair {
  const secretSeed = typeof seed === 'string' ? decodeStellarSecretSeed(seed) : Uint8Array.from(seed);
  if (secretSeed.length !== 32) {
    throw new Error(`ed25519 seed must be 32 bytes, got ${secretSeed.length}`);
  }
  const publicKey = ed25519.getPublicKey(secretSeed);
  return { publicKey, secretSeed, address: encodeStellarAccountId(publicKey) };
}

/** Generate a fresh random keypair (CSPRNG via `crypto.getRandomValues`). */
export function randomKeypair(): StellarKeypair {
  return keypairFromSecretSeed(ed25519.utils.randomSecretKey());
}

/** Sign a 32-byte Stellar signing hash. Returns the 64-byte signature. */
export function signHash(signingHash: Uint8Array, secretSeed: Uint8Array): Uint8Array {
  if (signingHash.length !== 32) {
    throw new Error(`signing hash must be 32 bytes, got ${signingHash.length}`);
  }
  return ed25519.sign(signingHash, secretSeed);
}

/** Verify a 64-byte signature over a 32-byte signing hash. */
export function verifyHashSignature(
  signature: Uint8Array,
  signingHash: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  try {
    return ed25519.verify(signature, signingHash, publicKey);
  } catch {
    return false;
  }
}

export interface SignedTransaction {
  /** 32-byte signing hash, equal to the transaction hash Horizon reports. */
  readonly hash: Uint8Array;
  readonly signature: Uint8Array;
  /** Binary `TransactionEnvelope` XDR. */
  readonly envelope: Uint8Array;
  /** Base64 envelope, ready for `StellarHorizonClient.submitTransaction`. */
  readonly envelopeBase64: string;
}

/** Sign an unsigned transaction body with a local key and build the envelope. */
export function signTransaction(input: {
  readonly txBody: Uint8Array;
  readonly networkPassphrase: string;
  readonly keypair: StellarKeypair;
}): SignedTransaction {
  const hash = computeSigningHash(input.txBody, input.networkPassphrase);
  const signature = signHash(hash, input.keypair.secretSeed);
  const envelope = serializeSignedEnvelope({
    txBody: input.txBody,
    signaturePubkey: input.keypair.publicKey,
    signature,
  });
  return { hash, signature, envelope, envelopeBase64: bytesToBase64(envelope) };
}

/**
 * Validate that an externally produced signature is a 64-byte ed25519
 * signature in hex (optionally `0x`-prefixed). Stellar signers sign the
 * 32-byte signing hash directly: no extra envelope, hashing or recovery byte.
 */
export function parseEd25519SignatureHex(signatureHex: string): Uint8Array {
  const raw = signatureHex.trim();
  const hex = raw.startsWith('0x') ? raw.slice(2) : raw;
  if (!/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error('signature must be a hex-encoded ed25519 signature');
  }
  if (hex.length !== 128) {
    throw new Error(`ed25519 signature must be 64 bytes (128 hex chars), got ${hex.length / 2}`);
  }
  return hexToBytes(hex);
}

/**
 * Assemble a signed envelope from an unsigned body and an external
 * signature. The signature is not verified here; call
 * `verifyHashSignature` first if the signer is untrusted (Horizon rejects a
 * bad signature with `tx_bad_auth` anyway).
 */
export function attachSignature(input: {
  readonly txBody: Uint8Array;
  readonly signerPublicKey: Uint8Array;
  readonly signatureHex: string;
}): { readonly envelope: Uint8Array; readonly envelopeBase64: string } {
  const signature = parseEd25519SignatureHex(input.signatureHex);
  const envelope = serializeSignedEnvelope({
    txBody: input.txBody,
    signaturePubkey: input.signerPublicKey,
    signature,
  });
  return { envelope, envelopeBase64: bytesToBase64(envelope) };
}
