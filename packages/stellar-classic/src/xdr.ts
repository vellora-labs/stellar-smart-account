/**
 * Minimal Stellar XDR encoder for native-XLM Payment / CreateAccount
 * transactions (TransactionV1Envelope, ENVELOPE_TYPE_TX).
 *
 * Scope:
 *   - Source = ed25519 (KEY_TYPE_ED25519) MuxedAccount
 *   - Destination = ed25519 MuxedAccount
 *   - Asset = NATIVE
 *   - Memo = NONE | TEXT | ID | HASH
 *   - Preconditions = NONE (no time bounds; the transaction is meant to be
 *     signed and broadcast right away. If signing and submission take more
 *     than a few minutes, build a fresh transaction.)
 *   - Operations = single Payment OR single CreateAccount op
 *
 * Out of scope:
 *   - Fee bump envelopes
 *   - Multi-op transactions
 *   - Issued assets (CREDIT_ALPHANUM4 / CREDIT_ALPHANUM12)
 *   - Time bounds / Soroban footprints
 *
 * XDR rules (RFC 4506 + Stellar XDR definitions):
 *   - All multi-byte ints big-endian
 *   - Variable opaque/string: u32 length + bytes + zero padding to 4
 *   - Optional: u32 (0/1) + payload if 1
 *   - Union: u32 discriminant + arm
 *   - Array<T>: u32 length + items
 */
import { sha256 } from '@noble/hashes/sha2.js';

// Discriminants: values are part of Stellar's wire ABI; do not change.
export const ENVELOPE_TYPE_TX = 2;

const KEY_TYPE_ED25519 = 0;
const PRECOND_NONE = 0;
const ASSET_TYPE_NATIVE = 0;

const OP_TYPE_CREATE_ACCOUNT = 0;
const OP_TYPE_PAYMENT = 1;

export const MEMO_NONE = 0;
export const MEMO_TEXT = 1;
export const MEMO_ID = 2;
export const MEMO_HASH = 3;
export const MEMO_RETURN = 4;

/** Maximum UTF-8 byte length of a MEMO_TEXT value. */
export const MEMO_TEXT_MAX_BYTES = 28;

export type StellarMemo =
  | { readonly kind: 'none' }
  | { readonly kind: 'text'; readonly value: string } // <= 28 bytes UTF-8
  | { readonly kind: 'id'; readonly value: bigint }
  | { readonly kind: 'hash'; readonly hash: Uint8Array }; // 32 bytes

export type StellarOp =
  | {
      readonly kind: 'payment';
      /** 32-byte ed25519 raw pubkey of the destination. */
      readonly destinationPubkey: Uint8Array;
      /** Amount in stroops (1 XLM = 10_000_000 stroops). */
      readonly amountStroops: bigint;
    }
  | {
      readonly kind: 'createAccount';
      /** 32-byte ed25519 raw pubkey of the new account. */
      readonly destinationPubkey: Uint8Array;
      /** Starting balance in stroops. Must be >= the network minimum balance. */
      readonly startingBalanceStroops: bigint;
    };

export interface StellarTxFields {
  /** 32-byte ed25519 raw pubkey of the source account. */
  readonly sourcePubkey: Uint8Array;
  /** Total fee in stroops (= base fee x number of ops). */
  readonly feeStroops: number;
  /** Account sequence number (uint63). */
  readonly seqNum: bigint;
  readonly memo: StellarMemo;
  /** Always a single operation. */
  readonly operation: StellarOp;
}

// ────────────────────── primitive writers ──────────────────────

function u32(buf: number[], v: number): void {
  buf.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
}

function i64(buf: number[], v: bigint): void {
  // Two's complement big-endian.
  const mask = 0xffn;
  for (let i = 7; i >= 0; i--) {
    buf.push(Number((v >> BigInt(i * 8)) & mask));
  }
}

function u64(buf: number[], v: bigint): void {
  if (v < 0n) throw new Error(`u64 cannot be negative: ${v}`);
  i64(buf, v);
}

function fixedOpaque(buf: number[], bytes: Uint8Array, expectedLen: number): void {
  if (bytes.length !== expectedLen) {
    throw new Error(`fixedOpaque expected ${expectedLen} bytes, got ${bytes.length}`);
  }
  for (let i = 0; i < bytes.length; i++) buf.push(bytes[i]!);
}

function variableOpaque(buf: number[], bytes: Uint8Array): void {
  u32(buf, bytes.length);
  for (let i = 0; i < bytes.length; i++) buf.push(bytes[i]!);
  // Pad with zeros to a multiple of 4.
  const pad = (4 - (bytes.length % 4)) % 4;
  for (let i = 0; i < pad; i++) buf.push(0);
}

function writeString(buf: number[], s: string, maxLen: number): void {
  const bytes = new TextEncoder().encode(s);
  if (bytes.length > maxLen) {
    throw new Error(`string exceeds max length ${maxLen}: ${bytes.length}`);
  }
  variableOpaque(buf, bytes);
}

// ────────────────────── XDR composites ──────────────────────

function writeMuxedAccountEd25519(buf: number[], pubkey: Uint8Array): void {
  // MuxedAccount union { case KEY_TYPE_ED25519: uint256 ed25519; ... }
  u32(buf, KEY_TYPE_ED25519);
  fixedOpaque(buf, pubkey, 32);
}

function writeMemo(buf: number[], memo: StellarMemo): void {
  switch (memo.kind) {
    case 'none':
      u32(buf, MEMO_NONE);
      return;
    case 'text': {
      u32(buf, MEMO_TEXT);
      writeString(buf, memo.value, MEMO_TEXT_MAX_BYTES);
      return;
    }
    case 'id': {
      u32(buf, MEMO_ID);
      u64(buf, memo.value);
      return;
    }
    case 'hash': {
      u32(buf, MEMO_HASH);
      fixedOpaque(buf, memo.hash, 32);
      return;
    }
  }
}

function writeOperation(buf: number[], op: StellarOp): void {
  // Operation { MuxedAccount* sourceAccount; ... }
  // optional: 0 = absent (use the tx source).
  u32(buf, 0);
  if (op.kind === 'payment') {
    u32(buf, OP_TYPE_PAYMENT);
    writeMuxedAccountEd25519(buf, op.destinationPubkey);
    // Asset { case ASSET_TYPE_NATIVE: void; }
    u32(buf, ASSET_TYPE_NATIVE);
    i64(buf, op.amountStroops);
  } else {
    u32(buf, OP_TYPE_CREATE_ACCOUNT);
    // CreateAccountOp { AccountID destination; int64 startingBalance; }
    // AccountID = PublicKey union { case ED25519: uint256; }
    u32(buf, KEY_TYPE_ED25519);
    fixedOpaque(buf, op.destinationPubkey, 32);
    i64(buf, op.startingBalanceStroops);
  }
}

/**
 * Serialize the bare `Transaction` body (no envelope, no signatures).
 * This is the payload that goes into the signing pre-image.
 */
export function serializeTransaction(tx: StellarTxFields): Uint8Array {
  const buf: number[] = [];
  writeMuxedAccountEd25519(buf, tx.sourcePubkey);
  if (tx.feeStroops < 0 || tx.feeStroops > 0xffffffff) {
    throw new Error(`fee out of uint32 range: ${tx.feeStroops}`);
  }
  u32(buf, tx.feeStroops);
  i64(buf, tx.seqNum);
  // Preconditions union: NONE.
  u32(buf, PRECOND_NONE);
  writeMemo(buf, tx.memo);
  // Operations array (length 1).
  u32(buf, 1);
  writeOperation(buf, tx.operation);
  // tx.ext = union { case 0: void; }
  u32(buf, 0);
  return Uint8Array.from(buf);
}

/**
 * Compute the 32-byte SHA-256 signing payload for a transaction:
 *   sha256( networkId || ENVELOPE_TYPE_TX || tx_xdr )
 * where networkId = sha256(network_passphrase).
 *
 * The signer signs THIS digest with ed25519 (no further hashing). It is also
 * the transaction hash Horizon reports, so it can be used to look up the
 * transaction before or after submission.
 */
export function computeSigningHash(txBody: Uint8Array, networkPassphrase: string): Uint8Array {
  const networkId = sha256(new TextEncoder().encode(networkPassphrase));
  const preimage = new Uint8Array(networkId.length + 4 + txBody.length);
  preimage.set(networkId, 0);
  // ENVELOPE_TYPE_TX as XDR enum (uint32 BE).
  preimage[networkId.length] = 0;
  preimage[networkId.length + 1] = 0;
  preimage[networkId.length + 2] = 0;
  preimage[networkId.length + 3] = ENVELOPE_TYPE_TX;
  preimage.set(txBody, networkId.length + 4);
  return sha256(preimage);
}

/**
 * Assemble the fully-formed `TransactionV1Envelope` XDR (= Transaction +
 * signatures<20>). Returns the binary XDR; base64-encode it for Horizon.
 */
export function serializeSignedEnvelope(input: {
  readonly txBody: Uint8Array;
  readonly signaturePubkey: Uint8Array; // 32 bytes, for the SignatureHint
  readonly signature: Uint8Array; // 64-byte ed25519 signature
}): Uint8Array {
  if (input.signature.length !== 64) {
    throw new Error(`Stellar signature must be 64 bytes, got ${input.signature.length}`);
  }
  if (input.signaturePubkey.length !== 32) {
    throw new Error(`signaturePubkey must be 32 bytes, got ${input.signaturePubkey.length}`);
  }
  const buf: number[] = [];
  // 1. TransactionEnvelope union discriminant: ENVELOPE_TYPE_TX (= 2).
  u32(buf, ENVELOPE_TYPE_TX);
  // 2. tx body (raw, already XDR-encoded).
  for (let i = 0; i < input.txBody.length; i++) buf.push(input.txBody[i]!);
  // 3. signatures<20>: array of DecoratedSignature.
  u32(buf, 1);
  // DecoratedSignature { hint: opaque[4]; signature: opaque<64>; }
  // hint = last 4 bytes of the raw ed25519 pubkey.
  const hint = input.signaturePubkey.subarray(28, 32);
  fixedOpaque(buf, hint, 4);
  variableOpaque(buf, input.signature);
  return Uint8Array.from(buf);
}
