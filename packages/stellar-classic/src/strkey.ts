/**
 * Stellar StrKey codec for ed25519 account IDs (`G…`) and ed25519 secret
 * seeds (`S…`).
 *
 * StrKey is the canonical Stellar key encoding: a base32 (RFC 4648) string
 * of `versionByte || payload || crc16-xmodem(versionByte || payload)`, with
 * the checksum written little-endian.
 *
 * For ed25519 keys:
 *   versionByte = 0x30 (6 << 3, `G…`) for account IDs
 *               = 0x90 (18 << 3, `S…`) for secret seeds
 *   payload     = 32-byte raw ed25519 public key / seed
 *   checksum    = CRC16-XMODEM, little-endian (2 bytes)
 *   total       = 1 + 32 + 2 = 35 bytes -> base32 -> 56 chars (no padding)
 *
 * StrKeys are case-sensitive: never lowercase or otherwise normalize them
 * before storage or comparison.
 *
 * Muxed accounts (`M…`), contract IDs (`C…`) and the other StrKey types are
 * intentionally out of scope and rejected.
 *
 * Reference: SEP-0023.
 */
import { base32 } from '@scure/base';

/** Version byte of an ed25519 account ID (`G…`). */
export const VERSION_BYTE_ACCOUNT_ID = 0x30;
/** Version byte of an ed25519 secret seed (`S…`). */
export const VERSION_BYTE_SECRET_SEED = 0x90;

const ED25519_KEY_LEN = 32;
const STRKEY_LEN = 56;
const RAW_DECODED_LEN = 1 + ED25519_KEY_LEN + 2;

/**
 * Decode a Stellar `G…` account address into the raw 32-byte ed25519
 * public key. Throws on any other shape (muxed `M…`, contract `C…`,
 * malformed, bad checksum).
 */
export function decodeStellarAccountId(address: string): Uint8Array {
  if (typeof address !== 'string' || address.length !== STRKEY_LEN) {
    throw new Error(
      `Stellar address must be ${STRKEY_LEN} chars, got ${(address as string | undefined)?.length}`,
    );
  }
  if (!address.startsWith('G')) {
    throw new Error(`Not a Stellar ed25519 account (must start with 'G'): ${redact(address)}`);
  }
  let raw: Uint8Array;
  try {
    raw = base32.decode(address);
  } catch {
    throw new Error(`Stellar address is not valid base32: ${redact(address)}`);
  }
  if (raw.length !== RAW_DECODED_LEN) {
    throw new Error(`Stellar address must decode to ${RAW_DECODED_LEN} bytes, got ${raw.length}`);
  }
  if (raw[0] !== VERSION_BYTE_ACCOUNT_ID) {
    throw new Error(`Stellar account version byte must be 0x30, got 0x${raw[0]!.toString(16)}`);
  }
  const payload = raw.subarray(0, 1 + ED25519_KEY_LEN);
  const expectedCrc = (raw[33]! | (raw[34]! << 8)) & 0xffff;
  const actualCrc = crc16Xmodem(payload);
  if (expectedCrc !== actualCrc) {
    throw new Error(
      `Stellar address checksum mismatch (expected 0x${expectedCrc.toString(16)}, got 0x${actualCrc.toString(16)})`,
    );
  }
  return raw.subarray(1, 1 + ED25519_KEY_LEN);
}

/** Encode a 32-byte ed25519 public key to a Stellar `G…` address. */
export function encodeStellarAccountId(pubkey: Uint8Array): string {
  if (pubkey.length !== ED25519_KEY_LEN) {
    throw new Error(`encodeStellarAccountId: pubkey must be 32 bytes, got ${pubkey.length}`);
  }
  return encodeVersioned(VERSION_BYTE_ACCOUNT_ID, pubkey);
}

/**
 * Loose syntactic check: `G` followed by 55 RFC 4648 base32 characters.
 * It does NOT verify the version byte or the checksum; use
 * {@link isValidStellarAccountId} for that.
 */
export function isLikelyStellarAccountId(value: string): boolean {
  if (typeof value !== 'string' || value.length !== STRKEY_LEN) return false;
  if (!value.startsWith('G')) return false;
  return /^G[A-Z2-7]{55}$/.test(value);
}

/** Strict check: a well-formed `G…` address whose version byte and checksum verify. */
export function isValidStellarAccountId(value: string): boolean {
  if (!isLikelyStellarAccountId(value)) return false;
  try {
    decodeStellarAccountId(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * Decode a Stellar `S…` secret seed into the raw 32-byte ed25519 seed.
 * Error messages never echo the input, since it is a secret.
 */
export function decodeStellarSecretSeed(seed: string): Uint8Array {
  if (typeof seed !== 'string' || seed.length !== STRKEY_LEN) {
    throw new Error(`Stellar secret seed must be ${STRKEY_LEN} chars`);
  }
  if (!seed.startsWith('S')) {
    throw new Error(`Not a Stellar ed25519 secret seed (must start with 'S')`);
  }
  let raw: Uint8Array;
  try {
    raw = base32.decode(seed);
  } catch {
    throw new Error('Stellar secret seed is not valid base32');
  }
  if (raw.length !== RAW_DECODED_LEN || raw[0] !== VERSION_BYTE_SECRET_SEED) {
    throw new Error('Stellar secret seed has an invalid length or version byte');
  }
  const expectedCrc = (raw[33]! | (raw[34]! << 8)) & 0xffff;
  if (expectedCrc !== crc16Xmodem(raw.subarray(0, 1 + ED25519_KEY_LEN))) {
    throw new Error('Stellar secret seed checksum mismatch');
  }
  return raw.slice(1, 1 + ED25519_KEY_LEN);
}

/** Encode a 32-byte ed25519 seed to a Stellar `S…` secret seed. */
export function encodeStellarSecretSeed(seed: Uint8Array): string {
  if (seed.length !== ED25519_KEY_LEN) {
    throw new Error(`encodeStellarSecretSeed: seed must be 32 bytes, got ${seed.length}`);
  }
  return encodeVersioned(VERSION_BYTE_SECRET_SEED, seed);
}

/**
 * CRC-16/XMODEM (poly 0x1021, init 0x0000, no reflection, no xorout).
 * Stellar's StrKey checksum.
 */
export function crc16Xmodem(data: Uint8Array): number {
  let crc = 0;
  for (let i = 0; i < data.length; i++) {
    crc ^= (data[i]! << 8) & 0xffff;
    for (let bit = 0; bit < 8; bit++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc & 0xffff;
}

function encodeVersioned(versionByte: number, key: Uint8Array): string {
  const payload = new Uint8Array(1 + ED25519_KEY_LEN);
  payload[0] = versionByte;
  payload.set(key, 1);
  const crc = crc16Xmodem(payload);
  const out = new Uint8Array(RAW_DECODED_LEN);
  out.set(payload, 0);
  out[33] = crc & 0xff;
  out[34] = (crc >> 8) & 0xff;
  return base32.encode(out);
}

function redact(addr: string): string {
  if (addr.length <= 10) return addr;
  return `${addr.slice(0, 5)}…${addr.slice(-5)}`;
}
