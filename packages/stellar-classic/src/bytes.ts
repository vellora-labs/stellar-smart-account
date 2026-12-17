/** Small byte helpers shared by the codec, the signer and the examples. */
import { base64 } from '@scure/base';

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, '0');
  return out;
}

/** Decode hex (optionally `0x`-prefixed). Throws on odd length or non-hex characters. */
export function hexToBytes(hex: string): Uint8Array {
  const cleaned = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (cleaned.length % 2 !== 0) {
    throw new Error(`hexToBytes: odd-length hex (${cleaned.length})`);
  }
  if (!/^[0-9a-fA-F]*$/.test(cleaned)) {
    throw new Error('hexToBytes: non-hex characters');
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < cleaned.length; i += 2) {
    out[i / 2] = parseInt(cleaned.slice(i, i + 2), 16);
  }
  return out;
}

/** Standard (padded) base64, the encoding Horizon expects for envelope XDR. */
export function bytesToBase64(bytes: Uint8Array): string {
  return base64.encode(bytes);
}

export function base64ToBytes(value: string): Uint8Array {
  return base64.decode(value);
}
