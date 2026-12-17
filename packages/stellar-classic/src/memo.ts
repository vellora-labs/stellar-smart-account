import { hexToBytes } from './bytes.ts';
import { MEMO_TEXT_MAX_BYTES, type StellarMemo } from './xdr.ts';

/**
 * Parse a user-supplied memo string into a Stellar Memo union value.
 * Heuristics (in priority order):
 *   1. Numeric string parseable as uint64 -> MEMO_ID
 *   2. 64-character hex string (optional `0x`) -> MEMO_HASH
 *   3. <= 28 byte UTF-8 string -> MEMO_TEXT
 *   4. Anything else -> MEMO_NONE (callers should warn that it was dropped)
 *
 * Exchanges usually expect a numeric MEMO_ID; this order means a numeric
 * deposit tag is never sent as text.
 */
export function parseStellarMemo(memo: string | undefined): StellarMemo {
  if (memo === undefined || memo === null || memo === '') return { kind: 'none' };
  // ID: pure digits that fit uint64.
  if (/^\d+$/.test(memo)) {
    try {
      const n = BigInt(memo);
      if (n >= 0n && n <= 0xffff_ffff_ffff_ffffn) {
        return { kind: 'id', value: n };
      }
    } catch {
      // fall through
    }
  }
  // HASH: 64 hex chars.
  const hexCandidate = memo.startsWith('0x') ? memo.slice(2) : memo;
  if (hexCandidate.length === 64 && /^[0-9a-fA-F]{64}$/.test(hexCandidate)) {
    return { kind: 'hash', hash: hexToBytes(hexCandidate) };
  }
  // TEXT: must encode to <= 28 bytes.
  const encoded = new TextEncoder().encode(memo);
  if (encoded.length <= MEMO_TEXT_MAX_BYTES) {
    return { kind: 'text', value: memo };
  }
  return { kind: 'none' };
}
