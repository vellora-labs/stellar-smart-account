import { describe, expect, it } from 'vitest';

import { formatStroops, parseStroops } from '../src/amount.ts';
import { hexToBytes } from '../src/bytes.ts';
import { parseStellarMemo } from '../src/memo.ts';

describe('parseStellarMemo (ported from the router)', () => {
  it('returns NONE for undefined / empty', () => {
    expect(parseStellarMemo(undefined).kind).toBe('none');
    expect(parseStellarMemo('').kind).toBe('none');
  });
  it('treats numeric strings as MEMO_ID', () => {
    const m = parseStellarMemo('12345');
    expect(m.kind).toBe('id');
    if (m.kind === 'id') expect(m.value).toBe(12345n);
  });
  it('treats 64-char hex as MEMO_HASH', () => {
    const m = parseStellarMemo('a'.repeat(64));
    expect(m.kind).toBe('hash');
    if (m.kind === 'hash') expect(m.hash.length).toBe(32);
  });
  it('treats short text as MEMO_TEXT', () => {
    const m = parseStellarMemo('hello world');
    expect(m.kind).toBe('text');
  });
  it('drops oversized text memos', () => {
    const m = parseStellarMemo('x'.repeat(100));
    expect(m.kind).toBe('none');
  });
});

describe('parseStellarMemo (added in the port)', () => {
  it('uses MEMO_ID up to uint64 max and falls back to text above it', () => {
    const max = parseStellarMemo('18446744073709551615');
    expect(max.kind).toBe('id');
    // 2^64 is 20 digits: too big for MEMO_ID, short enough for MEMO_TEXT.
    expect(parseStellarMemo('18446744073709551616').kind).toBe('text');
  });
  it('accepts a 0x-prefixed hash', () => {
    const m = parseStellarMemo('0x' + 'ab'.repeat(32));
    expect(m.kind).toBe('hash');
    if (m.kind === 'hash') expect(m.hash).toEqual(hexToBytes('ab'.repeat(32)));
  });
  it('counts UTF-8 bytes, not characters', () => {
    // 'ç' is 2 bytes in UTF-8: 14 of them = 28 bytes (ok), 15 = 30 bytes (dropped).
    expect(parseStellarMemo('ç'.repeat(14)).kind).toBe('text');
    expect(parseStellarMemo('ç'.repeat(15)).kind).toBe('none');
  });
});

describe('parseStroops (ported from the router)', () => {
  it('parses Horizon balance string with 7 decimals', () => {
    expect(parseStroops('1.0000000')).toBe(10_000_000n);
    expect(parseStroops('100')).toBe(1_000_000_000n);
    expect(parseStroops('0.0000001')).toBe(1n);
    expect(parseStroops('123.4567890')).toBe(1_234_567_890n);
  });
});

describe('formatStroops (added in the port)', () => {
  it('formats with 7 decimals and roundtrips with parseStroops', () => {
    expect(formatStroops(10_000_000n)).toBe('1.0000000');
    expect(formatStroops(1n)).toBe('0.0000001');
    expect(formatStroops(1_234_567_890n)).toBe('123.4567890');
    expect(formatStroops(-15_000_000n)).toBe('-1.5000000');
    for (const v of [0n, 1n, 9_999_999n, 10_000_000n, 987_654_321_012n]) {
      expect(parseStroops(formatStroops(v))).toBe(v);
    }
  });
});
