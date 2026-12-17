import { base32 } from '@scure/base';
import { describe, expect, it } from 'vitest';

import { bytesToHex, hexToBytes } from '../src/bytes.ts';
import {
  crc16Xmodem,
  decodeStellarAccountId,
  decodeStellarSecretSeed,
  encodeStellarAccountId,
  encodeStellarSecretSeed,
  isLikelyStellarAccountId,
  isValidStellarAccountId,
} from '../src/strkey.ts';

// Public test vectors from SEP-0023 and the Stellar SDK documentation. The seed
// is the documentation's example key, public by design; `gitleaks:allow` tells
// the CI secret scan that this line is intentional.
const SEP23_ACCOUNT = 'GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ';
const SEP23_ACCOUNT_HEX = '3f0c34bf93ad0d9971d04ccc90f705511c838aad9734a4a2fb0d7a03fc7fe89a';
const DOCS_SECRET_SEED = 'SBU2RRGLXH3E5CQHTD3ODLDF2BWDCYUSSBLLZ5GNW7JXHDIYKXZWHOKR'; // gitleaks:allow

describe('StrKey account IDs (ported from the router)', () => {
  it('CRC16-XMODEM matches reference vectors', () => {
    // Empty input
    expect(crc16Xmodem(new Uint8Array(0))).toBe(0);
    // Known: CRC16-XMODEM("123456789") = 0x31C3 (canonical test vector).
    expect(crc16Xmodem(new TextEncoder().encode('123456789'))).toBe(0x31c3);
  });

  it('encodes 32 zero pubkey to a 56-char G… address and roundtrips', () => {
    const zero = new Uint8Array(32);
    const addr = encodeStellarAccountId(zero);
    expect(addr.length).toBe(56);
    expect(addr.startsWith('G')).toBe(true);
    const back = decodeStellarAccountId(addr);
    expect(back.length).toBe(32);
    expect(bytesToHex(back)).toBe(bytesToHex(zero));
  });

  it('encodes a non-trivial pubkey and roundtrips byte-stable', () => {
    const pk = new Uint8Array(32);
    for (let i = 0; i < 32; i++) pk[i] = i * 7 + 1;
    const addr = encodeStellarAccountId(pk);
    expect(decodeStellarAccountId(addr)).toEqual(pk);
  });

  it('rejects mismatched length, non-G prefix, and bad checksum', () => {
    expect(() => decodeStellarAccountId('SHORT')).toThrow();
    expect(() => decodeStellarAccountId('M' + 'A'.repeat(55))).toThrow(/must start with 'G'/);
    const good = encodeStellarAccountId(new Uint8Array(32));
    const tamper = good.slice(0, -1) + (good.endsWith('A') ? 'B' : 'A');
    expect(() => decodeStellarAccountId(tamper)).toThrow(/checksum|base32/i);
  });

  it('isLikelyStellarAccountId is permissive but format-strict', () => {
    expect(isLikelyStellarAccountId(encodeStellarAccountId(new Uint8Array(32)))).toBe(true);
    expect(isLikelyStellarAccountId('GBADCHARS!1234')).toBe(false);
    expect(isLikelyStellarAccountId('GA')).toBe(false);
    expect(isLikelyStellarAccountId('CONTRACT_NOT_ACCOUNT')).toBe(false);
  });
});

describe('StrKey account IDs (added in the port)', () => {
  it('matches the SEP-0023 account vector', () => {
    expect(bytesToHex(decodeStellarAccountId(SEP23_ACCOUNT))).toBe(SEP23_ACCOUNT_HEX);
    expect(encodeStellarAccountId(hexToBytes(SEP23_ACCOUNT_HEX))).toBe(SEP23_ACCOUNT);
  });

  it('isValidStellarAccountId also checks the checksum', () => {
    expect(isValidStellarAccountId(SEP23_ACCOUNT)).toBe(true);
    // Same shape, last character changed: passes the loose check, fails the strict one.
    const tampered = SEP23_ACCOUNT.slice(0, -1) + (SEP23_ACCOUNT.endsWith('Z') ? 'Y' : 'Z');
    expect(isLikelyStellarAccountId(tampered)).toBe(true);
    expect(isValidStellarAccountId(tampered)).toBe(false);
  });

  it('is case-sensitive: a lowercased address is not valid', () => {
    expect(isValidStellarAccountId(SEP23_ACCOUNT.toLowerCase())).toBe(false);
    expect(() => decodeStellarAccountId(SEP23_ACCOUNT.toLowerCase())).toThrow();
  });

  it('rejects a secret seed and a contract-shaped string where an account is expected', () => {
    expect(isValidStellarAccountId(DOCS_SECRET_SEED)).toBe(false);
    expect(() => decodeStellarAccountId('C' + SEP23_ACCOUNT.slice(1))).toThrow(/must start with 'G'/);
  });

  it('rejects a G… string whose version byte is not 0x30', () => {
    // Version byte 0x31 still encodes to a leading 'G' but is not an account ID.
    const raw = new Uint8Array(35);
    raw[0] = 0x31;
    const crc = crc16Xmodem(raw.subarray(0, 33));
    raw[33] = crc & 0xff;
    raw[34] = crc >> 8;
    const out = base32.encode(raw);
    expect(out.startsWith('G')).toBe(true);
    expect(() => decodeStellarAccountId(out)).toThrow(/version byte must be 0x30/);
  });
});

describe('StrKey secret seeds (added in the port)', () => {
  it('roundtrips a seed', () => {
    const seed = new Uint8Array(32).map((_, i) => 255 - i);
    const encoded = encodeStellarSecretSeed(seed);
    expect(encoded.length).toBe(56);
    expect(encoded.startsWith('S')).toBe(true);
    expect(decodeStellarSecretSeed(encoded)).toEqual(seed);
  });

  it('decodes the documented seed', () => {
    expect(decodeStellarSecretSeed(DOCS_SECRET_SEED).length).toBe(32);
  });

  it('never echoes the secret in error messages', () => {
    const tampered = DOCS_SECRET_SEED.slice(0, -1) + (DOCS_SECRET_SEED.endsWith('R') ? 'Q' : 'R');
    const attempts = [tampered, 'G' + DOCS_SECRET_SEED.slice(1), DOCS_SECRET_SEED.slice(1)];
    for (const attempt of attempts) {
      let message = '';
      try {
        decodeStellarSecretSeed(attempt);
      } catch (err) {
        message = (err as Error).message;
      }
      expect(message).not.toBe('');
      expect(message).not.toContain(attempt.slice(1, 20));
    }
  });

  it('rejects an account ID where a seed is expected', () => {
    expect(() => decodeStellarSecretSeed(SEP23_ACCOUNT)).toThrow(/must start with 'S'/);
  });
});
