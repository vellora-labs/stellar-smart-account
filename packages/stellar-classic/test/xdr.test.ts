import { describe, expect, it } from 'vitest';

import { base64ToBytes, bytesToBase64, bytesToHex } from '../src/bytes.ts';
import { NETWORK_PASSPHRASE } from '../src/networks.ts';
import { computeSigningHash, serializeSignedEnvelope, serializeTransaction } from '../src/xdr.ts';

describe('StellarXdr (ported from the router)', () => {
  const sourcePubkey = new Uint8Array(32).fill(0xaa);
  const destPubkey = new Uint8Array(32).fill(0xbb);

  it('serializes a Payment tx (NATIVE asset, MEMO_NONE) deterministically', () => {
    const body = serializeTransaction({
      sourcePubkey,
      feeStroops: 100,
      seqNum: 1n,
      memo: { kind: 'none' },
      operation: {
        kind: 'payment',
        destinationPubkey: destPubkey,
        amountStroops: 10_000_000n,
      },
    });
    // Expected layout (XDR, big-endian):
    //   muxed.ed25519 = u32(0)+32B                            = 36
    //   fee           = u32(100)                              = 40
    //   seqNum        = i64(1)                                = 48
    //   precond       = u32(0)  (NONE)                        = 52
    //   memo          = u32(0)  (NONE)                        = 56
    //   ops.length    = u32(1)                                = 60
    //   op.sourceAcc  = u32(0)  (absent)                      = 64
    //   op.body.disc  = u32(1)  (PAYMENT)                     = 68
    //   dest muxed    = u32(0)+32B                            = 104
    //   asset.disc    = u32(0)  (NATIVE)                      = 108
    //   amount        = i64(10_000_000)                       = 116
    //   tx.ext        = u32(0)                                = 120
    expect(body.length).toBe(120);
    // First u32 must be KEY_TYPE_ED25519 = 0.
    expect(body.slice(0, 4)).toEqual(Uint8Array.from([0, 0, 0, 0]));
    // Then the 32-byte source pubkey of 0xaa.
    expect(Array.from(body.slice(4, 36))).toEqual(Array(32).fill(0xaa));
    // Fee: BE 00 00 00 64.
    expect(Array.from(body.slice(36, 40))).toEqual([0, 0, 0, 100]);
  });

  it('serializes MEMO_TEXT with 4-byte length prefix + UTF-8 + zero padding', () => {
    const body = serializeTransaction({
      sourcePubkey,
      feeStroops: 100,
      seqNum: 0n,
      memo: { kind: 'text', value: 'abc' }, // 3 bytes -> 1 byte zero pad
      operation: {
        kind: 'payment',
        destinationPubkey: destPubkey,
        amountStroops: 1n,
      },
    });
    // Memo discriminant + length(3) + 'abc' + 1 pad byte = 12 bytes.
    // Locate by counting prefix: source(36) + fee(4) + seq(8) + precond(4) = 52.
    const memoStart = body.slice(52, 64);
    expect(memoStart[3]).toBe(1); // MEMO_TEXT discriminant
    expect(memoStart[7]).toBe(3); // length prefix
    expect(memoStart[8]).toBe(0x61); // 'a'
    expect(memoStart[9]).toBe(0x62); // 'b'
    expect(memoStart[10]).toBe(0x63); // 'c'
    expect(memoStart[11]).toBe(0); // pad
  });

  it('signing hash is sha256(networkId || ENVELOPE_TYPE_TX || tx)', () => {
    const body = serializeTransaction({
      sourcePubkey,
      feeStroops: 100,
      seqNum: 1n,
      memo: { kind: 'none' },
      operation: {
        kind: 'payment',
        destinationPubkey: destPubkey,
        amountStroops: 1n,
      },
    });
    const hash = computeSigningHash(body, NETWORK_PASSPHRASE.PUBLIC);
    expect(hash.length).toBe(32);
  });

  it('assembles signed envelope with hint = pubkey[28..32] and 64-byte sig', () => {
    const body = serializeTransaction({
      sourcePubkey,
      feeStroops: 100,
      seqNum: 1n,
      memo: { kind: 'none' },
      operation: { kind: 'payment', destinationPubkey: destPubkey, amountStroops: 1n },
    });
    const sig = new Uint8Array(64).fill(0xcc);
    const env = serializeSignedEnvelope({
      txBody: body,
      signaturePubkey: sourcePubkey,
      signature: sig,
    });
    // Envelope = u32(2) || tx || sigs<>(u32(1) || hint(4) || u32(64) || sig(64))
    // hint = source pubkey[28..32] = 0xaa x 4.
    const envHex = bytesToHex(env);
    expect(envHex.startsWith('00000002')).toBe(true);
    expect(envHex.endsWith('cc'.repeat(64))).toBe(true);
    // base64 must be valid + non-empty.
    const b64 = bytesToBase64(env);
    expect(b64.length).toBeGreaterThan(0);
  });
});

describe('StellarXdr (added in the port)', () => {
  const sourcePubkey = new Uint8Array(32).fill(0x11);
  const destPubkey = new Uint8Array(32).fill(0x22);
  const base = {
    sourcePubkey,
    feeStroops: 100,
    seqNum: 7n,
    operation: { kind: 'payment', destinationPubkey: destPubkey, amountStroops: 5n },
  } as const;

  it('signing hash depends on the network passphrase', () => {
    const body = serializeTransaction({ ...base, memo: { kind: 'none' } });
    const pub = bytesToHex(computeSigningHash(body, NETWORK_PASSPHRASE.PUBLIC));
    const test = bytesToHex(computeSigningHash(body, NETWORK_PASSPHRASE.TESTNET));
    expect(pub).not.toBe(test);
  });

  it('rejects a MEMO_TEXT over 28 bytes and accepts exactly 28', () => {
    expect(() =>
      serializeTransaction({ ...base, memo: { kind: 'text', value: 'x'.repeat(29) } }),
    ).toThrow(/max length 28/);
    // 28 bytes need no padding: memo = disc(4) + len(4) + 28.
    const body = serializeTransaction({ ...base, memo: { kind: 'text', value: 'y'.repeat(28) } });
    expect(body.length).toBe(120 - 4 + 4 + 4 + 28);
  });

  it('encodes MEMO_ID as u64 and refuses negatives', () => {
    const body = serializeTransaction({ ...base, memo: { kind: 'id', value: 0x0102030405060708n } });
    expect(bytesToHex(body.slice(52, 64))).toBe('00000002' + '0102030405060708');
    expect(() => serializeTransaction({ ...base, memo: { kind: 'id', value: -1n } })).toThrow(
      /negative/,
    );
  });

  it('encodes CreateAccount with a PublicKey (not MuxedAccount) destination', () => {
    const body = serializeTransaction({
      ...base,
      memo: { kind: 'none' },
      operation: { kind: 'createAccount', destinationPubkey: destPubkey, startingBalanceStroops: 10_000_000n },
    });
    // Same length as a native payment minus the 4-byte asset discriminant.
    expect(body.length).toBe(116);
    // op.sourceAccount absent, then OP_TYPE_CREATE_ACCOUNT = 0.
    expect(bytesToHex(body.slice(60, 68))).toBe('0000000000000000');
  });

  it('rejects a fee outside uint32 and wrong-sized keys or signatures', () => {
    expect(() =>
      serializeTransaction({ ...base, feeStroops: 2 ** 32, memo: { kind: 'none' } }),
    ).toThrow(/uint32/);
    expect(() =>
      serializeTransaction({ ...base, sourcePubkey: new Uint8Array(31), memo: { kind: 'none' } }),
    ).toThrow(/32 bytes/);
    const body = serializeTransaction({ ...base, memo: { kind: 'none' } });
    expect(() =>
      serializeSignedEnvelope({ txBody: body, signaturePubkey: sourcePubkey, signature: new Uint8Array(63) }),
    ).toThrow(/64 bytes/);
  });

  it('base64 helpers roundtrip', () => {
    const bytes = Uint8Array.from([0, 1, 2, 250, 251, 252, 253]);
    expect(base64ToBytes(bytesToBase64(bytes))).toEqual(bytes);
    expect(bytesToBase64(bytes)).toBe(Buffer.from(bytes).toString('base64'));
  });
});
