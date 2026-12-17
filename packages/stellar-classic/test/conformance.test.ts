/**
 * Cross-checks the hand-written codec against the official Stellar JS SDK
 * (dev dependency only). If these pass, Horizon and stellar-core read our
 * bytes the same way the reference implementation writes them.
 */
import { Asset, Keypair, Memo, Operation, StrKey, Transaction, xdr } from '@stellar/stellar-sdk';
import { describe, expect, it } from 'vitest';

import { formatStroops } from '../src/amount.ts';
import { base64ToBytes, bytesToHex } from '../src/bytes.ts';
import { NETWORK_PASSPHRASE } from '../src/networks.ts';
import { planNativePayment } from '../src/payment.ts';
import { keypairFromSecretSeed, signTransaction } from '../src/signer.ts';
import {
  decodeStellarAccountId,
  decodeStellarSecretSeed,
  encodeStellarAccountId,
  encodeStellarSecretSeed,
} from '../src/strkey.ts';
import { serializeTransaction, type StellarMemo, type StellarOp } from '../src/xdr.ts';

/** Deterministic pseudo-random bytes so failures are reproducible. */
function bytes(seed: number, length = 32): Uint8Array {
  const out = new Uint8Array(length);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < length; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    out[i] = x & 0xff;
  }
  return out;
}

function sdkMemo(memo: StellarMemo): xdr.Memo {
  switch (memo.kind) {
    case 'none':
      return Memo.none().toXDRObject();
    case 'text':
      return Memo.text(memo.value).toXDRObject();
    case 'id':
      return Memo.id(memo.value.toString()).toXDRObject();
    case 'hash':
      return Memo.hash(bytesToHex(memo.hash)).toXDRObject();
  }
}

function sdkOperation(op: StellarOp): xdr.Operation {
  const destination = encodeStellarAccountId(op.destinationPubkey);
  return op.kind === 'payment'
    ? Operation.payment({ destination, asset: Asset.native(), amount: formatStroops(op.amountStroops) })
    : Operation.createAccount({ destination, startingBalance: formatStroops(op.startingBalanceStroops) });
}

/** The same transaction built with the SDK's XDR types. */
function sdkTransactionXdr(fields: {
  sourcePubkey: Uint8Array;
  feeStroops: number;
  seqNum: bigint;
  memo: StellarMemo;
  operation: StellarOp;
}): Uint8Array {
  const tx = new xdr.Transaction({
    sourceAccount: xdr.MuxedAccount.keyTypeEd25519(fields.sourcePubkey),
    fee: fields.feeStroops,
    seqNum: xdr.Int64.fromString(fields.seqNum.toString()),
    cond: xdr.Preconditions.precondNone(),
    memo: sdkMemo(fields.memo),
    operations: [sdkOperation(fields.operation)],
    ext: xdr.TransactionExt.v0(),
  });
  return Uint8Array.from(tx.toXDR());
}

describe('StrKey vs the Stellar SDK', () => {
  it('account IDs and secret seeds encode identically', () => {
    for (let i = 1; i <= 50; i++) {
      const key = bytes(i);
      const ours = encodeStellarAccountId(key);
      expect(ours).toBe(StrKey.encodeEd25519PublicKey(key));
      expect(bytesToHex(decodeStellarAccountId(ours))).toBe(
        bytesToHex(Uint8Array.from(StrKey.decodeEd25519PublicKey(ours))),
      );
      const seed = encodeStellarSecretSeed(key);
      expect(seed).toBe(StrKey.encodeEd25519SecretSeed(key));
      expect(decodeStellarSecretSeed(seed)).toEqual(key);
    }
  });

  it('derives the same G… address from a seed', () => {
    for (let i = 100; i < 110; i++) {
      const seed = bytes(i);
      expect(keypairFromSecretSeed(seed).address).toBe(Keypair.fromRawEd25519Seed(seed).publicKey());
    }
  });
});

describe('Transaction XDR vs the Stellar SDK', () => {
  const memos: StellarMemo[] = [
    { kind: 'none' },
    { kind: 'text', value: 'a' },
    { kind: 'text', value: 'exactly-28-bytes-of-memo-txt' },
    { kind: 'text', value: 'pagamento ç' },
    { kind: 'id', value: 0n },
    { kind: 'id', value: 18_446_744_073_709_551_615n },
    { kind: 'hash', hash: bytes(77) },
  ];
  const operations: StellarOp[] = [
    { kind: 'payment', destinationPubkey: bytes(2), amountStroops: 1n },
    { kind: 'payment', destinationPubkey: bytes(3), amountStroops: 9_223_372_036_854_775_807n },
    { kind: 'createAccount', destinationPubkey: bytes(4), startingBalanceStroops: 10_000_000n },
  ];

  it('serializes byte-for-byte like the SDK for every memo x operation', () => {
    let n = 0;
    for (const memo of memos) {
      for (const operation of operations) {
        const fields = {
          sourcePubkey: bytes(1000 + n),
          feeStroops: 100 + n,
          seqNum: 123_456_789_012_345n + BigInt(n),
          memo,
          operation,
        };
        expect(bytesToHex(serializeTransaction(fields))).toBe(bytesToHex(sdkTransactionXdr(fields)));
        n++;
      }
    }
  });

  it('a signed plan parses in the SDK with the same hash, fields and a valid signature', () => {
    const kp = keypairFromSecretSeed(bytes(555));
    const to = encodeStellarAccountId(bytes(556));
    const result = planNativePayment(
      {
        from: kp.address,
        to,
        amountStroops: 12_345_678n,
        memo: 'invoice 42',
        networkPassphrase: NETWORK_PASSPHRASE.TESTNET,
      },
      {
        sender: {
          id: kp.address,
          sequence: '4294967296',
          subentryCount: 0,
          balances: [{ assetType: 'native', balance: '100.0000000' }],
        },
        destinationExists: true,
        feeStats: { lastLedgerBaseFee: 100, maxFeeP99: 100 },
      },
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const signed = signTransaction({
      txBody: result.plan.txBody,
      networkPassphrase: NETWORK_PASSPHRASE.TESTNET,
      keypair: kp,
    });

    const parsed = new Transaction(signed.envelopeBase64, NETWORK_PASSPHRASE.TESTNET);
    expect(bytesToHex(Uint8Array.from(parsed.hash()))).toBe(bytesToHex(signed.hash));
    expect(bytesToHex(Uint8Array.from(parsed.hash()))).toBe(bytesToHex(result.plan.signingHash));
    expect(parsed.source).toBe(kp.address);
    expect(parsed.sequence).toBe('4294967297');
    expect(parsed.fee).toBe('10000');
    expect(parsed.memo.type).toBe('text');
    expect(parsed.operations).toHaveLength(1);
    expect(parsed.operations[0]).toMatchObject({ type: 'payment', destination: to, amount: '1.2345678' });
    expect(parsed.signatures).toHaveLength(1);
    expect(Keypair.fromPublicKey(kp.address).verify(parsed.hash(), parsed.signatures[0]!.signature)).toBe(true);

    // The SDK's own signature over the same hash is identical (ed25519 is deterministic).
    const sdkKp = Keypair.fromRawEd25519Seed(kp.secretSeed);
    expect(bytesToHex(Uint8Array.from(sdkKp.sign(parsed.hash())))).toBe(bytesToHex(signed.signature));

    // Envelope re-encoded by the SDK matches ours.
    expect(bytesToHex(Uint8Array.from(parsed.toEnvelope().toXDR()))).toBe(
      bytesToHex(base64ToBytes(signed.envelopeBase64)),
    );
  });
});
