import { describe, expect, it, vi } from 'vitest';

import { bytesToHex } from '../src/bytes.ts';
import type { StellarAccount, StellarFeeStats, StellarTxStatus } from '../src/horizon.ts';
import { StellarRpcError } from '../src/horizon.ts';
import { NETWORK_PASSPHRASE } from '../src/networks.ts';
import {
  BASE_RESERVE_STROOPS,
  getPaymentStatus,
  NEW_ACCOUNT_FLOOR_STROOPS,
  planNativePayment,
  prepareNativePayment,
  type NativePaymentRequest,
  type NetworkSnapshot,
} from '../src/payment.ts';
import { encodeStellarAccountId } from '../src/strkey.ts';
import { computeSigningHash, serializeTransaction } from '../src/xdr.ts';

const FROM = encodeStellarAccountId(new Uint8Array(32).fill(1));
const TO = encodeStellarAccountId(new Uint8Array(32).fill(2));

function account(balance: string, opts: { sequence?: string; subentryCount?: number } = {}): StellarAccount {
  return {
    id: FROM,
    sequence: opts.sequence ?? '1000',
    subentryCount: opts.subentryCount ?? 0,
    balances: [
      { assetType: 'credit_alphanum4', balance: '999999.0000000' },
      { assetType: 'native', balance },
    ],
  };
}

function request(overrides: Partial<NativePaymentRequest> = {}): NativePaymentRequest {
  return {
    from: FROM,
    to: TO,
    amountStroops: 25_000_000n,
    networkPassphrase: NETWORK_PASSPHRASE.TESTNET,
    ...overrides,
  };
}

const FEE_STATS: StellarFeeStats = { lastLedgerBaseFee: 100, maxFeeP99: 250 };

function snapshot(overrides: Partial<NetworkSnapshot> = {}): NetworkSnapshot {
  return { sender: account('100.0000000'), destinationExists: true, feeStats: FEE_STATS, ...overrides };
}

describe('planNativePayment', () => {
  it('builds a Payment when the destination exists', () => {
    const result = planNativePayment(request({ memo: '42' }), snapshot());
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const { plan } = result;
    expect(plan.opKind).toBe('payment');
    expect(plan.feeStroops).toBe(10_000); // 100 x 100 headroom
    expect(plan.seqNum).toBe(1001n); // account sequence + 1
    expect(plan.memo).toEqual({ kind: 'id', value: 42n });
    expect(plan.warnings.map((w) => w.code)).toEqual(['fee']);

    const expectedBody = serializeTransaction({
      sourcePubkey: new Uint8Array(32).fill(1),
      feeStroops: 10_000,
      seqNum: 1001n,
      memo: { kind: 'id', value: 42n },
      operation: { kind: 'payment', destinationPubkey: new Uint8Array(32).fill(2), amountStroops: 25_000_000n },
    });
    expect(bytesToHex(plan.txBody)).toBe(bytesToHex(expectedBody));
    expect(bytesToHex(plan.signingHash)).toBe(
      bytesToHex(computeSigningHash(expectedBody, NETWORK_PASSPHRASE.TESTNET)),
    );
  });

  it('builds a CreateAccount when the destination does not exist and amount >= 1 XLM', () => {
    const result = planNativePayment(
      request({ amountStroops: NEW_ACCOUNT_FLOOR_STROOPS }),
      snapshot({ destinationExists: false }),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.plan.opKind).toBe('createAccount');
    expect(result.plan.warnings.map((w) => w.code)).toEqual(['fee', 'create_account']);
  });

  it('rejects a new destination below the account-creation floor', () => {
    const result = planNativePayment(
      request({ amountStroops: NEW_ACCOUNT_FLOOR_STROOPS - 1n }),
      snapshot({ destinationExists: false }),
    );
    expect(result).toMatchObject({ ok: false, reason: 'below_account_creation_floor' });
  });

  it('rejects when the sender account does not exist', () => {
    expect(planNativePayment(request(), snapshot({ sender: null }))).toMatchObject({
      ok: false,
      reason: 'sender_not_found',
    });
  });

  it('rejects non-positive amounts', () => {
    expect(planNativePayment(request({ amountStroops: 0n }), snapshot())).toMatchObject({
      ok: false,
      reason: 'non_positive_amount',
    });
  });

  it('requires amount + fee + (2 + subentries) x base reserve, to the stroop', () => {
    const amount = 25_000_000n;
    const fee = 10_000n;
    const subentryCount = 3;
    const reserve = (2n + BigInt(subentryCount)) * BASE_RESERVE_STROOPS;
    const exact = amount + fee + reserve;
    const toXlm = (stroops: bigint) =>
      `${stroops / 10_000_000n}.${(stroops % 10_000_000n).toString().padStart(7, '0')}`;

    const enough = planNativePayment(
      request({ amountStroops: amount }),
      snapshot({ sender: account(toXlm(exact), { subentryCount }) }),
    );
    expect(enough.ok).toBe(true);

    const short = planNativePayment(
      request({ amountStroops: amount }),
      snapshot({ sender: account(toXlm(exact - 1n), { subentryCount }) }),
    );
    expect(short).toMatchObject({ ok: false, reason: 'insufficient_balance' });
  });

  it('falls back to the minimum fee when fee stats are unavailable', () => {
    const result = planNativePayment(request(), snapshot({ feeStats: null }));
    expect(result.ok && result.plan.feeStroops).toBe(10_000);
  });

  it('scales the fee with the network base fee', () => {
    const result = planNativePayment(
      request(),
      snapshot({ feeStats: { lastLedgerBaseFee: 300, maxFeeP99: 300 } }),
    );
    expect(result.ok && result.plan.feeStroops).toBe(30_000);
  });

  it('warns when a memo is provided but cannot be encoded', () => {
    const result = planNativePayment(request({ memo: 'x'.repeat(40) }), snapshot());
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.plan.memo.kind).toBe('none');
    expect(result.plan.warnings.map((w) => w.code)).toContain('memo_dropped');
  });

  it('throws on malformed addresses', () => {
    expect(() => planNativePayment(request({ to: 'GNOTANADDRESS' }), snapshot())).toThrow();
  });
});

describe('prepareNativePayment', () => {
  function fakeHorizon(opts: {
    sender?: StellarAccount | null;
    destination?: StellarAccount | null;
    feeStats?: StellarFeeStats | Error;
  }) {
    return {
      getAccount: vi.fn(async (id: string) =>
        id === FROM ? (opts.sender ?? null) : (opts.destination ?? null),
      ),
      getFeeStats: vi.fn(async () => {
        if (opts.feeStats instanceof Error) throw opts.feeStats;
        return opts.feeStats ?? FEE_STATS;
      }),
    };
  }

  it('loads both accounts and the fee stats, then plans', async () => {
    const horizon = fakeHorizon({ sender: account('50.0000000'), destination: account('1.0000000') });
    const result = await prepareNativePayment(horizon, request());
    expect(result.ok && result.plan.opKind).toBe('payment');
    expect(horizon.getAccount).toHaveBeenCalledWith(FROM);
    expect(horizon.getAccount).toHaveBeenCalledWith(TO);
  });

  it('tolerates a fee-stats failure', async () => {
    const horizon = fakeHorizon({
      sender: account('50.0000000'),
      destination: null,
      feeStats: new StellarRpcError('down'),
    });
    const result = await prepareNativePayment(horizon, request());
    expect(result.ok && result.plan.opKind).toBe('createAccount');
    expect(result.ok && result.plan.feeStroops).toBe(10_000);
  });

  it('propagates account-lookup failures', async () => {
    const horizon = fakeHorizon({});
    horizon.getAccount.mockRejectedValueOnce(new StellarRpcError('boom', undefined, 500));
    await expect(prepareNativePayment(horizon, request())).rejects.toThrow('boom');
  });

  it('does not call Horizon for invalid input', async () => {
    const horizon = fakeHorizon({});
    await expect(prepareNativePayment(horizon, request({ from: 'bad' }))).rejects.toThrow();
    expect(await prepareNativePayment(horizon, request({ amountStroops: -1n }))).toMatchObject({
      ok: false,
      reason: 'non_positive_amount',
    });
    expect(horizon.getAccount).not.toHaveBeenCalled();
  });
});

describe('getPaymentStatus', () => {
  const HASH = 'ab'.repeat(32);
  const reader = (impl: () => Promise<StellarTxStatus | null>) => ({ getTransaction: vi.fn(impl) });

  it('reports submitted while Horizon has not ingested the transaction', async () => {
    expect(await getPaymentStatus(reader(async () => null), HASH)).toEqual({
      status: 'submitted',
      hash: HASH,
      ledger: null,
    });
  });

  it('reports submitted (not failed) when the lookup itself errors', async () => {
    const result = await getPaymentStatus(
      reader(async () => {
        throw new StellarRpcError('timeout');
      }),
      HASH,
    );
    expect(result.status).toBe('submitted');
    expect(result.lookupError).toBe('timeout');
  });

  it('maps successful / unsuccessful transactions', async () => {
    const ok = await getPaymentStatus(
      reader(async () => ({ hash: HASH, successful: true, resultCode: null, ledger: 123 })),
      HASH,
    );
    expect(ok).toEqual({ status: 'completed', hash: HASH, ledger: 123 });
    const failed = await getPaymentStatus(
      reader(async () => ({ hash: HASH, successful: false, resultCode: null, ledger: 124 })),
      HASH,
    );
    expect(failed.status).toBe('failed');
  });
});
