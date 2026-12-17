import { describe, expect, it, vi } from 'vitest';

import { StellarHorizonClient, StellarRpcError } from '../src/horizon.ts';

const BASE = 'https://horizon.example.test';

function jsonResponse(status: number, body: unknown): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function client(fetchImpl: (url: string, init?: RequestInit) => Promise<Response>, timeoutMs = 1_000) {
  const fetchMock = vi.fn(fetchImpl);
  return {
    fetchMock,
    horizon: new StellarHorizonClient({
      horizonUrl: `${BASE}/`, // trailing slash is trimmed
      timeoutMs,
      fetch: fetchMock as unknown as typeof fetch,
    }),
  };
}

describe('StellarHorizonClient.getAccount', () => {
  it('maps the Horizon account document', async () => {
    const { horizon, fetchMock } = client(async () =>
      jsonResponse(200, {
        id: 'GABC',
        sequence: '123456789012345678',
        subentry_count: 2,
        balances: [{ asset_type: 'native', balance: '10.5000000' }],
      }),
    );
    const acct = await horizon.getAccount('GABC');
    expect(acct).toEqual({
      id: 'GABC',
      sequence: '123456789012345678',
      subentryCount: 2,
      balances: [{ assetType: 'native', balance: '10.5000000' }],
    });
    expect(fetchMock.mock.calls[0]![0]).toBe(`${BASE}/accounts/GABC`);
  });

  it('returns null on 404', async () => {
    const { horizon } = client(async () => jsonResponse(404, { status: 404 }));
    expect(await horizon.getAccount('GMISSING')).toBeNull();
  });

  it('throws StellarRpcError with the HTTP status on other errors', async () => {
    const { horizon } = client(async () => jsonResponse(503, { status: 503 }));
    const err = await horizon.getAccount('GABC').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(StellarRpcError);
    expect((err as StellarRpcError).status).toBe(503);
    expect((err as StellarRpcError).message).toMatch(/^StellarHorizonClient\.getAccount failed: HTTP 503/);
  });

  it('wraps network errors', async () => {
    const { horizon } = client(async () => {
      throw new TypeError('fetch failed');
    });
    await expect(horizon.getAccount('GABC')).rejects.toThrow(/getAccount failed: Network error.*fetch failed/);
  });
});

describe('StellarHorizonClient.getFeeStats', () => {
  it('parses string fees', async () => {
    const { horizon } = client(async () =>
      jsonResponse(200, { last_ledger_base_fee: '100', fee_charged: { p99: '5000' } }),
    );
    expect(await horizon.getFeeStats()).toEqual({ lastLedgerBaseFee: 100, maxFeeP99: 5000 });
  });

  it('rejects a missing or non-positive base fee', async () => {
    const { horizon } = client(async () => jsonResponse(200, { last_ledger_base_fee: '0' }));
    await expect(horizon.getFeeStats()).rejects.toThrow(/invalid base fee/);
  });
});

describe('StellarHorizonClient.submitTransaction', () => {
  it('posts the envelope form-encoded and returns the hash', async () => {
    const { horizon, fetchMock } = client(async () =>
      jsonResponse(200, { hash: 'ff'.repeat(32), successful: true }),
    );
    const envelope = 'AAAAAgAAAAB+/=='; // contains +, / and = to check URL encoding
    const result = await horizon.submitTransaction(envelope);
    expect(result).toEqual({ hash: 'ff'.repeat(32), successful: true, resultCode: null });

    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe(`${BASE}/transactions`);
    expect(init?.method).toBe('POST');
    expect((init?.headers as Record<string, string>)['content-type']).toBe(
      'application/x-www-form-urlencoded',
    );
    expect(init?.body).toBe(`tx=${encodeURIComponent(envelope)}`);
    expect(new URLSearchParams(init?.body as string).get('tx')).toBe(envelope);
  });

  it('surfaces Horizon result codes on 400', async () => {
    const { horizon } = client(async () =>
      jsonResponse(400, {
        title: 'Transaction Failed',
        detail: 'The transaction failed when submitted to the Stellar network.',
        extras: { result_codes: { transaction: 'tx_failed', operations: ['op_underfunded'] } },
      }),
    );
    const err = (await horizon.submitTransaction('AAAA').catch((e: unknown) => e)) as StellarRpcError;
    expect(err).toBeInstanceOf(StellarRpcError);
    expect(err.code).toBe('tx_failed');
    expect(err.status).toBe(400);
    expect(err.message).toContain('ops=[op_underfunded]');
  });

  it('falls back to the problem title, then to HTTP_<status>', async () => {
    const titled = client(async () => jsonResponse(504, { title: 'Timeout' }));
    await expect(titled.horizon.submitTransaction('AAAA')).rejects.toMatchObject({ code: 'Timeout' });
    const bare = client(async () => new Response('not json', { status: 502 }));
    await expect(bare.horizon.submitTransaction('AAAA')).rejects.toMatchObject({ code: 'HTTP_502' });
  });

  it('rejects a 200 without a hash', async () => {
    const { horizon } = client(async () => jsonResponse(200, { successful: true }));
    await expect(horizon.submitTransaction('AAAA')).rejects.toThrow(/missing tx hash/);
  });

  it('times out with code "timeout"', async () => {
    const { horizon } = client(
      (_url, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            const abort = new Error('aborted');
            abort.name = 'AbortError';
            reject(abort);
          });
        }),
      20,
    );
    await expect(horizon.submitTransaction('AAAA')).rejects.toMatchObject({ code: 'timeout' });
  });
});

describe('StellarHorizonClient.getTransaction', () => {
  it('maps a found transaction', async () => {
    const { horizon, fetchMock } = client(async () =>
      jsonResponse(200, { hash: 'aa'.repeat(32), successful: true, ledger: 42, result_xdr: 'AAAA' }),
    );
    expect(await horizon.getTransaction('aa'.repeat(32))).toEqual({
      hash: 'aa'.repeat(32),
      successful: true,
      resultCode: null,
      ledger: 42,
    });
    expect(fetchMock.mock.calls[0]![0]).toBe(`${BASE}/transactions/${'aa'.repeat(32)}`);
  });

  it('returns null on 404', async () => {
    const { horizon } = client(async () => jsonResponse(404, {}));
    expect(await horizon.getTransaction('bb'.repeat(32))).toBeNull();
  });
});
