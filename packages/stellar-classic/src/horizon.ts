/**
 * Stellar Horizon REST client (read-only network state + transaction
 * broadcast). Uses the platform `fetch`; no other dependencies.
 *
 * Endpoints used:
 *   GET  /accounts/{accountId}            sequence, balances, subentry count
 *   GET  /fee_stats                       last_ledger_base_fee
 *   POST /transactions  (form-encoded)    broadcast: body `tx=<base64-XDR>`
 *   GET  /transactions/{hash}             confirmation status
 *
 * Horizon returns 404 for missing accounts; this client surfaces that as
 * `null` so callers can switch to `CreateAccountOp` instead of `PaymentOp`.
 */

export interface StellarHorizonConfig {
  /** Horizon base URL, e.g. `HORIZON_URL.TESTNET`. */
  readonly horizonUrl: string;
  /** Per-request timeout. Default: 15,000 ms. */
  readonly timeoutMs?: number;
  /** `fetch` implementation. Default: the global `fetch`. */
  readonly fetch?: typeof fetch;
}

export const DEFAULT_HORIZON_TIMEOUT_MS = 15_000;

export class StellarRpcError extends Error {
  readonly code: string | undefined;
  readonly status: number | undefined;

  constructor(message: string, code?: string, status?: number) {
    super(message);
    this.name = 'StellarRpcError';
    this.code = code;
    this.status = status;
  }
}

export interface StellarAccount {
  readonly id: string;
  /** Sequence as a decimal string (Horizon returns a string to preserve int64). */
  readonly sequence: string;
  /** subentry_count, used to compute the account's minimum balance. */
  readonly subentryCount: number;
  readonly balances: ReadonlyArray<{
    readonly assetType: string;
    readonly balance: string;
  }>;
}

export interface StellarFeeStats {
  /** Base fee from the last closed ledger, in stroops. */
  readonly lastLedgerBaseFee: number;
  /** p99 of fees charged recently, in stroops. */
  readonly maxFeeP99: number;
}

export interface StellarTxStatus {
  readonly hash: string;
  readonly successful: boolean;
  readonly resultCode: string | null;
  readonly ledger: number | null;
}

export interface StellarSubmitResult {
  readonly hash: string;
  readonly successful: boolean;
  readonly resultCode: string | null;
}

/** The read side of the client, enough to plan a payment. */
export interface HorizonAccountReader {
  getAccount(accountId: string): Promise<StellarAccount | null>;
  getFeeStats(): Promise<StellarFeeStats>;
}

/** The lookup side of the client, enough to follow a submitted transaction. */
export interface HorizonTransactionReader {
  getTransaction(hash: string): Promise<StellarTxStatus | null>;
}

export class StellarHorizonClient implements HorizonAccountReader, HorizonTransactionReader {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(cfg: StellarHorizonConfig) {
    this.baseUrl = cfg.horizonUrl.endsWith('/') ? cfg.horizonUrl.slice(0, -1) : cfg.horizonUrl;
    this.timeoutMs = cfg.timeoutMs ?? DEFAULT_HORIZON_TIMEOUT_MS;
    this.fetchImpl = cfg.fetch ?? globalThis.fetch.bind(globalThis);
  }

  // ────────────────────── account ──────────────────────

  /** Returns `null` when Horizon answers 404 (account not yet created). */
  async getAccount(accountId: string): Promise<StellarAccount | null> {
    const url = `${this.baseUrl}/accounts/${encodeURIComponent(accountId)}`;
    try {
      const resp = await this.getJson<{
        id: string;
        sequence: string;
        subentry_count: number;
        balances: Array<{ asset_type: string; balance: string }>;
      }>(url, true);
      if (!resp) return null;
      return {
        id: resp.id,
        sequence: resp.sequence,
        subentryCount: resp.subentry_count,
        balances: resp.balances.map((b) => ({
          assetType: b.asset_type,
          balance: b.balance,
        })),
      };
    } catch (err) {
      throw this.wrap(err, 'getAccount');
    }
  }

  // ────────────────────── fee stats ──────────────────────

  async getFeeStats(): Promise<StellarFeeStats> {
    const url = `${this.baseUrl}/fee_stats`;
    let resp: {
      last_ledger_base_fee: string | number;
      fee_charged?: { p99: string | number };
    } | null;
    try {
      resp = await this.getJson(url, false);
    } catch (err) {
      throw this.wrap(err, 'getFeeStats');
    }
    if (!resp) throw new StellarRpcError('Horizon /fee_stats returned null');
    const lastLedgerBaseFee = Number(resp.last_ledger_base_fee);
    const maxFeeP99 = Number(resp.fee_charged?.p99 ?? lastLedgerBaseFee);
    if (!Number.isFinite(lastLedgerBaseFee) || lastLedgerBaseFee <= 0) {
      throw new StellarRpcError('Horizon /fee_stats invalid base fee');
    }
    return { lastLedgerBaseFee, maxFeeP99 };
  }

  // ────────────────────── broadcast ──────────────────────

  /**
   * POST /transactions with `tx=<base64-XDR>` (form-encoded; Horizon does
   * not accept JSON for this endpoint). On 4xx Horizon returns a
   * problem+json with `extras.result_codes`, surfaced as `code`.
   */
  async submitTransaction(envelopeXdrBase64: string): Promise<StellarSubmitResult> {
    const url = `${this.baseUrl}/transactions`;
    const body = `tx=${encodeURIComponent(envelopeXdrBase64)}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/x-www-form-urlencoded',
        },
        body,
        signal: controller.signal,
      });
      const json = (await res.json().catch(() => null)) as {
        hash?: string;
        successful?: boolean;
        extras?: {
          result_codes?: { transaction?: string; operations?: string[] };
        };
        title?: string;
        detail?: string;
      } | null;
      if (!res.ok) {
        const code = json?.extras?.result_codes?.transaction ?? json?.title ?? `HTTP_${res.status}`;
        const opCodes = json?.extras?.result_codes?.operations?.join(',') ?? '';
        throw new StellarRpcError(
          `Horizon submit failed: ${code}${opCodes ? ` ops=[${opCodes}]` : ''}${json?.detail ? ` (${json.detail})` : ''}`,
          code,
          res.status,
        );
      }
      if (!json?.hash) throw new StellarRpcError('Horizon submit missing tx hash');
      return {
        hash: json.hash,
        successful: json.successful === true,
        resultCode: json.extras?.result_codes?.transaction ?? null,
      };
    } catch (err) {
      if (err instanceof StellarRpcError) throw err;
      if ((err as { name?: string })?.name === 'AbortError') {
        throw new StellarRpcError(`Horizon submit timeout after ${this.timeoutMs}ms`, 'timeout');
      }
      throw this.wrap(err, 'submitTransaction');
    } finally {
      clearTimeout(timer);
    }
  }

  // ────────────────────── tx lookup ──────────────────────

  /** Returns `null` when Horizon answers 404 (not ingested yet, or unknown). */
  async getTransaction(hash: string): Promise<StellarTxStatus | null> {
    const url = `${this.baseUrl}/transactions/${encodeURIComponent(hash)}`;
    try {
      const resp = await this.getJson<{
        hash: string;
        successful: boolean;
        ledger: number | null;
        result_xdr: string | null;
      }>(url, true);
      if (!resp) return null;
      return {
        hash: resp.hash,
        successful: resp.successful,
        resultCode: null,
        ledger: resp.ledger ?? null,
      };
    } catch (err) {
      throw this.wrap(err, 'getTransaction');
    }
  }

  // ────────────────────── helpers ──────────────────────

  /** GET a JSON document; 404 maps to `null` when `notFoundIsNull`. */
  private async getJson<T>(url: string, notFoundIsNull: boolean): Promise<T | null> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(url, {
        method: 'GET',
        headers: { accept: 'application/json' },
        signal: controller.signal,
      });
      if (notFoundIsNull && res.status === 404) return null;
      if (!res.ok) {
        throw new StellarRpcError(`HTTP ${res.status} from ${url}`, undefined, res.status);
      }
      return (await res.json()) as T;
    } catch (err) {
      if (err instanceof StellarRpcError) throw err;
      if ((err as { name?: string })?.name === 'AbortError') {
        throw new StellarRpcError(`Request timeout after ${this.timeoutMs}ms: ${url}`, 'timeout');
      }
      throw new StellarRpcError(
        `Network error fetching ${url}: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      clearTimeout(timer);
    }
  }

  private wrap(err: unknown, op: string): StellarRpcError {
    if (err instanceof StellarRpcError) {
      return new StellarRpcError(`StellarHorizonClient.${op} failed: ${err.message}`, err.code, err.status);
    }
    const msg = err instanceof Error ? err.message : String(err);
    return new StellarRpcError(`StellarHorizonClient.${op} failed: ${msg}`);
  }
}
