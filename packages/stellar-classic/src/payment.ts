/**
 * Native XLM payment planning: picks Payment or CreateAccount, prices the
 * fee, checks the sender's spendable balance and produces the unsigned
 * transaction body plus its signing hash.
 *
 * Account-creation semantics: when the destination account does not exist
 * and the amount is at least the new-account floor (2 x base reserve =
 * 1 XLM), the plan uses `CreateAccountOp` instead of `PaymentOp`. Below the
 * floor the plan is rejected so the caller can ask for a higher amount.
 *
 * Signing model: the signer signs the 32-byte signing hash with ed25519 and
 * nothing else. That lets the private key stay on the user's device: a
 * server can plan, a phone can sign, and the server can assemble and submit
 * (see `attachSignature` in `signer.ts`).
 */
import { parseStroops } from './amount.ts';
import type {
  HorizonAccountReader,
  HorizonTransactionReader,
  StellarAccount,
  StellarFeeStats,
} from './horizon.ts';
import { parseStellarMemo } from './memo.ts';
import { decodeStellarAccountId } from './strkey.ts';
import {
  computeSigningHash,
  serializeTransaction,
  type StellarMemo,
  type StellarOp,
  type StellarTxFields,
} from './xdr.ts';

/** Stellar base reserve = 0.5 XLM (mainnet and testnet). */
export const BASE_RESERVE_STROOPS = 5_000_000n;
/** New accounts must be funded with at least 2 x base reserve (1 XLM). */
export const NEW_ACCOUNT_FLOOR_STROOPS = BASE_RESERVE_STROOPS * 2n;
/** Fee bid = network base fee x this multiplier (headroom for surge pricing). */
export const FEE_HEADROOM_MULT = 100;
/** Floor for the per-op fee (stroops). The protocol minimum is 100 stroops. */
export const MIN_FEE_STROOPS = 100;

export type PaymentWarningCode = 'fee' | 'memo_dropped' | 'create_account';

export interface PaymentWarning {
  readonly code: PaymentWarningCode;
  readonly severity: 'info' | 'warn';
  readonly message: string;
}

export type PaymentRejection =
  | 'non_positive_amount'
  | 'sender_not_found'
  | 'below_account_creation_floor'
  | 'insufficient_balance';

export interface NativePaymentRequest {
  /** Sender `G…` address. */
  readonly from: string;
  /** Destination `G…` address. */
  readonly to: string;
  /** Amount in stroops (1 XLM = 10,000,000). */
  readonly amountStroops: bigint;
  /** Optional memo, parsed with `parseStellarMemo`. */
  readonly memo?: string;
  readonly networkPassphrase: string;
}

export interface NetworkSnapshot {
  /** Sender account as loaded from Horizon; `null` when it does not exist. */
  readonly sender: StellarAccount | null;
  readonly destinationExists: boolean;
  /** `null` when fee stats were unavailable; the minimum fee is used. */
  readonly feeStats: StellarFeeStats | null;
}

export interface NativePaymentPlan {
  readonly from: string;
  readonly to: string;
  readonly opKind: 'payment' | 'createAccount';
  readonly amountStroops: bigint;
  readonly feeStroops: number;
  readonly seqNum: bigint;
  readonly memo: StellarMemo;
  readonly sourcePubkey: Uint8Array;
  /** Unsigned XDR `Transaction` body. */
  readonly txBody: Uint8Array;
  /** sha256(networkId || ENVELOPE_TYPE_TX || txBody): what gets signed, and the tx hash. */
  readonly signingHash: Uint8Array;
  readonly warnings: ReadonlyArray<PaymentWarning>;
}

export type PaymentPlanResult =
  | { readonly ok: true; readonly plan: NativePaymentPlan }
  | { readonly ok: false; readonly reason: PaymentRejection; readonly detail: string };

/**
 * Pure planner: no I/O. Throws on malformed addresses (bad StrKey); returns
 * `{ ok: false }` for the business-level rejections.
 */
export function planNativePayment(
  request: NativePaymentRequest,
  snapshot: NetworkSnapshot,
): PaymentPlanResult {
  const senderPubkey = decodeStellarAccountId(request.from);
  const destPubkey = decodeStellarAccountId(request.to);
  const targetStroops = request.amountStroops;
  if (targetStroops <= 0n) {
    return { ok: false, reason: 'non_positive_amount', detail: 'Amount must be positive' };
  }

  const senderAccount = snapshot.sender;
  if (!senderAccount) {
    return {
      ok: false,
      reason: 'sender_not_found',
      detail: 'Sender account has not been created on this network',
    };
  }

  // Decide between Payment and CreateAccount.
  let opKind: 'payment' | 'createAccount';
  if (snapshot.destinationExists) {
    opKind = 'payment';
  } else {
    if (targetStroops < NEW_ACCOUNT_FLOOR_STROOPS) {
      return {
        ok: false,
        reason: 'below_account_creation_floor',
        detail: `Destination account does not exist and amount ${targetStroops} < ${NEW_ACCOUNT_FLOOR_STROOPS} stroops (base reserve x 2)`,
      };
    }
    opKind = 'createAccount';
  }

  // Fee = base fee x headroom, floored at MIN_FEE_STROOPS.
  const baseFee = snapshot.feeStats?.lastLedgerBaseFee ?? MIN_FEE_STROOPS;
  const feeStroops = Math.max(MIN_FEE_STROOPS, baseFee * FEE_HEADROOM_MULT);

  // Reserve check on the sender: balance - reserve - fee >= amount.
  const senderBalanceStroops = parseStroops(
    senderAccount.balances.find((b) => b.assetType === 'native')?.balance ?? '0',
  );
  const reserveStroops = (2n + BigInt(senderAccount.subentryCount)) * BASE_RESERVE_STROOPS;
  const feeBig = BigInt(feeStroops);
  const requiredStroops = targetStroops + feeBig + reserveStroops;
  if (senderBalanceStroops < requiredStroops) {
    return {
      ok: false,
      reason: 'insufficient_balance',
      detail: `Sender balance ${senderBalanceStroops} < amount + fee + reserve ${requiredStroops} (reserve ${reserveStroops}) stroops`,
    };
  }

  const memo = parseStellarMemo(request.memo);
  const warnings: PaymentWarning[] = [
    {
      code: 'fee',
      message: `Stellar fee of up to ${feeStroops} stroops will be deducted from the sender.`,
      severity: 'info',
    },
  ];
  if (request.memo !== undefined && memo.kind === 'none') {
    warnings.push({
      code: 'memo_dropped',
      message:
        'Memo could not be parsed as text/id/hash and was dropped. Provide <=28 bytes of text, a uint64 string, or 64-char hex.',
      severity: 'warn',
    });
  }
  if (opKind === 'createAccount') {
    warnings.push({
      code: 'create_account',
      message:
        'Destination account does not exist; funding it via CreateAccountOp. The account is created on-chain when this transaction confirms.',
      severity: 'info',
    });
  }

  const seqNum = BigInt(senderAccount.sequence) + 1n;
  const operation: StellarOp =
    opKind === 'payment'
      ? { kind: 'payment', destinationPubkey: destPubkey, amountStroops: targetStroops }
      : { kind: 'createAccount', destinationPubkey: destPubkey, startingBalanceStroops: targetStroops };
  const txFields: StellarTxFields = {
    sourcePubkey: senderPubkey,
    feeStroops,
    seqNum,
    memo,
    operation,
  };
  const txBody = serializeTransaction(txFields);
  const signingHash = computeSigningHash(txBody, request.networkPassphrase);

  return {
    ok: true,
    plan: {
      from: request.from,
      to: request.to,
      opKind,
      amountStroops: targetStroops,
      feeStroops,
      seqNum,
      memo,
      sourcePubkey: senderPubkey,
      txBody,
      signingHash,
      warnings,
    },
  };
}

/**
 * Load the sender, the destination and the fee stats from Horizon, then
 * plan. Fee-stats failures fall back to the minimum fee; account-lookup
 * failures propagate as `StellarRpcError`.
 */
export async function prepareNativePayment(
  horizon: HorizonAccountReader,
  request: NativePaymentRequest,
): Promise<PaymentPlanResult> {
  // Validate both addresses before any network call.
  decodeStellarAccountId(request.from);
  decodeStellarAccountId(request.to);
  if (request.amountStroops <= 0n) {
    return { ok: false, reason: 'non_positive_amount', detail: 'Amount must be positive' };
  }

  const [sender, destination, feeStats] = await Promise.all([
    horizon.getAccount(request.from),
    horizon.getAccount(request.to),
    horizon.getFeeStats().catch(() => null),
  ]);
  return planNativePayment(request, {
    sender,
    destinationExists: destination !== null,
    feeStats,
  });
}

export type PaymentStatus = 'submitted' | 'completed' | 'failed';

export interface PaymentStatusResult {
  readonly status: PaymentStatus;
  readonly hash: string;
  readonly ledger: number | null;
  /** Set when the Horizon lookup itself failed; status is then `submitted`. */
  readonly lookupError?: string;
}

/**
 * Map a submitted transaction to `submitted` / `completed` / `failed`.
 * A lookup error or a 404 (not ingested yet) is reported as `submitted`, so
 * callers keep polling instead of treating a transient error as a failure.
 */
export async function getPaymentStatus(
  horizon: HorizonTransactionReader,
  hash: string,
): Promise<PaymentStatusResult> {
  let lookup;
  try {
    lookup = await horizon.getTransaction(hash);
  } catch (err) {
    return {
      status: 'submitted',
      hash,
      ledger: null,
      lookupError: err instanceof Error ? err.message : String(err),
    };
  }
  if (!lookup) return { status: 'submitted', hash, ledger: null };
  return {
    status: lookup.successful ? 'completed' : 'failed',
    hash,
    ledger: lookup.ledger,
  };
}
