// Thin helpers over the Stellar RPC: submit a Soroban operation paid by the
// relayer, and read back exactly what the network charged for it.

import {
  Address,
  BASE_FEE,
  Contract,
  hash,
  type Keypair,
  Operation,
  rpc,
  StrKey,
  TransactionBuilder,
  xdr,
} from "@stellar/stellar-sdk";
import { EXPLORER_TX_URL, NETWORK_PASSPHRASE, RPC_URL, STROOPS_PER_XLM } from "./config.ts";

export const server = new rpc.Server(RPC_URL);

/** What one landed transaction cost, read from its result and meta. */
export interface FeeReport {
  /** Total debited from the relayer, after the refund. */
  feeChargedStroops: string;
  feeChargedXlm: string;
  /** Inclusion (bidding) fee actually charged. */
  inclusionFeeStroops: string | null;
  /** Resource fee actually consumed: non-refundable + refundable (rent included). */
  resourceFee: { total: string; nonRefundable: string; refundable: string; rent: string } | null;
  /** What the transaction declared (max) before the refund. */
  declared: { maxFee: string; resourceFee: string | null; inclusionFee: string };
  refundedStroops: string | null;
  /** Soroban resources declared from simulation. */
  resources: {
    instructions: number;
    diskReadBytes: number;
    writeBytes: number;
    readOnlyEntries: number;
    readWriteEntries: number;
  } | null;
}

export interface Landed {
  hash: string;
  ledger: number;
  explorer: string;
  fees: FeeReport;
  returnValue?: xdr.ScVal;
}

export class SimulationFailed extends Error {
  readonly simulation: rpc.Api.SimulateTransactionErrorResponse;
  constructor(label: string, simulation: rpc.Api.SimulateTransactionErrorResponse) {
    super(`${label}: simulation failed: ${simulation.error.split("\n")[0]}`);
    this.simulation = simulation;
  }
}

export function stroopsToXlm(stroops: bigint | string): string {
  const value = BigInt(stroops);
  const sign = value < 0n ? "-" : "";
  const abs = value < 0n ? -value : value;
  const whole = abs / STROOPS_PER_XLM;
  const frac = (abs % STROOPS_PER_XLM).toString().padStart(7, "0");
  return `${sign}${whole}.${frac}`;
}

function feeReport(response: rpc.Api.GetSuccessfulTransactionResponse): FeeReport {
  const charged = rpc.inspectChargedFees(response);
  const envelope = response.envelopeXdr;
  let resources: FeeReport["resources"] = null;
  if (envelope.type === "envelopeTypeTx" && envelope.value.tx.ext.type === "sorobanData") {
    const r = envelope.value.tx.ext.value.resources;
    resources = {
      instructions: r.instructions,
      diskReadBytes: r.diskReadBytes,
      writeBytes: r.writeBytes,
      readOnlyEntries: r.footprint.readOnly.length,
      readWriteEntries: r.footprint.readWrite.length,
    };
  }
  return {
    feeChargedStroops: charged.charged.total,
    feeChargedXlm: stroopsToXlm(charged.charged.total),
    inclusionFeeStroops: charged.charged.inclusion,
    resourceFee: charged.charged.resource,
    declared: {
      maxFee: charged.declared.max,
      resourceFee: charged.declared.resource,
      inclusionFee: charged.declared.inclusion,
    },
    refundedStroops: charged.refunded,
    resources,
  };
}

async function sendAndWait(label: string, tx: ReturnType<TransactionBuilder["build"]>, signer: Keypair): Promise<Landed> {
  tx.sign(signer);
  const sent = await server.sendTransaction(tx);
  if (sent.status !== "PENDING" && sent.status !== "DUPLICATE") {
    const reason = sent.errorResult ? sent.errorResult.toXdr("base64") : "";
    throw new Error(`${label}: sendTransaction returned ${sent.status} ${reason}`);
  }
  const result = await server.pollTransaction(sent.hash, {
    attempts: 60,
    sleepStrategy: rpc.BasicSleepStrategy,
  });
  if (result.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`${label}: transaction ${sent.hash} ended with status ${result.status}`);
  }
  return {
    hash: sent.hash,
    ledger: result.ledger,
    explorer: `${EXPLORER_TX_URL}${sent.hash}`,
    fees: feeReport(result),
    returnValue: result.returnValue,
  };
}

/**
 * Builds a one-operation transaction from the relayer, simulates it, attaches
 * the simulated footprint and resource fee, signs it with the relayer key and
 * waits for the result. If the simulation reports archived state, the state is
 * restored first (in its own transaction).
 *
 * `authMode: "enforce"` is used once the smart account's auth entry is signed:
 * the simulation then runs `__check_auth` for real, so the footprint covers the
 * verifier and the policy, and a rejected signature or a spent allowance fails
 * here, before anything is submitted.
 */
export async function submit(
  label: string,
  operation: xdr.Operation,
  relayer: Keypair,
  authMode?: rpc.Api.SimulationAuthMode,
  footprint?: xdr.SorobanTransactionData,
): Promise<Landed> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const source = await server.getAccount(relayer.publicKey());
    const builder = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: NETWORK_PASSPHRASE });
    if (footprint) builder.setSorobanData(footprint);
    const tx = builder.addOperation(operation).setTimeout(120).build();
    const simulation = await server.simulateTransaction(tx, undefined, authMode);
    if (rpc.Api.isSimulationError(simulation)) throw new SimulationFailed(label, simulation);
    if (rpc.Api.isSimulationRestore(simulation)) {
      console.log(`  ${label}: restoring archived state first`);
      const restoreSource = await server.getAccount(relayer.publicKey());
      const restore = new TransactionBuilder(restoreSource, {
        fee: BASE_FEE,
        networkPassphrase: NETWORK_PASSPHRASE,
      })
        .setSorobanData(simulation.restorePreamble.transactionData.build())
        .addOperation(Operation.restoreFootprint({}))
        .setTimeout(120)
        .build();
      await sendAndWait(`${label} (restore)`, restore, relayer);
      continue;
    }
    return sendAndWait(label, rpc.assembleTransaction(tx, simulation).build(), relayer);
  }
  throw new Error(`${label}: state still archived after a restore`);
}

/** Simulates without submitting (used to read views and to probe rejections). */
export async function simulate(
  operation: xdr.Operation,
  sourceAccount: string,
  authMode?: rpc.Api.SimulationAuthMode,
): Promise<rpc.Api.SimulateTransactionResponse> {
  const source = await server.getAccount(sourceAccount);
  const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: NETWORK_PASSPHRASE })
    .addOperation(operation)
    .setTimeout(120)
    .build();
  return server.simulateTransaction(tx, undefined, authMode);
}

/** The address a `createCustomContract(deployer, salt)` deployment gets. */
export function contractIdFor(deployer: string, salt: Uint8Array): string {
  const preimage = xdr.HashIdPreimage.envelopeTypeContractId(
    new xdr.HashIdPreimageContractId({
      networkId: hash(NETWORK_PASSPHRASE),
      contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
        new xdr.ContractIdPreimageFromAddress({ address: new Address(deployer).toScAddress(), salt }),
      ),
    }),
  );
  return StrKey.encodeContract(hash(preimage.toXdr()));
}

export async function contractExists(contractId: string): Promise<boolean> {
  const { entries } = await server.getLedgerEntries(new Contract(contractId).getFootprint());
  return entries.length > 0;
}

export const codeKey = (wasmHash: Uint8Array): xdr.LedgerKey =>
  xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: wasmHash }));
export const instanceKey = (contractId: string): xdr.LedgerKey => new Contract(contractId).getFootprint();

export async function wasmExists(wasmHash: Uint8Array): Promise<boolean> {
  const { entries } = await server.getLedgerEntries(codeKey(wasmHash));
  return entries.length > 0;
}

/** Ledger until which an entry is live (its rent is prepaid), if it exists. */
export async function liveUntil(key: xdr.LedgerKey): Promise<number | undefined> {
  const { entries } = await server.getLedgerEntries(key);
  return entries[0]?.liveUntilLedgerSeq;
}

/** Ensures a G-account exists, creating it with friendbot when it does not. */
export async function ensureFunded(publicKey: string): Promise<boolean> {
  try {
    await server.getAccount(publicKey);
    return false;
  } catch {
    await server.fundAddress(publicKey);
    return true;
  }
}
