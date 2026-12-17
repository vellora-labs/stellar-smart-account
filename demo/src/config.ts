// Network constants, demo parameters and local state.
//
// Only public values live here. Secret keys (the relayer's and the demo users')
// are stored outside the repository, in STATE_DIR, with mode 0600.

import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { Networks } from "@stellar/stellar-sdk";

export const RPC_URL = "https://soroban-testnet.stellar.org";
export const NETWORK_PASSPHRASE = Networks.TESTNET;
export const EXPLORER_TX_URL = "https://stellar.expert/explorer/testnet/tx/";
export const EXPLORER_CONTRACT_URL = "https://stellar.expert/explorer/testnet/contract/";

/** Testnet ledgers close every 5 seconds (measured), so 17,280 ledgers = 1 day. */
export const LEDGER_SECONDS = 5;
export const STROOPS_PER_XLM = 10_000_000n;

// Demo amounts, in stroops. Small on purpose: friendbot funds the relayer once
// with 10,000 XLM and each run moves about 15 XLM.
export const FUNDING_AMOUNT = 15n * STROOPS_PER_XLM; // the "PIX purchase" delivered
export const DAILY_LIMIT = 10n * STROOPS_PER_XLM; // owner-only allowance per day
export const PERIOD_LEDGERS = 17_280; // one day at 5 s per ledger
export const ALLOWED_TRANSFER = 25n * (STROOPS_PER_XLM / 10n); // 2.5 XLM: within the limit
export const OVER_LIMIT_TRANSFER = 8n * STROOPS_PER_XLM; // 2 x 2.5 + 8 > 10: rejected
/** How long a user's signature over an auth entry stays valid (~5 minutes). */
export const SIGNATURE_TTL_LEDGERS = 60;

/**
 * Shared upkeep: the WASM code entries and the shared verifier/policy instances
 * are extended to 30 days once fewer than 29 days are left, the same window the
 * smart account and OpenZeppelin use for per-account entries.
 */
export const DAY_LEDGERS = 17_280;
export const UPKEEP_THRESHOLD_LEDGERS = 29 * DAY_LEDGERS;
export const UPKEEP_EXTEND_TO_LEDGERS = 30 * DAY_LEDGERS;

/** Rule ids created by the smart account constructor (see contracts/README.md). */
export const SPEND_RULE_ID = 0;
export const ADMIN_RULE_ID = 1;

const DEMO_DIR = resolve(import.meta.dirname, "..");
export const WASM_DIR = resolve(DEMO_DIR, "../target/wasm32v1-none/release");
export const RESULTS_DIR = resolve(DEMO_DIR, "../results");
export const STATE_DIR =
  process.env.DEMO_STATE_DIR ?? join(homedir(), ".config", "vellora-stellar-demo");

export const CONTRACTS = ["ed25519-verifier", "spending-limit-policy", "smart-account"] as const;
export type ContractName = (typeof CONTRACTS)[number];
export const wasmPath = (name: ContractName): string =>
  join(WASM_DIR, `${name.replaceAll("-", "_")}.wasm`);

// ---------------------------------------------------------------------------
// Local state (secret, never committed)
// ---------------------------------------------------------------------------

/** A fee record of a one-time step, kept so later runs can report it too. */
export type SavedStep = Record<string, unknown>;

export interface DemoState {
  /** Relayer secret seed (S...). Pays every fee. */
  relayerSecret?: string;
  /** Secret seed of a friendbot-funded account used as the transfer recipient. */
  recipientSecret?: string;
  wasmHashes: Partial<Record<ContractName, string>>;
  verifierId?: string;
  policyId?: string;
  /** Fee records of the one-time steps (WASM uploads, shared deployments). */
  oneTimeSteps: SavedStep[];
}

const statePath = join(STATE_DIR, "state.json");

function ensureStateDir(): void {
  mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
  chmodSync(STATE_DIR, 0o700);
}

export function loadState(): DemoState {
  if (!existsSync(statePath)) return { wasmHashes: {}, oneTimeSteps: [] };
  return JSON.parse(readFileSync(statePath, "utf8")) as DemoState;
}

export function saveState(state: DemoState): void {
  ensureStateDir();
  writeFileSync(statePath, JSON.stringify(state, null, 2), { mode: 0o600 });
  chmodSync(statePath, 0o600);
}

/** Stores a demo user's keys (stand-ins for the Web3Auth key) next to the state. */
export function saveUserKeys(name: string, keys: Record<string, string>): string {
  ensureStateDir();
  const dir = join(STATE_DIR, "users");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, `${name}.json`);
  writeFileSync(path, JSON.stringify(keys, null, 2), { mode: 0o600 });
  chmodSync(path, 0o600);
  return path;
}
