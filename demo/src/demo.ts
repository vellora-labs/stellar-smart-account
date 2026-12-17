// End-to-end smart account demo on Stellar testnet, with measured fees.
//
//   npm ci && npm run demo
//
// [1] A relayer account (friendbot-funded) that pays every fee.
// [2] A user Ed25519 key: stand-in for the user's existing Web3Auth key. The
//     user never holds XLM and has no G-account.
// [3] One-time: upload the three WASMs, deploy the shared Ed25519 verifier and
//     the shared spending-limit policy, keep shared entries alive.
//     Per user: deploy the smart account.
// [4] Fund the smart account through the native XLM Stellar Asset Contract
//     (stand-in for a PIX purchase being delivered).
// [5] Two transfers from the smart account, each authorized only by the
//     user's Ed25519 signature over the Soroban auth entry, submitted and paid
//     by the relayer.
// [6] A transfer above the daily limit, rejected by the policy in simulation.
// [7] The same amount through the admin rule, signed by owner + recovery keys.
// Fees of every transaction are read back from the network and written to
// results/testnet-<date>.json and results/README.md.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  Address,
  Asset,
  Contract,
  hash,
  Keypair,
  nativeToScVal,
  Operation,
  rpc,
  SorobanDataBuilder,
} from "@stellar/stellar-sdk";
import {
  codeKey,
  contractExists,
  contractIdFor,
  ensureFunded,
  type FeeReport,
  instanceKey,
  type Landed,
  liveUntil,
  server,
  simulate,
  SimulationFailed,
  stroopsToXlm,
  submit,
  wasmExists,
} from "./chain.ts";
import {
  ADMIN_RULE_ID,
  ALLOWED_TRANSFER,
  CONTRACTS,
  type ContractName,
  DAILY_LIMIT,
  DAY_LEDGERS,
  EXPLORER_CONTRACT_URL,
  FUNDING_AMOUNT,
  LEDGER_SECONDS,
  loadState,
  NETWORK_PASSPHRASE,
  OVER_LIMIT_TRANSFER,
  PERIOD_LEDGERS,
  RESULTS_DIR,
  RPC_URL,
  saveState,
  saveUserKeys,
  SIGNATURE_TTL_LEDGERS,
  SPEND_RULE_ID,
  STATE_DIR,
  UPKEEP_EXTEND_TO_LEDGERS,
  UPKEEP_THRESHOLD_LEDGERS,
  wasmPath,
} from "./config.ts";
import { constructorArgs, type Ed25519Signer, signAuthEntry } from "./smart-account.ts";

type Category = "one-time" | "shared-upkeep" | "per-user" | "per-transaction" | "rejected";

interface StepRecord {
  id: string;
  title: string;
  category: Category;
  txHash?: string;
  explorer?: string;
  ledger?: number;
  /** ISO date of the run that executed the step (older for reused one-time steps). */
  executedAt: string;
  reusedFromEarlierRun?: boolean;
  fees?: FeeReport;
  notes?: string;
  rejection?: { simulationError: string; contractError: string | null; failingContract: string | null };
}

const runAt = new Date();
const runDate = runAt.toISOString().slice(0, 10);
const steps: StepRecord[] = [];

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const i128 = (value: bigint) => nativeToScVal(value, { type: "i128" });
const xlm = (stroops: bigint): string => `${stroopsToXlm(stroops)} XLM`;
const days = (ledgers: number): number => Math.round((ledgers * LEDGER_SECONDS * 10) / 86_400) / 10;
const log = (message: string): void => console.log(message);

function record(id: string, title: string, category: Category, landed: Landed, notes?: string): StepRecord {
  const step: StepRecord = {
    id,
    title,
    category,
    txHash: landed.hash,
    explorer: landed.explorer,
    ledger: landed.ledger,
    executedAt: runAt.toISOString(),
    fees: landed.fees,
    ...(notes ? { notes } : {}),
  };
  steps.push(step);
  const f = landed.fees;
  const r = f.resourceFee;
  log(`  tx ${landed.hash}`);
  log(
    `  fee charged ${f.feeChargedStroops} stroops (${f.feeChargedXlm} XLM): inclusion ${f.inclusionFeeStroops ?? "?"}, ` +
      `resource ${r?.total ?? "?"} (non-refundable ${r?.nonRefundable ?? "?"}, refundable ${r?.refundable ?? "?"} incl. rent ${r?.rent ?? "?"})`,
  );
  return step;
}

function cargoLockVersion(crate: string): string | null {
  const lock = readFileSync(resolve(RESULTS_DIR, "../Cargo.lock"), "utf8");
  return lock.match(new RegExp(`name = "${crate}"\\nversion = "([^"]+)"`))?.[1] ?? null;
}

function sdkVersion(): string {
  const pkg = resolve(import.meta.dirname, "../node_modules/@stellar/stellar-sdk/package.json");
  return (JSON.parse(readFileSync(pkg, "utf8")) as { version: string }).version;
}

/** The first contract error in a failed simulation's diagnostic events. */
function contractErrorOf(simulation: rpc.Api.SimulateTransactionErrorResponse) {
  for (const event of rpc.inspectDiagnosticEvents(simulation)) {
    const [kind, error] = event.topics;
    if (kind === "error" && error?.type === "contract") {
      return { contractError: `Error(Contract, #${error.code})`, failingContract: event.contractId ?? null };
    }
  }
  return { contractError: null, failingContract: null };
}

async function main(): Promise<void> {
  for (const name of CONTRACTS) {
    if (!existsSync(wasmPath(name))) {
      throw new Error(`missing ${wasmPath(name)}: run \`npm run build:contracts\` first (needs stellar-cli)`);
    }
  }
  const network = await server.getNetwork();
  if (network.passphrase !== NETWORK_PASSPHRASE) throw new Error(`${RPC_URL} is not testnet`);
  const latest = await server.getLatestLedger();
  log(`Stellar testnet, protocol ${latest.protocolVersion}, ledger ${latest.sequence}`);
  log(`Local state (secret keys, outside the repository): ${STATE_DIR}`);

  const state = loadState();

  // -------------------------------------------------------------------------
  log("\n[1] Relayer: pays every fee");
  const relayer = state.relayerSecret ? Keypair.fromSecret(state.relayerSecret) : Keypair.random();
  const recipient = state.recipientSecret ? Keypair.fromSecret(state.recipientSecret) : Keypair.random();
  state.relayerSecret = relayer.secret();
  state.recipientSecret = recipient.secret();
  saveState(state);
  if (await ensureFunded(relayer.publicKey())) log("  relayer funded by friendbot");
  if (await ensureFunded(recipient.publicKey())) log("  recipient account created by friendbot");
  log(`  relayer   ${relayer.publicKey()}`);
  log(`  recipient ${recipient.publicKey()}`);

  // -------------------------------------------------------------------------
  log("\n[2] User key: Ed25519 only, no G-account, no XLM");
  // Production: Keypair.fromRawEd25519Seed(<32-byte seed of the user's Web3Auth
  // Ed25519 key>), the key the app already uses to sign for Solana, or a remote
  // signer that only returns signatures.
  const ownerKey = Keypair.random();
  // Second admin key, needed together with the owner key for anything outside
  // the daily allowance (for example a device passkey or a recovery key).
  const recoveryKey = Keypair.random();
  const userFile = saveUserKeys(`user-${runAt.toISOString().replace(/[:.]/g, "-")}`, {
    ownerSeedHex: hex(ownerKey.rawSecretKey()),
    recoverySeedHex: hex(recoveryKey.rawSecretKey()),
  });
  log(`  owner Ed25519    ${hex(ownerKey.rawPublicKey())}`);
  log(`  recovery Ed25519 ${hex(recoveryKey.rawPublicKey())}`);
  log(`  seeds saved to ${userFile}`);

  // -------------------------------------------------------------------------
  log("\n[3a] One-time: upload the WASMs");
  const wasmHashes = {} as Record<ContractName, Uint8Array>;
  for (const name of CONTRACTS) {
    const wasm = readFileSync(wasmPath(name));
    const wasmHash = hash(wasm);
    wasmHashes[name] = wasmHash;
    const id = `upload-wasm:${name}`;
    if (await wasmExists(wasmHash)) {
      const saved = state.oneTimeSteps.find((s) => s.id === id && s.wasmHash === hex(wasmHash));
      if (saved) steps.push({ ...(saved as unknown as StepRecord), reusedFromEarlierRun: true });
      log(`  ${name}: already uploaded (${hex(wasmHash)})`);
      continue;
    }
    log(`  ${name}: uploading ${wasm.length} bytes`);
    const landed = await submit(id, Operation.uploadContractWasm({ wasm }), relayer);
    const step = record(id, `Upload ${name} WASM (${wasm.length} bytes)`, "one-time", landed);
    state.oneTimeSteps = state.oneTimeSteps.filter((s) => s.id !== id);
    state.oneTimeSteps.push({ ...step, wasmHash: hex(wasmHash) });
    state.wasmHashes[name] = hex(wasmHash);
    saveState(state);
  }

  log("\n[3b] One-time: deploy the shared verifier and policy");
  const deployShared = async (name: "ed25519-verifier" | "spending-limit-policy"): Promise<string> => {
    const salt = hash(`shared:${name}`);
    const contractId = contractIdFor(relayer.publicKey(), salt);
    const id = `deploy:${name}`;
    if (await contractExists(contractId)) {
      const saved = state.oneTimeSteps.find((s) => s.id === id && s.contractId === contractId);
      if (saved) steps.push({ ...(saved as unknown as StepRecord), reusedFromEarlierRun: true });
      log(`  ${name}: already deployed at ${contractId}`);
      return contractId;
    }
    log(`  ${name}: deploying`);
    const op = Operation.createCustomContract({
      address: new Address(relayer.publicKey()),
      wasmHash: wasmHashes[name],
      salt,
    });
    const step = record(id, `Deploy shared ${name}`, "one-time", await submit(id, op, relayer));
    state.oneTimeSteps = state.oneTimeSteps.filter((s) => s.id !== id);
    state.oneTimeSteps.push({ ...step, contractId });
    saveState(state);
    return contractId;
  };
  const verifier = await deployShared("ed25519-verifier");
  const policy = await deployShared("spending-limit-policy");
  state.verifierId = verifier;
  state.policyId = policy;
  saveState(state);

  const nativeSac = Asset.native().contractId(NETWORK_PASSPHRASE);
  if (!(await contractExists(nativeSac))) {
    log("  native XLM SAC missing: deploying it");
    await submit("deploy:native-sac", Operation.createStellarAssetContract({ asset: Asset.native() }), relayer);
  }
  log(`  verifier ${verifier}`);
  log(`  policy   ${policy}`);
  log(`  XLM SAC  ${nativeSac}`);

  log("\n[3c] Shared upkeep: keep the shared code and instances alive");
  // One extension covers every user: the three WASM code entries and the two
  // shared instances. User transactions never pay for these entries.
  const sharedKeys = [...CONTRACTS.map((n) => codeKey(wasmHashes[n])), instanceKey(verifier), instanceKey(policy)];
  const { sequence: upkeepLedger } = await server.getLatestLedger();
  const before = await Promise.all(sharedKeys.map((k) => liveUntil(k)));
  const minLeft = Math.min(...before.map((t) => (t ?? upkeepLedger) - upkeepLedger));
  if (minLeft < UPKEEP_THRESHOLD_LEDGERS) {
    const footprint = new SorobanDataBuilder().setReadOnly(sharedKeys).build();
    const extend = Operation.extendFootprintTtl({ extendTo: UPKEEP_EXTEND_TO_LEDGERS });
    const landed = await submit("upkeep:shared", extend, relayer, undefined, footprint);
    const codeBefore = before[2] ?? upkeepLedger;
    const codeAfter = (await liveUntil(sharedKeys[2]!)) ?? codeBefore;
    const notes =
      `Extended ${sharedKeys.length} shared entries to ${days(UPKEEP_EXTEND_TO_LEDGERS)} days; ` +
      `the smart-account code entry gained ${codeAfter - codeBefore} ledgers (${days(codeAfter - codeBefore)} days, ` +
      `it had ${days(codeBefore - upkeepLedger)} days left).`;
    const step = record("upkeep:shared", "Extend TTL of the 3 WASM code entries + 2 shared instances", "shared-upkeep", landed, notes);
    log(`  ${notes}`);
    state.oneTimeSteps = state.oneTimeSteps.filter((s) => s.id !== "upkeep:shared");
    state.oneTimeSteps.push({ ...step });
    saveState(state);
  } else {
    const saved = state.oneTimeSteps.find((s) => s.id === "upkeep:shared");
    if (saved) steps.push({ ...(saved as unknown as StepRecord), reusedFromEarlierRun: true });
    log(`  not needed: every shared entry has at least ${days(minLeft)} days left`);
  }

  // -------------------------------------------------------------------------
  log("\n[3d] Per user: deploy the smart account");
  const owner: Ed25519Signer = { verifier, keypair: ownerKey };
  const recovery: Ed25519Signer = { verifier, keypair: recoveryKey };
  // Salt = the owner's public key: one account per (relayer, user key), with an
  // address known before deployment. Only the relayer can deploy to it.
  const salt = ownerKey.rawPublicKey();
  const account = contractIdFor(relayer.publicKey(), salt);
  const deployOp = Operation.createCustomContract({
    address: new Address(relayer.publicKey()),
    wasmHash: wasmHashes["smart-account"],
    salt,
    constructorArgs: constructorArgs({
      owner,
      adminSigners: [owner, recovery],
      token: nativeSac,
      spendingLimitPolicy: policy,
      spendingLimit: DAILY_LIMIT,
      periodLedgers: PERIOD_LEDGERS,
    }),
  });
  const deployLanded = await submit("deploy:smart-account", deployOp, relayer);
  const instanceUntil = await liveUntil(instanceKey(account));
  const prepaidLedgers = instanceUntil === undefined ? null : instanceUntil - deployLanded.ledger;
  const prepaidDays = prepaidLedgers === null ? null : days(prepaidLedgers);
  record(
    "deploy:smart-account",
    "Deploy the user's smart account (constructor adds 2 rules and installs the policy)",
    "per-user",
    deployLanded,
    `Rent prepaid by the deployment: instance live until ledger ${instanceUntil} (${prepaidDays} days).`,
  );
  log(`  smart account ${account}`);
  log(`  rent prepaid until ledger ${instanceUntil} (${prepaidDays} days)`);

  // -------------------------------------------------------------------------
  log(`\n[4] Fund the smart account with ${xlm(FUNDING_AMOUNT)} (stand-in for a PIX purchase)`);
  const fundOp = new Contract(nativeSac).call(
    "transfer",
    new Address(relayer.publicKey()).toScVal(),
    new Address(account).toScVal(),
    i128(FUNDING_AMOUNT),
  );
  record("fund:smart-account", "Deliver XLM to the smart account (SAC transfer signed by the relayer; creates the account's balance entry with 30 days of rent)", "per-transaction", await submit("fund:smart-account", fundOp, relayer));

  // -------------------------------------------------------------------------
  const transferFromAccount = async (label: string, amount: bigint, ruleId: number, signers: Ed25519Signer[]) => {
    const args = [new Address(account).toScVal(), new Address(recipient.publicKey()).toScVal(), i128(amount)];
    // (a) Recording simulation: returns the auth entry the smart account must sign.
    const unsigned = Operation.invokeContractFunction({ contract: nativeSac, function: "transfer", args });
    const recorded = await simulate(unsigned, relayer.publicKey());
    if (!rpc.Api.isSimulationSuccess(recorded)) throw new Error(`${label}: recording simulation failed`);
    const authEntries = recorded.result?.auth ?? [];
    if (authEntries.length !== 1 || authEntries[0] === undefined) {
      throw new Error(`${label}: expected one auth entry, got ${authEntries.length}`);
    }
    // (b) The user's key(s) sign the OpenZeppelin auth digest for the chosen rule.
    const { sequence } = await server.getLatestLedger();
    const signed = await signAuthEntry({
      authEntry: authEntries[0],
      account,
      contextRuleId: ruleId,
      signers,
      validUntilLedger: sequence + SIGNATURE_TTL_LEDGERS,
      networkPassphrase: NETWORK_PASSPHRASE,
    });
    // (c) Enforcing simulation runs __check_auth, the verifier and the policy;
    //     then the relayer signs the envelope and pays.
    const op = Operation.invokeContractFunction({ contract: nativeSac, function: "transfer", args, auth: [signed] });
    return submit(label, op, relayer, "enforce");
  };

  log(`\n[5] Owner-signed transfers of ${xlm(ALLOWED_TRANSFER)} (daily limit ${xlm(DAILY_LIMIT)}), relayer pays`);
  log("  first transfer (also extends the account's entries from the prepaid TTL to 30 days)");
  record(
    "transfer:owner-first",
    "First SAC transfer signed by the user's key (includes the 30-day TTL top-up of the account's entries)",
    "per-transaction",
    await transferFromAccount("transfer:owner-first", ALLOWED_TRANSFER, SPEND_RULE_ID, [owner]),
  );
  log("  second transfer (steady state: nothing left to extend)");
  record(
    "transfer:owner",
    "SAC transfer signed by the user's Ed25519 key only (steady state)",
    "per-transaction",
    await transferFromAccount("transfer:owner", ALLOWED_TRANSFER, SPEND_RULE_ID, [owner]),
  );

  // -------------------------------------------------------------------------
  log(`\n[6] Owner-signed transfer of ${xlm(OVER_LIMIT_TRANSFER)}: above the remaining allowance`);
  try {
    await transferFromAccount("transfer:over-limit", OVER_LIMIT_TRANSFER, SPEND_RULE_ID, [owner]);
    throw new Error("the over-limit transfer was accepted");
  } catch (error) {
    if (!(error instanceof SimulationFailed)) throw error;
    const { contractError, failingContract } = contractErrorOf(error.simulation);
    const simulationError = error.simulation.error.split("\n")[0] ?? "";
    if (contractError !== "Error(Contract, #3221)" || failingContract !== policy) {
      throw new Error(`unexpected rejection: ${simulationError} ${contractError} from ${failingContract}`);
    }
    steps.push({
      id: "transfer:over-limit",
      title: "Owner-signed transfer above the daily limit (rejected in simulation, never submitted)",
      category: "rejected",
      executedAt: runAt.toISOString(),
      rejection: { simulationError, contractError, failingContract },
    });
    log(`  rejected by the policy: ${contractError} (SpendingLimitExceeded); host error: ${simulationError}`);
  }

  // -------------------------------------------------------------------------
  log(`\n[7] Same ${xlm(OVER_LIMIT_TRANSFER)} through the admin rule (owner + recovery signatures)`);
  record(
    "transfer:admin",
    "SAC transfer above the limit, signed by owner + recovery keys (first use of the admin rule, includes its 30-day TTL top-up)",
    "per-transaction",
    await transferFromAccount("transfer:admin", OVER_LIMIT_TRANSFER, ADMIN_RULE_ID, [owner, recovery]),
  );

  const balance = await server.getSACBalance(account, Asset.native(), NETWORK_PASSPHRASE);
  const accountBalance = BigInt(balance.balanceEntry?.amount ?? "0");
  const expected = FUNDING_AMOUNT - 2n * ALLOWED_TRANSFER - OVER_LIMIT_TRANSFER;
  if (accountBalance !== expected) throw new Error(`balance ${accountBalance}, expected ${expected}`);
  log(`\nSmart account balance: ${xlm(accountBalance)}, as expected`);

  writeResults({
    relayer: relayer.publicKey(),
    recipient: recipient.publicKey(),
    ownerEd25519: hex(ownerKey.rawPublicKey()),
    recoveryEd25519: hex(recoveryKey.rawPublicKey()),
    verifier,
    policy,
    nativeSac,
    account,
    wasmHashes,
    protocolVersion: String(latest.protocolVersion),
    instanceUntil,
    prepaidDays,
    accountBalance,
  });
}

interface RunFacts {
  relayer: string;
  recipient: string;
  ownerEd25519: string;
  recoveryEd25519: string;
  verifier: string;
  policy: string;
  nativeSac: string;
  account: string;
  wasmHashes: Record<ContractName, Uint8Array>;
  protocolVersion: string;
  instanceUntil: number | undefined;
  prepaidDays: number | null;
  accountBalance: bigint;
}

const feeOf = (id: string): string | null => steps.find((s) => s.id === id)?.fees?.feeChargedStroops ?? null;

function writeResults(facts: RunFacts): void {
  mkdirSync(RESULTS_DIR, { recursive: true });
  const oneTime = steps.filter((s) => s.category === "one-time");
  const oneTimeTotal = oneTime.reduce((sum, s) => sum + BigInt(s.fees?.feeChargedStroops ?? "0"), 0n);
  const summary = {
    oneTimeStroops: oneTimeTotal.toString(),
    sharedUpkeepStroops: feeOf("upkeep:shared"),
    perUserDeploymentStroops: feeOf("deploy:smart-account"),
    firstOwnerTransferStroops: feeOf("transfer:owner-first"),
    perOwnerTransferStroops: feeOf("transfer:owner"),
    perAdminTransferStroops: feeOf("transfer:admin"),
    perFundingTransferStroops: feeOf("fund:smart-account"),
  };
  const json = {
    network: "testnet",
    rpc: RPC_URL,
    protocolVersion: facts.protocolVersion,
    runAt: runAt.toISOString(),
    versions: {
      "soroban-sdk": cargoLockVersion("soroban-sdk"),
      "stellar-accounts": cargoLockVersion("stellar-accounts"),
      "@stellar/stellar-sdk": sdkVersion(),
    },
    parameters: {
      dailyLimitStroops: DAILY_LIMIT.toString(),
      periodLedgers: PERIOD_LEDGERS,
      fundingStroops: FUNDING_AMOUNT.toString(),
      allowedTransferStroops: ALLOWED_TRANSFER.toString(),
      overLimitTransferStroops: OVER_LIMIT_TRANSFER.toString(),
      inclusionFeeBidStroops: "100",
      feeBump: false,
    },
    contracts: {
      nativeXlmSac: facts.nativeSac,
      ed25519Verifier: facts.verifier,
      spendingLimitPolicy: facts.policy,
      smartAccount: facts.account,
      wasmHashes: Object.fromEntries(Object.entries(facts.wasmHashes).map(([k, v]) => [k, hex(v)])),
    },
    participants: {
      relayer: facts.relayer,
      recipient: facts.recipient,
      ownerEd25519: facts.ownerEd25519,
      recoveryEd25519: facts.recoveryEd25519,
    },
    smartAccountRent: {
      instanceLiveUntilLedger: facts.instanceUntil ?? null,
      prepaidDays: facts.prepaidDays,
      extensionWindowDays: days(UPKEEP_EXTEND_TO_LEDGERS),
    },
    finalSmartAccountBalanceStroops: facts.accountBalance.toString(),
    summary,
    steps,
  };
  const jsonPath = join(RESULTS_DIR, `testnet-${runDate}.json`);
  writeFileSync(jsonPath, `${JSON.stringify(json, null, 2)}\n`);
  writeFileSync(join(RESULTS_DIR, "README.md"), resultsReadme(summary, facts));
  log(`\nResults: ${jsonPath}`);
  log(`         ${join(RESULTS_DIR, "README.md")}`);
}

function resultsReadme(summary: Record<string, string | null>, facts: RunFacts): string {
  const s = (v: string | null | undefined) => v ?? "n/a";
  const x = (v: string | null | undefined) => (v == null ? "n/a" : stroopsToXlm(v));
  const times = (v: string | null | undefined, n: bigint) => (v == null ? "n/a" : stroopsToXlm(BigInt(v) * n));
  const txLink = (step: StepRecord) => (step.txHash ? `[\`${step.txHash.slice(0, 10)}…\`](${step.explorer})` : "not submitted");
  const row = (step: StepRecord) => {
    const title = `${step.title}${step.reusedFromEarlierRun ? ` (measured ${step.executedAt.slice(0, 10)})` : ""}`;
    const f = step.fees;
    if (!f) return `| ${title} | ${step.category} | ${txLink(step)} | 0 (\`${step.rejection?.contractError}\`) | 0 | | |`;
    const r = f.resourceFee;
    return (
      `| ${title} | ${step.category} | ${txLink(step)} | ${f.feeChargedStroops} | ${f.feeChargedXlm} ` +
      `| ${s(f.inclusionFeeStroops)} | ${r ? `${r.nonRefundable} / ${r.refundable} (rent ${r.rent})` : "n/a"} |`
    );
  };
  const upkeep = steps.find((st) => st.id === "upkeep:shared");
  const deploy = steps.find((st) => st.id === "deploy:smart-account");

  return `# Testnet results

Generated by \`demo/\` (\`npm run demo\`) on ${runAt.toISOString()} against Stellar
testnet (protocol ${facts.protocolVersion}). Raw data, including the CPU and I/O
resources of every transaction: [\`testnet-${runDate}.json\`](./testnet-${runDate}.json).

Every fee is what the network actually charged the relayer, read back from the
transaction result and meta after the refund of unused resource fee.
1 XLM = 10,000,000 stroops. The inclusion fee bid was the 100-stroop network
minimum; under congestion it would be higher. No fee bump was used: the relayer
is the transaction source, so it already pays (see \`demo/README.md\`).

## Key numbers

| Cost | Paid | Stroops | XLM |
|------|------|--------:|----:|
| Smart account deployment | once per user | ${s(summary.perUserDeploymentStroops)} | ${x(summary.perUserDeploymentStroops)} |
| Transfer signed by the user's key, steady state (daily-spend rule, policy enforced) | per transaction | ${s(summary.perOwnerTransferStroops)} | ${x(summary.perOwnerTransferStroops)} |
| First transfer after deployment (also tops up the account's entries to 30 days of rent) | once per user per renewal | ${s(summary.firstOwnerTransferStroops)} | ${x(summary.firstOwnerTransferStroops)} |
| Transfer signed by owner + recovery keys (admin rule, first use) | per transaction | ${s(summary.perAdminTransferStroops)} | ${x(summary.perAdminTransferStroops)} |
| First delivery of a purchase to the account (plain SAC transfer by the relayer; creates the balance entry) | per user, then per delivery | ${s(summary.perFundingTransferStroops)} | ${x(summary.perFundingTransferStroops)} |
| WASM uploads + shared verifier and policy deployments | once per network | ${s(summary.oneTimeStroops)} | ${x(summary.oneTimeStroops)} |
| Shared upkeep: keep the 3 code entries and 2 shared instances alive | per network, per renewal | ${s(summary.sharedUpkeepStroops)} | ${x(summary.sharedUpkeepStroops)} |

Rent, which is the largest part of most fees above:

- ${deploy?.notes ?? ""} The first transfer
  then extends the account's entries to 30 days (the smart account extends its
  instance, OpenZeppelin extends the rules, signers and policy data it reads),
  so an active user pays rent through ordinary transactions. An account left
  idle past its TTL is archived, not deleted, and can be restored by the
  relayer.
- The steady-state transfer still pays a little rent: the Soroban nonce of
  the signature (a temporary entry) and one more entry (80 bytes) in the
  policy's spending history, which keeps the transfers of the last 24 hours.
- ${upkeep?.notes ?? "Shared upkeep was not needed on this run."} The code
  entries are shared by every account, so this cost does not grow with the
  number of users. Code rent scales with WASM size: the smart account WASM is
  the bulk of it.

Linear projection of the per-user and per-transaction numbers (fees only, no
price assumption):

| Volume | Deployments | Steady-state owner transfers |
|-------:|------------:|-----------------------------:|
| 1,000 | ${times(summary.perUserDeploymentStroops, 1_000n)} XLM | ${times(summary.perOwnerTransferStroops, 1_000n)} XLM |
| 10,000 | ${times(summary.perUserDeploymentStroops, 10_000n)} XLM | ${times(summary.perOwnerTransferStroops, 10_000n)} XLM |
| 100,000 | ${times(summary.perUserDeploymentStroops, 100_000n)} XLM | ${times(summary.perOwnerTransferStroops, 100_000n)} XLM |

## Every step

Resource fee column: non-refundable / refundable; the refundable part includes rent.

| Step | Category | Transaction | Fee charged (stroops) | Fee charged (XLM) | Inclusion (stroops) | Resource fee (stroops) |
|------|----------|-------------|----------------------:|------------------:|--------------------:|------------------------|
${steps.map(row).join("\n")}

The rejected step carried a valid signature from the user's key. The
enforcing simulation ran \`__check_auth\`, the verifier accepted the signature,
and the spending-limit policy failed with \`Error(Contract, #3221)\`
(\`SpendingLimitExceeded\`). The relayer never submitted it and paid nothing.

## Contracts

| Contract | Address |
|----------|---------|
| Native XLM Stellar Asset Contract | [\`${facts.nativeSac}\`](${EXPLORER_CONTRACT_URL}${facts.nativeSac}) |
| Ed25519 verifier (shared) | [\`${facts.verifier}\`](${EXPLORER_CONTRACT_URL}${facts.verifier}) |
| Spending-limit policy (shared) | [\`${facts.policy}\`](${EXPLORER_CONTRACT_URL}${facts.policy}) |
| This run's smart account | [\`${facts.account}\`](${EXPLORER_CONTRACT_URL}${facts.account}) |

The user's Ed25519 public key for this run was \`${facts.ownerEd25519}\`. It
has no Stellar account of its own and never held XLM. The relayer
(\`${facts.relayer}\`) was the source of every transaction.

## Caveats

- Fee and rent settings are network parameters voted by validators, and rent
  also depends on the size of the network's state. Testnet's values can differ
  from mainnet's, so these are measured estimates, not a mainnet quote.
- Testnet prepays ${facts.prepaidDays ?? "n/a"} days of rent on creation; that window is also a
  network parameter.
- Each run deploys a new smart account for a new user key, so the per-user and
  per-transaction rows are new measurements on every run. Rows marked
  "measured <date>" are one-time steps reused from the run that performed them.
`;
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
});
