/**
 * End-to-end native XLM payments on Stellar TESTNET, using only this package.
 *
 *   npm run example:testnet
 *
 * 1. Creates two throwaway keypairs (kept in memory only, never printed).
 * 2. Funds the first one with Friendbot.
 * 3. Sends 2 XLM to the second one, which does not exist yet: CreateAccount.
 * 4. Sends 1.5 XLM with a text memo to the now-existing account: Payment.
 * 5. Polls Horizon until both transactions are in a ledger.
 *
 * Testnet only: the network passphrase and the Horizon URL are fixed below.
 */
import {
  bytesToHex,
  formatStroops,
  getPaymentStatus,
  HORIZON_URL,
  NETWORK_PASSPHRASE,
  prepareNativePayment,
  randomKeypair,
  signTransaction,
  StellarHorizonClient,
  TESTNET_FRIENDBOT_URL,
  type StellarKeypair,
} from '../src/index.ts';

const horizon = new StellarHorizonClient({ horizonUrl: HORIZON_URL.TESTNET });
const networkPassphrase = NETWORK_PASSPHRASE.TESTNET;

async function fundWithFriendbot(address: string): Promise<void> {
  const res = await fetch(`${TESTNET_FRIENDBOT_URL}/?addr=${encodeURIComponent(address)}`, {
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error(`Friendbot answered HTTP ${res.status}`);
}

async function waitForLedger(hash: string): Promise<number | null> {
  for (let attempt = 0; attempt < 30; attempt++) {
    const status = await getPaymentStatus(horizon, hash);
    if (status.status === 'completed') return status.ledger;
    if (status.status === 'failed') throw new Error(`Transaction ${hash} failed on-chain`);
    await new Promise((resolve) => setTimeout(resolve, 1_000));
  }
  throw new Error(`Transaction ${hash} not seen in a ledger after 30 s`);
}

async function send(from: StellarKeypair, to: string, amountStroops: bigint, memo?: string) {
  const prepared = await prepareNativePayment(horizon, {
    from: from.address,
    to,
    amountStroops,
    networkPassphrase,
    ...(memo === undefined ? {} : { memo }),
  });
  if (!prepared.ok) throw new Error(`Payment rejected: ${prepared.reason} (${prepared.detail})`);
  const { plan } = prepared;

  const signed = signTransaction({ txBody: plan.txBody, networkPassphrase, keypair: from });
  const submitted = await horizon.submitTransaction(signed.envelopeBase64);
  // The hash Horizon reports is the signing hash computed before submission.
  if (submitted.hash !== bytesToHex(plan.signingHash)) {
    throw new Error('Horizon hash differs from the locally computed signing hash');
  }
  const ledger = await waitForLedger(submitted.hash);
  console.log(
    `  ${plan.opKind.padEnd(13)} ${formatStroops(amountStroops)} XLM, fee bid ${plan.feeStroops} stroops, ` +
      `memo ${plan.memo.kind}, ledger ${ledger}\n` +
      `  tx ${submitted.hash}\n` +
      `  https://stellar.expert/explorer/testnet/tx/${submitted.hash}`,
  );
  return submitted.hash;
}

async function main(): Promise<void> {
  const alice = randomKeypair();
  const bob = randomKeypair();
  console.log(`sender    ${alice.address}`);
  console.log(`recipient ${bob.address}`);

  console.log('Funding the sender with Friendbot...');
  await fundWithFriendbot(alice.address);

  console.log('1) Recipient does not exist yet:');
  await send(alice, bob.address, 20_000_000n);
  console.log('2) Recipient exists now:');
  await send(alice, bob.address, 15_000_000n, 'stellar-classic demo');

  const bobAccount = await horizon.getAccount(bob.address);
  const bobBalance = bobAccount?.balances.find((b) => b.assetType === 'native')?.balance;
  console.log(`Recipient balance: ${bobBalance} XLM (expected 3.5000000)`);
  if (bobBalance !== '3.5000000') process.exitCode = 1;
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exitCode = 1;
});
