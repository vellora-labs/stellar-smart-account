/** 1 XLM = 10,000,000 stroops. */
export const STROOPS_PER_XLM = 10_000_000n;

/**
 * Parse a decimal XLM amount (Horizon returns balances with 7 decimal places,
 * e.g. "100.0000000") into stroops. Digits beyond the 7th decimal place are
 * truncated.
 */
export function parseStroops(balance: string): bigint {
  const [intPart, fracPartRaw] = balance.split('.');
  const fracPart = (fracPartRaw ?? '').padEnd(7, '0').slice(0, 7);
  return BigInt(intPart ?? '0') * STROOPS_PER_XLM + BigInt(fracPart || '0');
}

/** Format stroops as a decimal XLM string with 7 decimal places ("1.5000000"). */
export function formatStroops(stroops: bigint): string {
  const negative = stroops < 0n;
  const abs = negative ? -stroops : stroops;
  const whole = abs / STROOPS_PER_XLM;
  const frac = (abs % STROOPS_PER_XLM).toString().padStart(7, '0');
  return `${negative ? '-' : ''}${whole}.${frac}`;
}
