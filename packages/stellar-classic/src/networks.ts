/** Public Stellar network constants. None of these are secrets. */

/** Network passphrases: hashed into every signing payload, so a signature is valid on one network only. */
export const NETWORK_PASSPHRASE = {
  PUBLIC: 'Public Global Stellar Network ; September 2015',
  TESTNET: 'Test SDF Network ; September 2015',
} as const;

/** Public Horizon instances run by the Stellar Development Foundation. */
export const HORIZON_URL = {
  PUBLIC: 'https://horizon.stellar.org',
  TESTNET: 'https://horizon-testnet.stellar.org',
} as const;

/** Testnet faucet. Funds a new testnet account with test XLM. */
export const TESTNET_FRIENDBOT_URL = 'https://friendbot.stellar.org';
