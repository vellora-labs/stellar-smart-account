import { describe, expect, it } from 'vitest';

import { bytesToHex, hexToBytes } from '../src/bytes.ts';
import { NETWORK_PASSPHRASE } from '../src/networks.ts';
import {
  attachSignature,
  keypairFromSecretSeed,
  parseEd25519SignatureHex,
  randomKeypair,
  signHash,
  signTransaction,
  verifyHashSignature,
} from '../src/signer.ts';
import { decodeStellarAccountId, encodeStellarSecretSeed } from '../src/strkey.ts';
import { computeSigningHash, serializeTransaction } from '../src/xdr.ts';

// Public test vectors, not real keys (`gitleaks:allow` marks them for the CI secret scan).
// RFC 8032, section 7.1, TEST 1. Only the key pair is used: Stellar signs 32-byte hashes, not the test message.
const RFC8032_SECRET = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'; // gitleaks:allow
const RFC8032_PUBLIC = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
// Public test vector used across Stellar's own libraries (for example stellar/rs-stellar-strkey).
const DOCS_SECRET_SEED = 'SBU2RRGLXH3E5CQHTD3ODLDF2BWDCYUSSBLLZ5GNW7JXHDIYKXZWHOKR'; // gitleaks:allow
const DOCS_ADDRESS = 'GA3D5KRYM6CB7OWQ6TWYRR3Z4T7GNZLKERYNZGGA5SOAOPIFY6YQHES5';

function txBody(sourcePubkey: Uint8Array) {
  return serializeTransaction({
    sourcePubkey,
    feeStroops: 100,
    seqNum: 9n,
    memo: { kind: 'text', value: 'test' },
    operation: { kind: 'payment', destinationPubkey: new Uint8Array(32).fill(7), amountStroops: 1n },
  });
}

describe('keypairs', () => {
  it('derives the RFC 8032 public key from the S… seed and from raw bytes', () => {
    const fromBytes = keypairFromSecretSeed(hexToBytes(RFC8032_SECRET));
    expect(bytesToHex(fromBytes.publicKey)).toBe(RFC8032_PUBLIC);
    const fromStrKey = keypairFromSecretSeed(encodeStellarSecretSeed(hexToBytes(RFC8032_SECRET)));
    expect(fromStrKey.address).toBe(fromBytes.address);
    expect(bytesToHex(decodeStellarAccountId(fromStrKey.address))).toBe(RFC8032_PUBLIC);
  });

  it('derives the documented address from the documented S… seed', () => {
    expect(keypairFromSecretSeed(DOCS_SECRET_SEED).address).toBe(DOCS_ADDRESS);
  });

  it('generates distinct random keypairs', () => {
    const a = randomKeypair();
    const b = randomKeypair();
    expect(a.address).not.toBe(b.address);
    expect(a.secretSeed.length).toBe(32);
  });
});

describe('signing', () => {
  const kp = keypairFromSecretSeed(hexToBytes(RFC8032_SECRET));

  it('signs the signing hash deterministically and verifies', () => {
    const hash = computeSigningHash(txBody(kp.publicKey), NETWORK_PASSPHRASE.TESTNET);
    const sig1 = signHash(hash, kp.secretSeed);
    const sig2 = signHash(hash, kp.secretSeed);
    expect(sig1.length).toBe(64);
    expect(bytesToHex(sig1)).toBe(bytesToHex(sig2));
    expect(verifyHashSignature(sig1, hash, kp.publicKey)).toBe(true);
    const otherHash = computeSigningHash(txBody(kp.publicKey), NETWORK_PASSPHRASE.PUBLIC);
    expect(verifyHashSignature(sig1, otherHash, kp.publicKey)).toBe(false);
  });

  it('refuses to sign anything but a 32-byte hash', () => {
    expect(() => signHash(new Uint8Array(31), kp.secretSeed)).toThrow(/32 bytes/);
  });

  it('local and external signing produce the same envelope', () => {
    const body = txBody(kp.publicKey);
    const local = signTransaction({ txBody: body, networkPassphrase: NETWORK_PASSPHRASE.TESTNET, keypair: kp });
    expect(bytesToHex(local.hash)).toBe(bytesToHex(computeSigningHash(body, NETWORK_PASSPHRASE.TESTNET)));

    // External flow: the device signs plan.signingHash and returns hex.
    const deviceSignatureHex = '0x' + bytesToHex(signHash(local.hash, kp.secretSeed));
    const external = attachSignature({
      txBody: body,
      signerPublicKey: kp.publicKey,
      signatureHex: deviceSignatureHex,
    });
    expect(external.envelopeBase64).toBe(local.envelopeBase64);
  });
});

describe('parseEd25519SignatureHex (ported from the router submit path)', () => {
  it('accepts 128 hex chars with or without 0x and surrounding whitespace', () => {
    const hex = 'ab'.repeat(64);
    expect(parseEd25519SignatureHex(hex).length).toBe(64);
    expect(parseEd25519SignatureHex(`  0x${hex}\n`).length).toBe(64);
  });

  it('rejects non-hex and wrong lengths', () => {
    expect(() => parseEd25519SignatureHex('zz'.repeat(64))).toThrow(/hex-encoded/);
    expect(() => parseEd25519SignatureHex('ab'.repeat(65))).toThrow(/64 bytes/);
    expect(() => parseEd25519SignatureHex('')).toThrow();
  });
});
