//! # Ed25519 verifier
//!
//! A stateless, non-upgradeable verifier contract for `Signer::External`
//! signers that hold an Ed25519 key. It is deployed once per network and shared
//! by every smart account: adding a new user key costs no extra deployment.
//!
//! The verification logic is OpenZeppelin's `stellar_accounts::verifiers::ed25519`
//! module; this crate only exposes it as a contract, exactly like the
//! `multisig-smart-account/ed25519-verifier` example in OpenZeppelin's
//! `stellar-contracts` repository.
//!
//! * `key_data` is the raw 32-byte Ed25519 public key.
//! * `sig_data` is the raw 64-byte Ed25519 signature over the auth digest
//!   computed by the smart account (`sha256(AuthDigestPreimage XDR)`).
#![no_std]

use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env, Vec};
use stellar_accounts::verifiers::{ed25519, Verifier};

#[contract]
pub struct Ed25519VerifierContract;

#[contractimpl]
impl Verifier for Ed25519VerifierContract {
    type KeyData = BytesN<32>;
    type SigData = BytesN<64>;

    /// Verifies `sig_data` over `hash` for the public key `key_data`.
    ///
    /// Traps (instead of returning `false`) when the signature is invalid, which
    /// makes the surrounding `__check_auth` fail.
    fn verify(e: &Env, hash: Bytes, key_data: BytesN<32>, sig_data: BytesN<64>) -> bool {
        ed25519::verify(e, &hash, &key_data, &sig_data)
    }

    /// Ed25519 keys have a single encoding, so the canonical form is the key.
    fn canonicalize_key(e: &Env, key_data: BytesN<32>) -> Bytes {
        ed25519::canonicalize_key(e, &key_data)
    }

    fn batch_canonicalize_key(e: &Env, keys_data: Vec<BytesN<32>>) -> Vec<Bytes> {
        ed25519::batch_canonicalize_key(e, &keys_data)
    }
}
