//! # Per-user smart account
//!
//! A Soroban smart account (a `C...` contract address that can hold assets and
//! authorize calls) built on OpenZeppelin's `stellar-accounts` 0.8.0. The user
//! controls it with an Ed25519 key they already have; they never hold XLM and
//! never need a classic `G...` account. A relayer submits the transactions and
//! pays the fees, while the account itself only checks signatures and policies
//! in `__check_auth`.
//!
//! ## Authorization model
//!
//! The constructor installs two OpenZeppelin context rules:
//!
//! | id | name          | scope                  | signers         | policies             |
//! |----|---------------|------------------------|-----------------|----------------------|
//! | 0  | `daily-spend` | `CallContract(token)`  | `owner`         | spending limit       |
//! | 1  | `admin`       | `Default` (any call)   | `admin_signers` | none (all must sign) |
//!
//! * Rule 0 lets the owner key alone call `transfer` on one token, up to
//!   `spending_limit` per `period_ledgers` (OpenZeppelin's spending-limit
//!   policy; any other function on the token is rejected by the policy).
//! * Rule 1 covers everything else: transfers above the limit, other tokens or
//!   contracts, and account management (rotating keys, changing the limit,
//!   upgrading). Without policies, OpenZeppelin requires *every* signer of the
//!   rule to sign.
//!
//! With `admin_signers = [owner, recovery]`, a leaked owner key can move at most
//! the daily limit; anything else needs the second key too. With
//! `admin_signers = [owner]` the limit is only a client-side guard rail,
//! because the owner could pick rule 1 instead. The choice is made per account
//! at deployment.
//!
//! Signers are `Signer::External(verifier, public_key)`: the signature is
//! checked by a shared, stateless Ed25519 verifier contract (see the
//! `ed25519-verifier` crate). Every signer signs
//! `sha256(AuthDigestPreimage { account, signature_payload, context_rule_ids })`,
//! which binds the signature to this account and to the selected rule, so a
//! relayer cannot swap the rule after the user signed.
#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl,
    crypto::Hash,
    map, vec, Address, BytesN, Env, IntoVal, Map, String, Symbol, Val, Vec,
};
use stellar_accounts::{
    policies::spending_limit::SpendingLimitAccountParams,
    smart_account::{
        self, AuthDigestPreimage, AuthPayload, ContextRule, ContextRuleType, ExecutionEntryPoint,
        Signer, SmartAccount, SmartAccountError,
    },
};
use stellar_contract_utils::upgradeable::{self as upgradeable, Upgradeable};

/// Id of the owner-only, spending-limited rule created by the constructor.
pub const SPEND_RULE_ID: u32 = 0;
/// Id of the admin rule created by the constructor.
pub const ADMIN_RULE_ID: u32 = 1;

#[contract]
pub struct SmartAccountContract;

#[contractimpl]
impl SmartAccountContract {
    /// Creates the two context rules described in the crate documentation.
    ///
    /// # Arguments
    ///
    /// * `owner` - The user's key, usually
    ///   `Signer::External(ed25519_verifier, ed25519_public_key)`.
    /// * `admin_signers` - Signers that must all sign for anything outside the
    ///   daily allowance. Must not be empty.
    /// * `token` - The token contract (for example a Stellar Asset Contract)
    ///   whose transfers the owner can make alone.
    /// * `spending_limit_policy` - Address of the shared spending-limit policy.
    /// * `spending_limit` - Maximum amount, in the token's base units, that the
    ///   owner can transfer within `period_ledgers`.
    /// * `period_ledgers` - Length of the rolling window (17,280 is one day at
    ///   5 seconds per ledger).
    pub fn __constructor(
        e: &Env,
        owner: Signer,
        admin_signers: Vec<Signer>,
        token: Address,
        spending_limit_policy: Address,
        spending_limit: i128,
        period_ledgers: u32,
    ) {
        let limit = SpendingLimitAccountParams {
            spending_limit,
            period_ledgers,
        };
        let spend = smart_account::add_context_rule(
            e,
            &ContextRuleType::CallContract(token),
            &String::from_str(e, "daily-spend"),
            None,
            &vec![e, owner],
            &map![e, (spending_limit_policy, limit.into_val(e))],
        );
        let admin = smart_account::add_context_rule(
            e,
            &ContextRuleType::Default,
            &String::from_str(e, "admin"),
            None,
            &admin_signers,
            &Map::<Address, Val>::new(e),
        );
        debug_assert_eq!(spend.id, SPEND_RULE_ID);
        debug_assert_eq!(admin.id, ADMIN_RULE_ID);
    }
}

#[contractimpl]
impl CustomAccountInterface for SmartAccountContract {
    type Error = SmartAccountError;
    type Signature = AuthPayload;

    /// Called by the Soroban host whenever this account's authorization is
    /// required. Verifies every signature through its verifier, checks each
    /// auth context against the rule chosen in `signatures.context_rule_ids`,
    /// then runs the rule's policies (here: the spending limit).
    fn __check_auth(
        e: Env,
        signature_payload: Hash<32>,
        signatures: AuthPayload,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        // Keep this account's instance alive while the account is in use, with
        // the same window OpenZeppelin uses for the rules, signers and policy
        // data it reads (extend to 30 days once fewer than 29 are left).
        // Only the instance: the WASM code entry is shared by every account
        // and is kept alive by the operator, so a user transaction never pays
        // rent for it (see contracts/README.md, "Rent").
        e.deployer().extend_ttl_for_contract_instance(
            e.current_contract_address(),
            smart_account::SMART_ACCOUNT_TTL_THRESHOLD,
            smart_account::SMART_ACCOUNT_EXTEND_AMOUNT,
        );
        smart_account::do_check_auth(&e, &signature_payload, &signatures, &auth_contexts)
    }
}

// Rule, signer and policy management, plus the `auth_digest` view, with
// OpenZeppelin's default implementations. Every write requires the account's
// own authorization, which only the admin rule can give.
#[contractimpl(contracttrait)]
impl SmartAccount for SmartAccountContract {}

// `execute(target, fn, args)`: lets the account call a policy (for example
// `set_spending_limit`) as the direct invoker. Also gated by the admin rule.
#[contractimpl(contracttrait)]
impl ExecutionEntryPoint for SmartAccountContract {}

#[contractimpl]
impl Upgradeable for SmartAccountContract {
    /// Replaces the account's code, for example to ship a security fix of the
    /// underlying library. Gated by the admin rule like every other write.
    fn upgrade(e: &Env, new_wasm_hash: BytesN<32>, _operator: Address) {
        e.current_contract_address().require_auth();
        upgradeable::upgrade(e, &new_wasm_hash);
    }
}

#[cfg(test)]
mod test;
