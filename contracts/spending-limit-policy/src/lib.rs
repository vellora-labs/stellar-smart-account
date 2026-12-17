//! # Spending limit policy
//!
//! A shared policy contract that caps how much a smart account can transfer of
//! one token within a rolling window of ledgers (one day = 17,280 ledgers at
//! 5 seconds per ledger). It is deployed once per network; each smart account
//! installs it on one of its context rules with its own limit and period, and
//! the policy keeps the spending history per `(smart account, context rule)`.
//!
//! All logic is OpenZeppelin's `stellar_accounts::policies::spending_limit`
//! module (shipped in `stellar-accounts` 0.8.0); this crate only exposes it as
//! a contract, exactly like the `multisig-smart-account/spending-limit-policy`
//! example in OpenZeppelin's `stellar-contracts` repository.
//!
//! Behaviour inherited from the OpenZeppelin module:
//!
//! * it can only be installed on a `CallContract(token)` rule, so every amount
//!   it tracks is denominated in that one token;
//! * on that rule it allows `transfer` calls only (any other function on the
//!   token, such as `approve` or `burn`, is rejected with `NotAllowed`);
//! * a transfer that would take the total spent in the window above the limit
//!   is rejected with `SpendingLimitExceeded` (error code 3221).
#![no_std]

use soroban_sdk::{auth::Context, contract, contractimpl, Address, Env, Vec};
use stellar_accounts::{
    policies::{spending_limit, Policy},
    smart_account::{ContextRule, Signer},
};

#[contract]
pub struct SpendingLimitPolicyContract;

#[contractimpl]
impl Policy for SpendingLimitPolicyContract {
    type AccountParams = spending_limit::SpendingLimitAccountParams;

    /// Called by the smart account from `__check_auth`. Rejects the transfer if
    /// it exceeds the remaining allowance, otherwise records it.
    fn enforce(
        e: &Env,
        context: Context,
        authenticated_signers: Vec<Signer>,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        spending_limit::enforce(
            e,
            &context,
            &authenticated_signers,
            &context_rule,
            &smart_account,
        )
    }

    /// Called by the smart account when the policy is attached to a rule.
    fn install(
        e: &Env,
        install_params: Self::AccountParams,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        spending_limit::install(e, &install_params, &context_rule, &smart_account)
    }

    /// Called by the smart account when the policy or the rule is removed.
    fn uninstall(e: &Env, context_rule: ContextRule, smart_account: Address) {
        spending_limit::uninstall(e, &context_rule, &smart_account)
    }
}

#[contractimpl]
impl SpendingLimitPolicyContract {
    /// Returns the limit, the period and the spending history of a rule.
    pub fn get_spending_limit_data(
        e: Env,
        context_rule_id: u32,
        smart_account: Address,
    ) -> spending_limit::SpendingLimitData {
        spending_limit::get_spending_limit_data(&e, context_rule_id, &smart_account)
    }

    /// Changes the limit of a rule. Requires the smart account's authorization,
    /// which in the account defined in this repository means its admin rule.
    pub fn set_spending_limit(
        e: Env,
        spending_limit: i128,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        spending_limit::set_spending_limit(&e, spending_limit, &context_rule, &smart_account)
    }
}
