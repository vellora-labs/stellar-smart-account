//! End-to-end authorization tests.
//!
//! Every test signs a real Soroban authorization entry with Ed25519 keys, the
//! same way the TypeScript demo does on testnet, and lets the host run the
//! account's `__check_auth`, the shared Ed25519 verifier and the shared
//! spending-limit policy while moving a Stellar Asset Contract (SAC) token.
//! Nothing in the smart account path is mocked.
extern crate std;

use core::cell::Cell;

use ed25519_dalek::{Signer as _, SigningKey};
use ed25519_verifier::Ed25519VerifierContract;
use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger},
    token::{StellarAssetClient, TokenClient},
    vec,
    xdr::{
        Hash as XdrHash, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs,
        Limits, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, VecM, WriteXdr,
    },
    Address, Bytes, Env, IntoVal, Map, TryFromVal, Val,
};
use spending_limit_policy::SpendingLimitPolicyContract;
use stellar_accounts::smart_account::{AuthDigestPreimage, AuthPayload, Signer};

use crate::{SmartAccountContract, SmartAccountContractClient, ADMIN_RULE_ID, SPEND_RULE_ID};

const OWNER_SECRET: [u8; 32] = [1; 32];
const RECOVERY_SECRET: [u8; 32] = [2; 32];
const ATTACKER_SECRET: [u8; 32] = [3; 32];

/// 1 unit = 10^7 base units, like XLM and every classic Stellar asset.
const UNIT: i128 = 10_000_000;
const DAILY_LIMIT: i128 = 100 * UNIT;
const DAY_IN_LEDGERS: u32 = 17_280;
const INITIAL_BALANCE: i128 = 1_000 * UNIT;
const SIGNATURE_TTL_LEDGERS: u32 = 100;

struct Setup {
    e: Env,
    token: Address,
    account: Address,
    verifier: Address,
    recipient: Address,
    owner: SigningKey,
    recovery: SigningKey,
    attacker: SigningKey,
    next_nonce: Cell<i64>,
}

fn to_scval<T: IntoVal<Env, Val>>(e: &Env, value: T) -> ScVal {
    ScVal::try_from_val(e, &value.into_val(e)).unwrap()
}

fn setup() -> Setup {
    let e = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    // Long enough TTLs that moving the ledger forward by a day does not archive
    // the contracts under test.
    e.ledger().with_mut(|li| {
        li.sequence_number = 1_000;
        li.min_persistent_entry_ttl = 1_000_000;
        li.min_temp_entry_ttl = 1_000_000;
        li.max_entry_ttl = 2_000_000;
    });

    // Shared contracts: deployed once per network in production.
    let verifier = e.register(Ed25519VerifierContract, ());
    let policy = e.register(SpendingLimitPolicyContract, ());
    let token = e
        .register_stellar_asset_contract_v2(Address::generate(&e))
        .address();

    let owner = SigningKey::from_bytes(&OWNER_SECRET);
    let recovery = SigningKey::from_bytes(&RECOVERY_SECRET);
    let attacker = SigningKey::from_bytes(&ATTACKER_SECRET);
    let owner_signer = external_signer(&e, &verifier, &owner);
    let admin_signers = vec![
        &e,
        owner_signer.clone(),
        external_signer(&e, &verifier, &recovery),
    ];

    // Per-user contract: one deployment per user.
    let account = e.register(
        SmartAccountContract,
        (
            owner_signer,
            admin_signers,
            token.clone(),
            policy,
            DAILY_LIMIT,
            DAY_IN_LEDGERS,
        ),
    );

    // Deliver funds to the smart account (in production, the asset bought with
    // the user's PIX payment). Only the issuer's `mint` is mocked; `set_auths`
    // below switches the host back to enforcing every signature.
    e.mock_all_auths();
    StellarAssetClient::new(&e, &token).mint(&account, &INITIAL_BALANCE);

    let recipient = Address::generate(&e);
    Setup {
        e,
        token,
        account,
        verifier,
        recipient,
        owner,
        recovery,
        attacker,
        next_nonce: Cell::new(1),
    }
}

fn external_signer(e: &Env, verifier: &Address, key: &SigningKey) -> Signer {
    Signer::External(
        verifier.clone(),
        Bytes::from_array(e, key.verifying_key().as_bytes()),
    )
}

impl Setup {
    fn signer(&self, key: &SigningKey) -> Signer {
        external_signer(&self.e, &self.verifier, key)
    }

    fn balance(&self, address: &Address) -> i128 {
        TokenClient::new(&self.e, &self.token).balance(address)
    }

    /// Builds and signs the authorization entry for
    /// `token.transfer(account, recipient, amount)`, as a wallet does after
    /// simulating the transaction:
    ///
    /// 1. `signature_payload = sha256(HashIdPreimage::SorobanAuthorization)`;
    /// 2. `digest = sha256(AuthDigestPreimage { account, signature_payload,
    ///    context_rule_ids }.to_xdr())`;
    /// 3. each key in `signatures` signs `digest` and is presented as the
    ///    paired `Signer` (pairing a signer with another key forges it).
    fn transfer_auth_entry(
        &self,
        amount: i128,
        rule_id: u32,
        signatures: &[(Signer, &SigningKey)],
    ) -> SorobanAuthorizationEntry {
        let e = &self.e;
        let nonce = self.next_nonce.get();
        self.next_nonce.set(nonce + 1);
        let expiration = e.ledger().sequence() + SIGNATURE_TTL_LEDGERS;

        let invocation = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: (&self.token).into(),
                function_name: "transfer".try_into().unwrap(),
                args: std::vec![
                    to_scval(e, self.account.clone()),
                    to_scval(e, self.recipient.clone()),
                    to_scval(e, amount),
                ]
                .try_into()
                .unwrap(),
            }),
            sub_invocations: VecM::default(),
        };

        let host_preimage =
            HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
                network_id: XdrHash(e.ledger().get().network_id),
                nonce,
                signature_expiration_ledger: expiration,
                invocation: invocation.clone(),
            });
        let signature_payload = e
            .crypto()
            .sha256(&Bytes::from_slice(
                e,
                &host_preimage.to_xdr(Limits::none()).unwrap(),
            ))
            .to_bytes();
        let digest = AuthDigestPreimage {
            account: self.account.clone(),
            signature_payload,
            context_rule_ids: vec![e, rule_id],
        }
        .digest(e);

        let mut signers = Map::new(e);
        for (signer, key) in signatures {
            let signature = key.sign(&digest.to_array()).to_bytes();
            signers.set(signer.clone(), Bytes::from_array(e, &signature));
        }
        let payload = AuthPayload {
            signers,
            context_rule_ids: vec![e, rule_id],
        };

        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: (&self.account).into(),
                nonce,
                signature_expiration_ledger: expiration,
                signature: to_scval(e, payload),
            }),
            root_invocation: invocation,
        }
    }

    /// Signs and executes `token.transfer(account, recipient, amount)`.
    /// Panics (with the host's error) if authorization fails.
    fn transfer(&self, amount: i128, rule_id: u32, signatures: &[(Signer, &SigningKey)]) {
        let entry = self.transfer_auth_entry(amount, rule_id, signatures);
        self.e.set_auths(&[entry]);
        TokenClient::new(&self.e, &self.token).transfer(&self.account, &self.recipient, &amount);
    }

    fn owner_transfer(&self, amount: i128) {
        self.transfer(
            amount,
            SPEND_RULE_ID,
            &[(self.signer(&self.owner), &self.owner)],
        );
    }
}

#[test]
fn constructor_installs_spend_and_admin_rules() {
    let s = setup();
    let client = SmartAccountContractClient::new(&s.e, &s.account);
    assert_eq!(client.get_context_rules_count(), 2);

    let spend = client.get_context_rule(&SPEND_RULE_ID);
    assert_eq!(spend.signers, vec![&s.e, s.signer(&s.owner)]);
    assert_eq!(spend.policies.len(), 1);

    let admin = client.get_context_rule(&ADMIN_RULE_ID);
    assert_eq!(
        admin.signers,
        vec![&s.e, s.signer(&s.owner), s.signer(&s.recovery)]
    );
    assert!(admin.policies.is_empty());
}

#[test]
fn owner_signature_authorizes_sac_transfer() {
    let s = setup();
    s.owner_transfer(40 * UNIT);

    assert_eq!(s.balance(&s.account), INITIAL_BALANCE - 40 * UNIT);
    assert_eq!(s.balance(&s.recipient), 40 * UNIT);
}

#[test]
fn transfers_up_to_the_daily_limit_succeed() {
    let s = setup();
    s.owner_transfer(60 * UNIT);
    s.owner_transfer(40 * UNIT);

    assert_eq!(s.balance(&s.recipient), DAILY_LIMIT);
}

#[test]
#[should_panic(expected = "failed ED25519 verification")]
fn signature_from_another_key_is_rejected() {
    let s = setup();
    // Presents the owner's signer, but the signature comes from another key:
    // the verifier's ed25519_verify traps and `__check_auth` fails.
    s.transfer(
        10 * UNIT,
        SPEND_RULE_ID,
        &[(s.signer(&s.owner), &s.attacker)],
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #3016)")]
fn signer_not_in_the_rule_is_rejected() {
    let s = setup();
    // A valid signature, but from a key the account does not know.
    s.transfer(
        10 * UNIT,
        SPEND_RULE_ID,
        &[(s.signer(&s.attacker), &s.attacker)],
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #3221)")]
fn transfer_over_the_daily_limit_is_rejected() {
    let s = setup();
    s.owner_transfer(DAILY_LIMIT + 1);
}

#[test]
#[should_panic(expected = "Error(Contract, #3221)")]
fn cumulative_transfers_over_the_daily_limit_are_rejected() {
    let s = setup();
    s.owner_transfer(60 * UNIT);
    s.owner_transfer(41 * UNIT);
}

#[test]
fn rejected_transfer_moves_no_funds() {
    let s = setup();
    let entry = s.transfer_auth_entry(
        DAILY_LIMIT + 1,
        SPEND_RULE_ID,
        &[(s.signer(&s.owner), &s.owner)],
    );
    s.e.set_auths(&[entry]);
    let result =
        TokenClient::new(&s.e, &s.token).try_transfer(&s.account, &s.recipient, &(DAILY_LIMIT + 1));

    assert!(result.is_err());
    assert_eq!(s.balance(&s.account), INITIAL_BALANCE);
    assert_eq!(s.balance(&s.recipient), 0);
}

#[test]
fn allowance_is_restored_after_one_day() {
    let s = setup();
    s.owner_transfer(DAILY_LIMIT);
    s.e.ledger()
        .with_mut(|li| li.sequence_number += DAY_IN_LEDGERS);
    s.owner_transfer(DAILY_LIMIT);

    assert_eq!(s.balance(&s.recipient), 2 * DAILY_LIMIT);
}

#[test]
#[should_panic(expected = "Error(Contract, #3002)")]
fn owner_alone_cannot_use_the_admin_rule() {
    let s = setup();
    // Choosing the unlimited rule does not help: it needs every admin signer.
    s.transfer(500 * UNIT, ADMIN_RULE_ID, &[(s.signer(&s.owner), &s.owner)]);
}

#[test]
fn owner_and_recovery_keys_can_exceed_the_limit() {
    let s = setup();
    s.transfer(
        500 * UNIT,
        ADMIN_RULE_ID,
        &[
            (s.signer(&s.owner), &s.owner),
            (s.signer(&s.recovery), &s.recovery),
        ],
    );

    assert_eq!(s.balance(&s.recipient), 500 * UNIT);
}
