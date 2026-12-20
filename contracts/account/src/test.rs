#![cfg(test)]
extern crate std;

use crate::{BellwetherAccount, BellwetherAccountClient, Error, Signature, ML_DSA_CONTEXT};
use ed25519_dalek::Signer;
use ml_dsa::{Keypair, MlDsa65, SigningKey};
use soroban_sdk::{
    auth::{Context, ContractContext},
    symbol_short,
    testutils::{Address as _, Ledger},
    token::StellarAssetClient,
    vec,
    xdr::ToXdr,
    Address, BytesN, Env, IntoVal, Symbol, Val, Vec,
};

struct Keys {
    pq: SigningKey<MlDsa65>,
    hot: ed25519_dalek::SigningKey,
}

fn keys(seed: u8) -> Keys {
    Keys {
        pq: SigningKey::<MlDsa65>::from_seed(&[seed; 32].into()),
        hot: ed25519_dalek::SigningKey::from_bytes(&[seed.wrapping_add(100); 32]),
    }
}

fn pq_pub(env: &Env, k: &Keys) -> BytesN<1952> {
    BytesN::from_array(env, &k.pq.verifying_key().encode().into())
}

fn hot_pub(env: &Env, k: &Keys) -> BytesN<32> {
    BytesN::from_array(env, &k.hot.verifying_key().to_bytes())
}

fn pq_sign(env: &Env, k: &Keys, payload: &BytesN<32>) -> Signature {
    let sig =
        k.pq.expanded_key()
            .sign_deterministic(&payload.to_array(), ML_DSA_CONTEXT)
            .unwrap()
            .encode();
    Signature::Pq(BytesN::from_array(env, &sig.into()))
}

/// The new owner key signs the account's address (XDR) to prove it is held before rotation.
fn rotation_proof(env: &Env, account: &Address, k: &Keys) -> BytesN<3309> {
    let msg: std::vec::Vec<u8> = account.clone().to_xdr(env).iter().collect();
    let sig =
        k.pq.expanded_key()
            .sign_deterministic(&msg, ML_DSA_CONTEXT)
            .unwrap()
            .encode();
    BytesN::from_array(env, &sig.into())
}

fn hot_sign(env: &Env, k: &Keys, payload: &BytesN<32>) -> Signature {
    Signature::Hot(BytesN::from_array(
        env,
        &k.hot.sign(&payload.to_array()).to_bytes(),
    ))
}

struct Setup {
    env: Env,
    account: Address,
    token: Address,
    keys: Keys,
}

fn setup(with_hot: bool) -> Setup {
    let env = Env::default();
    env.ledger().set_timestamp(1_766_000_000);
    let k = keys(7);
    let hot = if with_hot {
        Some(hot_pub(&env, &k))
    } else {
        None
    };
    let account = env.register(BellwetherAccount, (pq_pub(&env, &k), hot));
    let issuer = Address::generate(&env);
    let token = env.register_stellar_asset_contract_v2(issuer).address();
    Setup {
        env,
        account,
        token,
        keys: k,
    }
}

fn payload(env: &Env, b: u8) -> BytesN<32> {
    BytesN::from_array(env, &[b; 32])
}

fn transfer_ctx(env: &Env, token: &Address, from: &Address, amount: i128) -> Context {
    let to = Address::generate(env);
    Context::Contract(ContractContext {
        contract: token.clone(),
        fn_name: symbol_short!("transfer"),
        args: (from.clone(), to, amount).into_val(env),
    })
}

fn call_ctx(env: &Env, contract: &Address, fn_name: &str) -> Context {
    Context::Contract(ContractContext {
        contract: contract.clone(),
        fn_name: Symbol::new(env, fn_name),
        args: Vec::<Val>::new(env),
    })
}

/// `Err(Some(e))` = the account returned contract error `e`; `Err(None)` = the host trapped
/// (for example a failed signature verification).
fn check(
    s: &Setup,
    p: &BytesN<32>,
    sig: Signature,
    ctxs: Vec<Context>,
) -> Result<(), Option<Error>> {
    s.env
        .try_invoke_contract_check_auth::<Error>(&s.account, p, sig.into_val(&s.env), &ctxs)
        .map_err(|e| e.ok())
}

#[test]
fn constructor_stores_keys() {
    let s = setup(true);
    let c = BellwetherAccountClient::new(&s.env, &s.account);
    assert_eq!(c.pq_key(), pq_pub(&s.env, &s.keys));
    assert_eq!(c.hot_key(), Some(hot_pub(&s.env, &s.keys)));
}

#[test]
fn pq_signature_authorizes_any_call() {
    let s = setup(false);
    let p = payload(&s.env, 1);
    let other = Address::generate(&s.env);
    let ctxs = vec![
        &s.env,
        transfer_ctx(&s.env, &s.token, &s.account, 5_000_000_000),
        call_ctx(&s.env, &other, "swap"),
    ];
    assert_eq!(check(&s, &p, pq_sign(&s.env, &s.keys, &p), ctxs), Ok(()));
}

#[test]
fn pq_signature_over_other_payload_is_rejected() {
    let s = setup(false);
    let sig = pq_sign(&s.env, &s.keys, &payload(&s.env, 1));
    let ctxs = vec![&s.env, call_ctx(&s.env, &s.token, "transfer")];
    assert!(check(&s, &payload(&s.env, 2), sig, ctxs).is_err());
}

#[test]
fn pq_signature_from_other_key_is_rejected() {
    let s = setup(false);
    let p = payload(&s.env, 1);
    let sig = pq_sign(&s.env, &keys(9), &p);
    let ctxs = vec![&s.env, call_ctx(&s.env, &s.token, "transfer")];
    assert!(check(&s, &p, sig, ctxs).is_err());
}

#[test]
fn pq_signature_with_wrong_context_string_is_rejected() {
    let s = setup(false);
    let p = payload(&s.env, 1);
    let raw = s
        .keys
        .pq
        .expanded_key()
        .sign_deterministic(&p.to_array(), b"")
        .unwrap()
        .encode();
    let sig = Signature::Pq(BytesN::from_array(&s.env, &raw.into()));
    let ctxs = vec![&s.env, call_ctx(&s.env, &s.token, "transfer")];
    assert!(check(&s, &p, sig, ctxs).is_err());
}

#[test]
fn hot_key_absent_is_rejected() {
    let s = setup(false);
    let p = payload(&s.env, 1);
    let ctxs = vec![&s.env, transfer_ctx(&s.env, &s.token, &s.account, 1)];
    assert_eq!(
        check(&s, &p, hot_sign(&s.env, &s.keys, &p), ctxs),
        Err(Some(Error::NoHotKey))
    );
}

fn with_limit(s: &Setup, limit: i128) {
    s.env.mock_all_auths();
    BellwetherAccountClient::new(&s.env, &s.account).set_daily_limit(&s.token, &limit);
    s.env.set_auths(&[]);
}

#[test]
fn hot_key_transfer_within_limit_is_allowed_and_counted() {
    let s = setup(true);
    with_limit(&s, 100);
    let p = payload(&s.env, 1);
    let ctxs = vec![&s.env, transfer_ctx(&s.env, &s.token, &s.account, 60)];
    assert_eq!(check(&s, &p, hot_sign(&s.env, &s.keys, &p), ctxs), Ok(()));
    let c = BellwetherAccountClient::new(&s.env, &s.account);
    assert_eq!(c.spent_today(&s.token), 60);
}

#[test]
fn hot_key_transfer_over_daily_limit_is_rejected() {
    let s = setup(true);
    with_limit(&s, 100);
    let p = payload(&s.env, 1);
    let first = vec![&s.env, transfer_ctx(&s.env, &s.token, &s.account, 60)];
    assert_eq!(check(&s, &p, hot_sign(&s.env, &s.keys, &p), first), Ok(()));
    let p2 = payload(&s.env, 2);
    let second = vec![&s.env, transfer_ctx(&s.env, &s.token, &s.account, 41)];
    assert_eq!(
        check(&s, &p2, hot_sign(&s.env, &s.keys, &p2), second),
        Err(Some(Error::DailyLimitExceeded))
    );
}

#[test]
fn hot_key_limit_counts_every_transfer_in_one_auth() {
    let s = setup(true);
    with_limit(&s, 100);
    let p = payload(&s.env, 1);
    let ctxs = vec![
        &s.env,
        transfer_ctx(&s.env, &s.token, &s.account, 60),
        transfer_ctx(&s.env, &s.token, &s.account, 60),
    ];
    assert_eq!(
        check(&s, &p, hot_sign(&s.env, &s.keys, &p), ctxs),
        Err(Some(Error::DailyLimitExceeded))
    );
}

#[test]
fn hot_key_limit_resets_next_utc_day() {
    let s = setup(true);
    with_limit(&s, 100);
    let p = payload(&s.env, 1);
    let ctxs = vec![&s.env, transfer_ctx(&s.env, &s.token, &s.account, 100)];
    assert_eq!(check(&s, &p, hot_sign(&s.env, &s.keys, &p), ctxs), Ok(()));
    s.env.ledger().with_mut(|l| l.timestamp += 86_400);
    let p2 = payload(&s.env, 2);
    let ctxs2 = vec![&s.env, transfer_ctx(&s.env, &s.token, &s.account, 100)];
    assert_eq!(
        check(&s, &p2, hot_sign(&s.env, &s.keys, &p2), ctxs2),
        Ok(())
    );
}

#[test]
fn hot_key_cannot_spend_token_without_limit() {
    let s = setup(true);
    let p = payload(&s.env, 1);
    let ctxs = vec![&s.env, transfer_ctx(&s.env, &s.token, &s.account, 1)];
    assert_eq!(
        check(&s, &p, hot_sign(&s.env, &s.keys, &p), ctxs),
        Err(Some(Error::HotKeyNotAllowed))
    );
}

#[test]
fn hot_key_cannot_call_other_functions() {
    let s = setup(true);
    with_limit(&s, 100);
    let p = payload(&s.env, 1);
    for f in ["approve", "burn", "swap"] {
        let ctxs = vec![&s.env, call_ctx(&s.env, &s.token, f)];
        assert_eq!(
            check(&s, &p, hot_sign(&s.env, &s.keys, &p), ctxs),
            Err(Some(Error::HotKeyNotAllowed))
        );
    }
}

#[test]
fn hot_key_cannot_administer_the_account() {
    let s = setup(true);
    let p = payload(&s.env, 1);
    for f in ["set_hot_key", "set_daily_limit", "rotate_pq_key"] {
        let ctxs = vec![&s.env, call_ctx(&s.env, &s.account, f)];
        assert_eq!(
            check(&s, &p, hot_sign(&s.env, &s.keys, &p), ctxs),
            Err(Some(Error::HotKeyNotAllowed))
        );
    }
}

#[test]
fn hot_key_rejects_transfer_from_someone_else() {
    let s = setup(true);
    with_limit(&s, 100);
    let p = payload(&s.env, 1);
    let stranger = Address::generate(&s.env);
    let ctxs = vec![&s.env, transfer_ctx(&s.env, &s.token, &stranger, 1)];
    assert_eq!(
        check(&s, &p, hot_sign(&s.env, &s.keys, &p), ctxs),
        Err(Some(Error::HotKeyNotAllowed))
    );
}

#[test]
fn hot_key_rejects_non_positive_amount() {
    let s = setup(true);
    with_limit(&s, 100);
    let p = payload(&s.env, 1);
    let ctxs = vec![&s.env, transfer_ctx(&s.env, &s.token, &s.account, -5)];
    assert_eq!(
        check(&s, &p, hot_sign(&s.env, &s.keys, &p), ctxs),
        Err(Some(Error::HotKeyNotAllowed))
    );
}

#[test]
fn hot_key_bad_signature_is_rejected() {
    let s = setup(true);
    with_limit(&s, 100);
    let p = payload(&s.env, 1);
    let sig = hot_sign(&s.env, &keys(9), &p);
    let ctxs = vec![&s.env, transfer_ctx(&s.env, &s.token, &s.account, 1)];
    assert!(check(&s, &p, sig, ctxs).is_err());
}

#[test]
fn rotation_replaces_the_pq_key() {
    let s = setup(false);
    let new = keys(11);
    s.env.mock_all_auths();
    let c = BellwetherAccountClient::new(&s.env, &s.account);
    c.rotate_pq_key(
        &pq_pub(&s.env, &new),
        &rotation_proof(&s.env, &s.account, &new),
    );
    s.env.set_auths(&[]);
    let p = payload(&s.env, 3);
    let ctxs = vec![&s.env, call_ctx(&s.env, &s.token, "transfer")];
    assert!(check(&s, &p, pq_sign(&s.env, &s.keys, &p), ctxs.clone()).is_err());
    assert_eq!(check(&s, &p, pq_sign(&s.env, &new, &p), ctxs), Ok(()));
}

#[test]
fn admin_functions_require_the_account_itself() {
    let s = setup(true);
    let c = BellwetherAccountClient::new(&s.env, &s.account);
    assert!(c.try_set_hot_key(&None).is_err());
    assert!(c.try_set_daily_limit(&s.token, &1).is_err());
    let k3 = keys(3);
    assert!(c
        .try_rotate_pq_key(
            &pq_pub(&s.env, &k3),
            &rotation_proof(&s.env, &s.account, &k3)
        )
        .is_err());
}

#[test]
fn negative_limit_is_rejected() {
    let s = setup(true);
    s.env.mock_all_auths();
    let c = BellwetherAccountClient::new(&s.env, &s.account);
    assert_eq!(
        c.try_set_daily_limit(&s.token, &-1),
        Err(Ok(Error::InvalidLimit))
    );
}

#[test]
fn real_token_transfer_end_to_end_with_mocked_auth() {
    // The SAC routes `transfer` auth to the account; this checks the wiring with a real token.
    let s = setup(true);
    s.env.mock_all_auths();
    StellarAssetClient::new(&s.env, &s.token).mint(&s.account, &1_000);
    let to = Address::generate(&s.env);
    soroban_sdk::token::TokenClient::new(&s.env, &s.token).transfer(&s.account, &to, &400);
    assert_eq!(
        soroban_sdk::token::TokenClient::new(&s.env, &s.token).balance(&to),
        400
    );
}

/// Cross-implementation vector: js/test/vector.test.js asserts the same two hashes for
/// @noble/post-quantum, so a browser-made signature is byte-identical to this one, which
/// the Soroban host accepts below.
#[test]
fn noble_js_vector_matches_and_verifies() {
    let env = Env::default();
    let k = keys(7);
    let pk = k.pq.verifying_key().encode();
    let sig =
        k.pq.expanded_key()
            .sign_deterministic(&[1u8; 32], ML_DSA_CONTEXT)
            .unwrap()
            .encode();
    let sha = |b: &[u8]| -> std::string::String {
        let h: [u8; 32] = env
            .crypto()
            .sha256(&soroban_sdk::Bytes::from_slice(&env, b))
            .to_array();
        h.iter().map(|x| std::format!("{x:02x}")).collect()
    };
    assert_eq!(
        sha(&pk),
        "d3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa"
    );
    assert_eq!(
        sha(&sig),
        "34f68b775cb8e8404c2daa649bcc8e216fd6f381612155acbe1d73a1a6a3f74c"
    );
    env.crypto().ml_dsa_65_verify(
        &BytesN::from_array(&env, &pk.into()),
        &soroban_sdk::Bytes::from_slice(&env, &[1u8; 32]),
        &BytesN::from_array(&env, &sig.into()),
        &soroban_sdk::Bytes::from_slice(&env, ML_DSA_CONTEXT),
    );
}

#[test]
fn rotation_requires_proof_from_the_new_key() {
    let s = setup(false);
    let (new, other) = (keys(11), keys(12));
    s.env.mock_all_auths();
    let c = BellwetherAccountClient::new(&s.env, &s.account);
    // Proof made by a different key: a typo in the new key would otherwise lock the account.
    assert!(c
        .try_rotate_pq_key(
            &pq_pub(&s.env, &new),
            &rotation_proof(&s.env, &s.account, &other)
        )
        .is_err());
    // Proof made for another account cannot be reused here.
    let elsewhere = Address::generate(&s.env);
    assert!(c
        .try_rotate_pq_key(
            &pq_pub(&s.env, &new),
            &rotation_proof(&s.env, &elsewhere, &new)
        )
        .is_err());
    assert_eq!(c.pq_key(), pq_pub(&s.env, &s.keys));
}

#[test]
fn hot_key_rejects_malformed_or_foreign_contexts() {
    let s = setup(true);
    with_limit(&s, 100);
    let p = payload(&s.env, 1);
    let to = Address::generate(&s.env);
    let bad = [
        // transfer called on the account contract itself
        Context::Contract(ContractContext {
            contract: s.account.clone(),
            fn_name: symbol_short!("transfer"),
            args: (s.account.clone(), to.clone(), 5_i128).into_val(&s.env),
        }),
        // wrong argument count
        Context::Contract(ContractContext {
            contract: s.token.clone(),
            fn_name: symbol_short!("transfer"),
            args: (s.account.clone(), to.clone()).into_val(&s.env),
        }),
        // amount that is not an i128
        Context::Contract(ContractContext {
            contract: s.token.clone(),
            fn_name: symbol_short!("transfer"),
            args: (s.account.clone(), to.clone(), 5_u32).into_val(&s.env),
        }),
        // deploying a contract
        Context::CreateContractHostFn(soroban_sdk::auth::CreateContractHostFnContext {
            executable: soroban_sdk::auth::ContractExecutable::Wasm(BytesN::from_array(
                &s.env, &[0; 32],
            )),
            salt: BytesN::from_array(&s.env, &[1; 32]),
        }),
    ];
    for ctx in bad {
        assert_eq!(
            check(&s, &p, hot_sign(&s.env, &s.keys, &p), vec![&s.env, ctx]),
            Err(Some(Error::HotKeyNotAllowed))
        );
    }
}

#[test]
fn hot_spend_keeps_the_limit_entry_alive() {
    let s = setup(true);
    with_limit(&s, 1_000);
    let key = crate::DataKey::Limit(s.token.clone());
    s.env.ledger().with_mut(|l| l.sequence_number += 110_000);
    let p = payload(&s.env, 1);
    let ctxs = vec![&s.env, transfer_ctx(&s.env, &s.token, &s.account, 1)];
    assert_eq!(check(&s, &p, hot_sign(&s.env, &s.keys, &p), ctxs), Ok(()));
    let ttl = s.env.as_contract(&s.account, || {
        soroban_sdk::testutils::storage::Persistent::get_ttl(&s.env.storage().persistent(), &key)
    });
    assert!(ttl >= 120_000, "limit TTL {ttl} was not extended");
}
