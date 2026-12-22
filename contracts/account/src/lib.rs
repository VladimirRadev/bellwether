//! Bellwether: a post-quantum smart account for Stellar.
//!
//! The account is a Soroban custom account. Every `require_auth` on its address is decided by
//! `__check_auth`, which accepts two kinds of signature over the Soroban authorization payload:
//!
//! * `Pq`: an ML-DSA-65 (NIST FIPS 204) signature by the owner key, verified on-chain with the
//!   Protocol 30 host function (CAP-87). It authorizes anything, including administration.
//! * `Hot`: an Ed25519 signature by an optional convenience key. It may only authorize `transfer`
//!   calls from this account on tokens the owner gave a daily limit, up to that limit per UTC day.
//!
//! So a quantum attacker who breaks Ed25519 can take at most the daily limit per token per UTC day
//! (twice that around 00:00 UTC) until the owner removes the hot key, and nothing when none is set.
#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::Hash,
    symbol_short,
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, TryFromVal, Vec,
};

/// FIPS 204 context string the owner key signs with: separates Bellwether signatures from any
/// other use of the same ML-DSA key.
pub const ML_DSA_CONTEXT: &[u8] = b"bellwether/v1";

const DAY_SECONDS: u64 = 86_400;
// Rent is paid per ledger kept alive, so bump modestly: when fewer than ~1 day of ledgers
// remain, extend to ~7 days (5 s ledgers). Any authorization or admin call bumps.
const TTL_THRESHOLD: u32 = 17_280;
const TTL_EXTEND_TO: u32 = 120_960;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    NoHotKey = 1,
    HotKeyNotAllowed = 2,
    DailyLimitExceeded = 3,
    InvalidLimit = 4,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Signature {
    Pq(BytesN<3309>),
    Hot(BytesN<64>),
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    PqKey,
    HotKey,
    Limit(Address),
    Spent(Address),
}

#[contracttype]
#[derive(Clone)]
struct Spent {
    day: u64,
    amount: i128,
}

#[contractevent]
pub struct PqKeyRotated {}

#[contractevent]
pub struct HotKeySet {
    pub enabled: bool,
}

#[contractevent]
pub struct DailyLimitSet {
    #[topic]
    pub token: Address,
    pub limit: i128,
}

#[contractevent]
pub struct HotSpend {
    #[topic]
    pub token: Address,
    pub amount: i128,
    pub spent_today: i128,
}

#[contract]
pub struct BellwetherAccount;

#[contractimpl]
impl BellwetherAccount {
    pub fn __constructor(env: Env, pq_key: BytesN<1952>, hot_key: Option<BytesN<32>>) {
        env.storage().instance().set(&DataKey::PqKey, &pq_key);
        if let Some(k) = hot_key {
            env.storage().instance().set(&DataKey::HotKey, &k);
        }
    }

    /// Replace the ML-DSA-65 owner key. Needs the current owner key (the hot key is refused) and
    /// `proof`: the new key's signature over this account's address (XDR), so a wrong key cannot
    /// be installed and lock the account.
    pub fn rotate_pq_key(env: Env, new_key: BytesN<1952>, proof: BytesN<3309>) {
        let me = env.current_contract_address();
        me.require_auth();
        env.crypto().ml_dsa_65_verify(
            &new_key,
            &me.to_xdr(&env),
            &proof,
            &Bytes::from_slice(&env, ML_DSA_CONTEXT),
        );
        env.storage().instance().set(&DataKey::PqKey, &new_key);
        PqKeyRotated {}.publish(&env);
    }

    /// Set or remove (`None`) the Ed25519 hot key.
    pub fn set_hot_key(env: Env, key: Option<BytesN<32>>) {
        env.current_contract_address().require_auth();
        match &key {
            Some(k) => env.storage().instance().set(&DataKey::HotKey, k),
            None => env.storage().instance().remove(&DataKey::HotKey),
        }
        HotKeySet {
            enabled: key.is_some(),
        }
        .publish(&env);
    }

    /// Daily amount of `token` (in its smallest unit) the hot key may transfer. 0 = none.
    pub fn set_daily_limit(env: Env, token: Address, limit: i128) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        if limit < 0 {
            return Err(Error::InvalidLimit);
        }
        let key = DataKey::Limit(token.clone());
        if limit == 0 {
            env.storage().persistent().remove(&key);
        } else {
            env.storage().persistent().set(&key, &limit);
            env.storage()
                .persistent()
                .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
        }
        DailyLimitSet { token, limit }.publish(&env);
        Ok(())
    }

    pub fn pq_key(env: Env) -> BytesN<1952> {
        env.storage().instance().get(&DataKey::PqKey).unwrap()
    }

    pub fn hot_key(env: Env) -> Option<BytesN<32>> {
        env.storage().instance().get(&DataKey::HotKey)
    }

    pub fn daily_limit(env: Env, token: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Limit(token))
            .unwrap_or(0)
    }

    pub fn spent_today(env: Env, token: Address) -> i128 {
        let today = env.ledger().timestamp() / DAY_SECONDS;
        match env
            .storage()
            .persistent()
            .get::<_, Spent>(&DataKey::Spent(token))
        {
            Some(s) if s.day == today => s.amount,
            _ => 0,
        }
    }
}

#[contractimpl]
impl CustomAccountInterface for BellwetherAccount {
    type Signature = Signature;
    type Error = Error;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: Signature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        let payload: Bytes = signature_payload.into();
        match signature {
            Signature::Pq(sig) => {
                let key: BytesN<1952> = env.storage().instance().get(&DataKey::PqKey).unwrap();
                // Traps (rejects the whole transaction) when the signature is not valid.
                env.crypto().ml_dsa_65_verify(
                    &key,
                    &payload,
                    &sig,
                    &Bytes::from_slice(&env, ML_DSA_CONTEXT),
                );
                Ok(())
            }
            Signature::Hot(sig) => {
                let key: BytesN<32> = env
                    .storage()
                    .instance()
                    .get(&DataKey::HotKey)
                    .ok_or(Error::NoHotKey)?;
                env.crypto().ed25519_verify(&key, &payload, &sig);
                for ctx in auth_contexts.iter() {
                    hot_spend(&env, &ctx)?;
                }
                Ok(())
            }
        }
    }
}

/// Accept one context for the hot key, or refuse it. Only `token.transfer(self, _, amount)` with
/// `0 < amount` and the day's running total within the token's limit is accepted.
fn hot_spend(env: &Env, ctx: &Context) -> Result<(), Error> {
    let c = match ctx {
        Context::Contract(c) => c,
        _ => return Err(Error::HotKeyNotAllowed),
    };
    let me = env.current_contract_address();
    if c.fn_name != symbol_short!("transfer") || c.contract == me || c.args.len() != 3 {
        return Err(Error::HotKeyNotAllowed);
    }
    let from = Address::try_from_val(env, &c.args.get_unchecked(0))
        .map_err(|_| Error::HotKeyNotAllowed)?;
    let amount =
        i128::try_from_val(env, &c.args.get_unchecked(2)).map_err(|_| Error::HotKeyNotAllowed)?;
    if from != me || amount <= 0 {
        return Err(Error::HotKeyNotAllowed);
    }
    let limit_key = DataKey::Limit(c.contract.clone());
    let limit: i128 = env
        .storage()
        .persistent()
        .get(&limit_key)
        .ok_or(Error::HotKeyNotAllowed)?;
    env.storage()
        .persistent()
        .extend_ttl(&limit_key, TTL_THRESHOLD, TTL_EXTEND_TO);
    let today = env.ledger().timestamp() / DAY_SECONDS;
    let key = DataKey::Spent(c.contract.clone());
    let before = match env.storage().persistent().get::<_, Spent>(&key) {
        Some(s) if s.day == today => s.amount,
        _ => 0,
    };
    let total = before
        .checked_add(amount)
        .ok_or(Error::DailyLimitExceeded)?;
    if total > limit {
        return Err(Error::DailyLimitExceeded);
    }
    env.storage().persistent().set(
        &key,
        &Spent {
            day: today,
            amount: total,
        },
    );
    env.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
    HotSpend {
        token: c.contract.clone(),
        amount,
        spent_today: total,
    }
    .publish(env);
    Ok(())
}

mod test;
