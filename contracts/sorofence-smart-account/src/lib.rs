#![no_std]
//! # SoroFence Smart Account v2 — Dual-Curve Passkey (`secp256r1`) + AI Session Key (`Ed25519`)
//!
//! CAP-0046-11 Soroban smart-account contract (`CustomAccountInterface::__check_auth`)
//! supporting three cryptographic signers on Stellar Protocol 30:
//!
//! 1. **Owner P-256 key (`AccountSignature::WebAuthn` & `AccountSignature::PasskeyP256`)**
//!    verified natively via Soroban Protocol 30 `env.crypto().secp256r1_verify` (NIST P-256).
//!    WebAuthn checks include authenticatorData length (>= 37 B), UP and UV flags,
//!    owner-configured RP ID hash and exact HTTPS origin, base64url challenge binding, and low-S P-256
//!    signature over `SHA-256(authenticatorData || SHA-256(clientDataJSON))`.
//! 2. **Owner Ed25519 Key (`AccountSignature::Ed25519`)** verified via `env.crypto().ed25519_verify`.
//! 3. **Scoped AI-Agent Session Keys (`AccountSignature::Ed25519`)** restricted strictly to
//!    `Context::Contract(allowed_token, "transfer", [self, allowlisted_merchant, amount <= per_tx])`
//!    with batch-split protection (`checked_add` vs `daily_limit`) and self-call ban.
//!
//! Together with [`OrbitGuardPolicy`], this creates a 3-tier dual-curve autonomous agent
//! architecture. Owners can use a P-256 key, while AI agents
//! execute native `@x402/stellar` SEP-41 transfers via scoped `Ed25519` session keys.

use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype,
    crypto::Hash,
    panic_with_error, Address, Bytes, BytesN, Env, Symbol, TryFromVal, Vec,
};

contractmeta!(key = "binver", val = "2.0.0");
contractmeta!(
    key = "description",
    val = "SoroFence Smart Account v2: dual-curve CAP-0046-11 __check_auth with native secp256r1 WebAuthn Passkey owner + scoped Ed25519 AI session keys for @x402/stellar"
);

pub const MAX_MERCHANTS: u32 = 32;
pub const MAX_AUTH_CONTEXTS: u32 = 16;
pub const MAX_CLIENT_DATA_LEN: u32 = 512;
pub const MAX_AUTH_DATA_LEN: u32 = 256;
pub const DAY_SECONDS: u64 = 86_400;

const DAY_IN_LEDGERS: u32 = 17_280;
const BUMP_THRESHOLD: u32 = 30 * DAY_IN_LEDGERS;
const BUMP_TO: u32 = 120 * DAY_IN_LEDGERS;

const B64URL_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    OwnerKey,
    OwnerPasskey,
    WebAuthnPolicy,
    Paused,
    SessionKey(BytesN<32>),
    SessionDailySpend(BytesN<32>),
    ImmuneRegistry,
}

#[soroban_sdk::contractclient(name = "ImmuneRegistryClient")]
pub trait ImmuneRegistryInterface {
    fn is_blocked(env: Env, target: Address) -> bool;
}

/// WebAuthn (FIDO2 / FaceID / TouchID) P-256 signature bundle for `__check_auth`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebAuthnSignature {
    pub authenticator_data: Bytes,
    pub client_data_json: Bytes,
    pub signature: BytesN<64>,
}

/// Exact relying-party binding, installed by the account owner before WebAuthn use.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebAuthnPolicy {
    pub rp_id_hash: BytesN<32>,
    pub origin: Bytes,
}

/// Dual-curve signature envelope accepted by `__check_auth`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccountSignature {
    /// Standard Ed25519 signature: `(public_key, signature)` for owner OR scoped AI session key.
    Ed25519(BytesN<32>, BytesN<64>),
    /// Native Soroban Protocol 30 `secp256r1` (P-256) owner passkey signature over
    /// `SHA-256(b"SF_PASSKEY_V1" || signature_payload)`.
    PasskeyP256(BytesN<64>),
    /// WebAuthn assertion signature verified natively with `secp256r1_verify`.
    WebAuthn(WebAuthnSignature),
}

/// Scoped spending policy bound to one AI agent Ed25519 session key.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionPolicy {
    pub active: bool,
    pub allowed_token: Address,
    pub allowed_merchants: Vec<Address>,
    pub per_tx_limit: i128,
    pub daily_limit: i128,
    pub expires_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionDailySpend {
    pub day: u64,
    pub spent: i128,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum SmartAccountError {
    NotInitialized = 1,
    AccountPaused = 2,
    UnknownSigner = 3,
    SessionRevoked = 4,
    SessionExpired = 5,
    EmptyAuthContexts = 6,
    TooManyAuthContexts = 7,
    UnauthorizedContext = 8,
    SelfCallForbidden = 9,
    UnauthorizedContract = 10,
    UnauthorizedFunction = 11,
    InvalidTransferArgs = 12,
    MerchantNotAllowed = 13,
    AmountExceedsPerTx = 14,
    AmountExceedsDailyLimit = 15,
    InvalidPolicy = 16,
    TooManyMerchants = 17,
    Overflow = 18,
    PasskeyNotConfigured = 19,
    InvalidPasskey = 20,
    InvalidWebAuthnAssertion = 21,
    WebAuthnChallengeMismatch = 22,
    ImmuneBlocked = 23,
    WebAuthnPolicyNotConfigured = 24,
}

#[contractevent]
pub struct OwnerPasskeyUpdated {
    pub configured: bool,
}

#[contractevent]
pub struct SessionKeyRegistered {
    #[topic]
    pub session_key: BytesN<32>,
    pub allowed_token: Address,
    pub per_tx_limit: i128,
    pub daily_limit: i128,
    pub expires_at: u64,
}

#[contractevent]
pub struct SessionKeyRevoked {
    #[topic]
    pub session_key: BytesN<32>,
}

#[contractevent]
pub struct SmartAccountPausedChanged {
    pub paused: bool,
}

#[contract]
pub struct SoroFenceSmartAccount;

#[contractimpl]
impl SoroFenceSmartAccount {
    /// Initialize the smart account with the human owner's 32-byte Ed25519 public key.
    /// An optional P-256 Passkey can be attached via [`Self::set_owner_passkey`].
    pub fn __constructor(env: Env, owner_key: BytesN<32>) {
        env.storage().instance().set(&DataKey::OwnerKey, &owner_key);
        env.storage().instance().set(&DataKey::Paused, &false);
        bump_instance(&env);
    }

    /// Attach or clear the owner's 65-byte uncompressed SEC1 P-256 (`secp256r1`) Passkey
    /// (`0x04 || X || Y`). Owner-authorized via `__check_auth`.
    pub fn set_owner_passkey(
        env: Env,
        passkey: Option<BytesN<65>>,
    ) -> Result<(), SmartAccountError> {
        require_account_auth(&env);
        match &passkey {
            Some(pk) => {
                let raw = pk.to_array();
                if raw[0] != 0x04 || p256::PublicKey::from_sec1_bytes(&raw).is_err() {
                    return Err(SmartAccountError::InvalidPasskey);
                }
                env.storage().instance().set(&DataKey::OwnerPasskey, pk);
            }
            None => {
                env.storage().instance().remove(&DataKey::OwnerPasskey);
            }
        }
        bump_instance(&env);
        OwnerPasskeyUpdated {
            configured: passkey.is_some(),
        }
        .publish(&env);
        Ok(())
    }

    /// Bind WebAuthn to one HTTPS origin and RP ID hash. UP and UV are mandatory.
    /// While configured, raw PasskeyP256 assertions are disabled. Ed25519 recovery remains available.
    pub fn set_webauthn_policy(env: Env, policy: Option<WebAuthnPolicy>) -> Result<(), SmartAccountError> {
        require_account_auth(&env);
        if let Some(p) = policy {
            if p.origin.len() < 9 || p.origin.len() > 200 {
                return Err(SmartAccountError::InvalidPolicy);
            }
            let mut origin = [0u8; 200];
            let n = p.origin.len() as usize;
            p.origin.copy_into_slice(&mut origin[..n]);
            if !origin[..n].starts_with(b"https://")
                || origin[..n].iter().any(|b| !b.is_ascii_graphic() || matches!(b, b'"' | b'\\')) {
                return Err(SmartAccountError::InvalidPolicy);
            }
            env.storage().instance().set(&DataKey::WebAuthnPolicy, &p);
        } else {
            env.storage().instance().remove(&DataKey::WebAuthnPolicy);
        }
        bump_instance(&env);
        Ok(())
    }

    /// Register or update a scoped AI-agent session key. Owner-authorized via `__check_auth`
    /// (by either Owner Passkey `secp256r1` or Owner `Ed25519`).
    pub fn add_session_key(
        env: Env,
        session_key: BytesN<32>,
        policy: SessionPolicy,
    ) -> Result<(), SmartAccountError> {
        require_account_auth(&env);
        if session_key == load_owner_key(&env) {
            return Err(SmartAccountError::InvalidPolicy);
        }
        validate_session_policy(&env, &policy)?;
        let key = DataKey::SessionKey(session_key.clone());
        // Daily spend is in the current token's base units, keyed by session.
        // Keep that denomination until the UTC day changes, even after revocation.
        let previous: Option<SessionPolicy> = env.storage().persistent().get(&key);
        if previous.is_some_and(|p| p.allowed_token != policy.allowed_token)
            && load_daily_spend(&env, &session_key).spent != 0
        {
            return Err(SmartAccountError::InvalidPolicy);
        }
        env.storage().persistent().set(&key, &policy);
        bump_persistent(&env, &key);
        bump_instance(&env);

        SessionKeyRegistered {
            session_key,
            allowed_token: policy.allowed_token,
            per_tx_limit: policy.per_tx_limit,
            daily_limit: policy.daily_limit,
            expires_at: policy.expires_at,
        }
        .publish(&env);
        Ok(())
    }

    /// Revoke an AI-agent session key immediately. Owner-authorized via `__check_auth`.
    pub fn revoke_session_key(env: Env, session_key: BytesN<32>) -> Result<(), SmartAccountError> {
        require_account_auth(&env);
        let key = DataKey::SessionKey(session_key.clone());
        let mut policy: SessionPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(SmartAccountError::UnknownSigner)?;
        policy.active = false;
        env.storage().persistent().set(&key, &policy);
        bump_persistent(&env, &key);
        bump_instance(&env);

        SessionKeyRevoked { session_key }.publish(&env);
        Ok(())
    }

    /// Global pause switch for session-key transfers (owner can always unpause).
    pub fn set_paused(env: Env, paused: bool) -> Result<(), SmartAccountError> {
        require_account_auth(&env);
        env.storage().instance().set(&DataKey::Paused, &paused);
        bump_instance(&env);
        SmartAccountPausedChanged { paused }.publish(&env);
        Ok(())
    }

    /// Owner selects the registry checked for each session transfer.
    pub fn set_immune_registry(
        env: Env,
        registry: Option<Address>,
    ) -> Result<(), SmartAccountError> {
        require_account_auth(&env);
        match registry {
            Some(addr) => env
                .storage()
                .instance()
                .set(&DataKey::ImmuneRegistry, &addr),
            None => env.storage().instance().remove(&DataKey::ImmuneRegistry),
        }
        bump_instance(&env);
        Ok(())
    }

    /// Upgrade smart-account WASM. Owner-authorized via `__check_auth`.
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) -> Result<(), SmartAccountError> {
        require_account_auth(&env);
        env.deployer()
            .update_current_contract(soroban_sdk::ContractExecutable::Wasm(new_wasm_hash));
        bump_instance(&env);
        Ok(())
    }

    pub fn get_owner_key(env: Env) -> BytesN<32> {
        load_owner_key(&env)
    }

    pub fn get_owner_passkey(env: Env) -> Option<BytesN<65>> {
        env.storage().instance().get(&DataKey::OwnerPasskey)
    }

    pub fn get_webauthn_policy(env: Env) -> Option<WebAuthnPolicy> {
        env.storage().instance().get(&DataKey::WebAuthnPolicy)
    }

    pub fn is_paused(env: Env) -> bool {
        load_paused(&env)
    }

    pub fn get_immune_registry(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::ImmuneRegistry)
    }

    pub fn get_session_policy(env: Env, session_key: BytesN<32>) -> Option<SessionPolicy> {
        env.storage()
            .persistent()
            .get(&DataKey::SessionKey(session_key))
    }

    pub fn get_session_daily_spend(env: Env, session_key: BytesN<32>) -> SessionDailySpend {
        load_daily_spend(&env, &session_key)
    }
}

#[contractimpl]
impl CustomAccountInterface for SoroFenceSmartAccount {
    type Signature = AccountSignature;
    type Error = SmartAccountError;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signatures: AccountSignature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), SmartAccountError> {
        if auth_contexts.is_empty() {
            return Err(SmartAccountError::EmptyAuthContexts);
        }
        if auth_contexts.len() > MAX_AUTH_CONTEXTS {
            return Err(SmartAccountError::TooManyAuthContexts);
        }

        // Dual-curve verification:
        // - PasskeyP256 / WebAuthn: native Soroban Protocol 30 `secp256r1_verify` -> owner authority.
        // - Ed25519: owner key -> full authority; session key -> strict SEP-41 transfer scope.
        let session_key = match signatures {
            AccountSignature::PasskeyP256(sig) => {
                let passkey_pk = load_owner_passkey(&env)?;
                if env.storage().instance().has(&DataKey::WebAuthnPolicy) {
                    return Err(SmartAccountError::InvalidWebAuthnAssertion);
                }
                let payload_arr: [u8; 32] = signature_payload.to_bytes().to_array();
                let mut msg = Bytes::from_slice(&env, b"SF_PASSKEY_V1");
                msg.append(&Bytes::from_slice(&env, &payload_arr));
                let digest = env.crypto().sha256(&msg);
                env.crypto().secp256r1_verify(&passkey_pk, &digest, &sig);
                bump_instance(&env);
                return Ok(());
            }
            AccountSignature::WebAuthn(wa) => {
                let passkey_pk = load_owner_passkey(&env)?;
                verify_webauthn_assertion(&env, &passkey_pk, &signature_payload, &wa)?;
                bump_instance(&env);
                return Ok(());
            }
            AccountSignature::Ed25519(public_key, signature) => {
                let payload_bytes: Bytes = signature_payload.into();
                env.crypto()
                    .ed25519_verify(&public_key, &payload_bytes, &signature);

                let owner_key = load_owner_key(&env);
                if public_key == owner_key {
                    bump_instance(&env);
                    return Ok(());
                }
                public_key
            }
        };

        // Session key path: fail-closed enforcement over every authorization context.
        if load_paused(&env) {
            return Err(SmartAccountError::AccountPaused);
        }
        let session: SessionPolicy = env
            .storage()
            .persistent()
            .get(&DataKey::SessionKey(session_key.clone()))
            .ok_or(SmartAccountError::UnknownSigner)?;
        if !session.active {
            return Err(SmartAccountError::SessionRevoked);
        }
        let now = env.ledger().timestamp();
        if session.expires_at != 0 && now > session.expires_at {
            return Err(SmartAccountError::SessionExpired);
        }

        let self_addr = env.current_contract_address();
        let transfer_sym = Symbol::new(&env, "transfer");
        let mut batch_amount: i128 = 0;

        for context in auth_contexts.iter() {
            match context {
                Context::Contract(ContractContext {
                    contract,
                    fn_name,
                    args,
                }) => {
                    if contract == self_addr {
                        return Err(SmartAccountError::SelfCallForbidden);
                    }
                    if contract != session.allowed_token {
                        return Err(SmartAccountError::UnauthorizedContract);
                    }
                    if fn_name != transfer_sym {
                        return Err(SmartAccountError::UnauthorizedFunction);
                    }
                    if args.len() != 3 {
                        return Err(SmartAccountError::InvalidTransferArgs);
                    }
                    let from_val = args.get(0).ok_or(SmartAccountError::InvalidTransferArgs)?;
                    let to_val = args.get(1).ok_or(SmartAccountError::InvalidTransferArgs)?;
                    let amount_val = args.get(2).ok_or(SmartAccountError::InvalidTransferArgs)?;

                    let from = Address::try_from_val(&env, &from_val)
                        .map_err(|_| SmartAccountError::InvalidTransferArgs)?;
                    let to = Address::try_from_val(&env, &to_val)
                        .map_err(|_| SmartAccountError::InvalidTransferArgs)?;
                    let amount = i128::try_from_val(&env, &amount_val)
                        .map_err(|_| SmartAccountError::InvalidTransferArgs)?;

                    if from != self_addr {
                        return Err(SmartAccountError::InvalidTransferArgs);
                    }
                    if !session.allowed_merchants.contains(&to) {
                        return Err(SmartAccountError::MerchantNotAllowed);
                    }
                    if let Some(reg_addr) = env
                        .storage()
                        .instance()
                        .get::<DataKey, Address>(&DataKey::ImmuneRegistry)
                    {
                        if ImmuneRegistryClient::new(&env, &reg_addr).is_blocked(&to) {
                            return Err(SmartAccountError::ImmuneBlocked);
                        }
                    }
                    if amount <= 0 || amount > session.per_tx_limit {
                        return Err(SmartAccountError::AmountExceedsPerTx);
                    }
                    batch_amount = batch_amount
                        .checked_add(amount)
                        .ok_or(SmartAccountError::Overflow)?;
                }
                _ => return Err(SmartAccountError::UnauthorizedContext),
            }
        }

        // Apply the UTC calendar-day limit to the entire batch.
        let SessionDailySpend {
            day: today,
            spent: spent_today,
        } = load_daily_spend(&env, &session_key);
        let spend_key = DataKey::SessionDailySpend(session_key.clone());
        let projected = spent_today
            .checked_add(batch_amount)
            .ok_or(SmartAccountError::Overflow)?;
        if projected > session.daily_limit {
            return Err(SmartAccountError::AmountExceedsDailyLimit);
        }

        env.storage().persistent().set(
            &spend_key,
            &SessionDailySpend {
                day: today,
                spent: projected,
            },
        );
        bump_persistent(&env, &spend_key);
        bump_persistent(&env, &DataKey::SessionKey(session_key.clone()));
        bump_instance(&env);

        // Exact x402 facilitators inspect every contract event. The token emits
        // the transfer. Read the signer from its authorization and the counter
        // from get_session_daily_spend without emitting a second settlement event.
        Ok(())
    }
}

/// Verify a FIDO2/WebAuthn assertion:
/// 1. `authenticator_data` length in `37..=256`, UP|UV flags and exact RP ID hash.
/// 2. Bounded client-data object with exact type, challenge and configured origin.
/// 3. Native `secp256r1_verify(pk, SHA-256(auth_data || SHA-256(client_data_json)), sig)`.
fn verify_webauthn_assertion(
    env: &Env,
    passkey_pk: &BytesN<65>,
    signature_payload: &Hash<32>,
    wa: &WebAuthnSignature,
) -> Result<(), SmartAccountError> {
    let auth_len = wa.authenticator_data.len();
    let policy: WebAuthnPolicy = env.storage().instance().get(&DataKey::WebAuthnPolicy)
        .ok_or(SmartAccountError::WebAuthnPolicyNotConfigured)?;
    if !(37..=MAX_AUTH_DATA_LEN).contains(&auth_len) {
        return Err(SmartAccountError::InvalidWebAuthnAssertion);
    }
    let flags = wa
        .authenticator_data
        .get(32)
        .ok_or(SmartAccountError::InvalidWebAuthnAssertion)?;
    // Both user presence and verification are required for owner authority.
    if (flags & 0x05) != 0x05 {
        return Err(SmartAccountError::InvalidWebAuthnAssertion);
    }
    if wa.authenticator_data.slice(0..32) != Bytes::from_slice(env, &policy.rp_id_hash.to_array()) {
        return Err(SmartAccountError::InvalidWebAuthnAssertion);
    }

    let cd_len = wa.client_data_json.len();
    if !(43..=MAX_CLIENT_DATA_LEN).contains(&cd_len) {
        return Err(SmartAccountError::InvalidWebAuthnAssertion);
    }

    let expected_challenge = base64url_encode_32(&signature_payload.to_bytes().to_array());
    validate_client_data(&wa.client_data_json, &expected_challenge, &policy.origin)?;

    let client_hash: BytesN<32> = env.crypto().sha256(&wa.client_data_json).to_bytes();
    let mut signed_msg = wa.authenticator_data.clone();
    signed_msg.append(&Bytes::from_slice(env, &client_hash.to_array()));
    let digest = env.crypto().sha256(&signed_msg);

    env.crypto()
        .secp256r1_verify(passkey_pk, &digest, &wa.signature);
    Ok(())
}

/// Encode 32 bytes into 43 unpadded base64url ASCII bytes (RFC 4648 §5).
fn base64url_encode_32(input: &[u8; 32]) -> [u8; 43] {
    let mut out = [0u8; 43];
    for group in 0..10 {
        let i = group * 3;
        let o = group * 4;
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out[o] = B64URL_TABLE[((n >> 18) & 0x3f) as usize];
        out[o + 1] = B64URL_TABLE[((n >> 12) & 0x3f) as usize];
        out[o + 2] = B64URL_TABLE[((n >> 6) & 0x3f) as usize];
        out[o + 3] = B64URL_TABLE[(n & 0x3f) as usize];
    }
    // Remaining 2 bytes -> 3 base64url chars (no '=' padding).
    let rem = ((input[30] as u32) << 16) | ((input[31] as u32) << 8);
    out[40] = B64URL_TABLE[((rem >> 18) & 0x3f) as usize];
    out[41] = B64URL_TABLE[((rem >> 12) & 0x3f) as usize];
    out[42] = B64URL_TABLE[((rem >> 6) & 0x3f) as usize];
    out
}

fn json_space(data: &[u8], pos: &mut usize) {
    for _ in 0..MAX_CLIENT_DATA_LEN {
        if !data.get(*pos).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) { break; }
        *pos += 1;
    }
}

fn json_string<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    json_space(data, pos);
    if data.get(*pos) != Some(&b'"') { return None; }
    *pos += 1;
    let start = *pos;
    for _ in 0..MAX_CLIENT_DATA_LEN {
        let &b = data.get(*pos)?;
        if b == b'"' {
            let end = *pos;
            *pos += 1;
            return Some(&data[start..end]);
        }
        // This bounded profile accepts unescaped ASCII client fields only.
        if !(0x20..=0x7e).contains(&b) || b == b'\\' { return None; }
        *pos += 1;
    }
    None
}

// Historical browser clients may include a token binding object.
fn token_binding(data: &[u8], pos: &mut usize) -> Option<()> {
    json_space(data, pos);
    if data.get(*pos) != Some(&b'{') { return None; }
    *pos += 1;
    let mut present = None;
    let mut id = false;
    for _ in 0..2 {
        let key = json_string(data, pos)?;
        json_space(data, pos);
        if data.get(*pos) != Some(&b':') { return None; }
        *pos += 1;
        let value = json_string(data, pos)?;
        match key {
            b"status" if present.is_none() => present = Some(match value {
                b"present" => true,
                b"supported" => false,
                _ => return None,
            }),
            b"id" if !id && !value.is_empty() => id = true,
            _ => return None,
        }
        json_space(data, pos);
        match data.get(*pos) {
            Some(b'}') if present == Some(id) => { *pos += 1; return Some(()); }
            Some(b',') => *pos += 1,
            _ => return None,
        }
    }
    None
}

/// Bounded same-origin client data, including Chromium's extension marker.
fn validate_client_data(json: &Bytes, challenge: &[u8; 43], origin: &Bytes) -> Result<(), SmartAccountError> {
    let invalid = SmartAccountError::InvalidWebAuthnAssertion;
    let mut buf = [0u8; MAX_CLIENT_DATA_LEN as usize];
    let n = json.len() as usize;
    if n > buf.len() || origin.len() > 200 { return Err(invalid); }
    json.copy_into_slice(&mut buf[..n]);
    let data = &buf[..n];
    let mut expected_origin = [0u8; 200];
    let olen = origin.len() as usize;
    origin.copy_into_slice(&mut expected_origin[..olen]);
    let mut pos = 0;
    json_space(data, &mut pos);
    if data.get(pos) != Some(&b'{') { return Err(invalid); }
    pos += 1;
    let mut seen = 0u8;
    let mut challenge_ok = false;
    let mut origin_ok = false;
    let mut closed = false;
    for _ in 0..7 {
        let key = json_string(data, &mut pos).ok_or(invalid)?;
        let bit = match key {
            b"type" => 1, b"challenge" => 2, b"origin" => 4, b"crossOrigin" => 8,
            b"other_keys_can_be_added_here" => 16, b"topOrigin" => 32, b"tokenBinding" => 64,
            _ => return Err(invalid),
        };
        if seen & bit != 0 { return Err(invalid); }
        seen |= bit;
        json_space(data, &mut pos);
        if data.get(pos) != Some(&b':') { return Err(invalid); }
        pos += 1;
        if bit == 64 {
            token_binding(data, &mut pos).ok_or(invalid)?;
        } else if bit == 8 {
            json_space(data, &mut pos);
            if data.get(pos..pos + 5) != Some(b"false") { return Err(invalid); }
            pos += 5;
        } else {
            let value = json_string(data, &mut pos).ok_or(invalid)?;
            match bit {
                1 if value != b"webauthn.get" => return Err(invalid),
                2 => challenge_ok = value == challenge,
                32 if value != &expected_origin[..olen] => return Err(invalid),
                4 => origin_ok = value == &expected_origin[..olen],
                _ => (),
            }
        }
        json_space(data, &mut pos);
        match data.get(pos) {
            Some(b',') => pos += 1,
            Some(b'}') => { pos += 1; closed = true; break; },
            _ => return Err(invalid),
        }
    }
    json_space(data, &mut pos);
    if !closed || pos != n || seen & 7 != 7 { return Err(invalid); }
    if !challenge_ok { return Err(SmartAccountError::WebAuthnChallengeMismatch); }
    if !origin_ok { return Err(invalid); }
    Ok(())
}

fn require_account_auth(env: &Env) {
    env.current_contract_address().require_auth();
}

fn bump_instance(env: &Env) {
    env.storage().instance().extend_ttl(BUMP_THRESHOLD, BUMP_TO);
}

fn bump_persistent(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, BUMP_THRESHOLD, BUMP_TO);
}

fn load_owner_key(env: &Env) -> BytesN<32> {
    env.storage()
        .instance()
        .get(&DataKey::OwnerKey)
        .unwrap_or_else(|| panic_with_error!(env, SmartAccountError::NotInitialized))
}

fn load_owner_passkey(env: &Env) -> Result<BytesN<65>, SmartAccountError> {
    env.storage()
        .instance()
        .get(&DataKey::OwnerPasskey)
        .ok_or(SmartAccountError::PasskeyNotConfigured)
}

fn load_daily_spend(env: &Env, session_key: &BytesN<32>) -> SessionDailySpend {
    let today = env.ledger().timestamp() / DAY_SECONDS;
    env.storage()
        .persistent()
        .get::<_, SessionDailySpend>(&DataKey::SessionDailySpend(session_key.clone()))
        .filter(|record| record.day == today)
        .unwrap_or(SessionDailySpend {
            day: today,
            spent: 0,
        })
}

fn load_paused(env: &Env) -> bool {
    env.storage()
        .instance()
        .get(&DataKey::Paused)
        .unwrap_or(false)
}

fn validate_session_policy(env: &Env, policy: &SessionPolicy) -> Result<(), SmartAccountError> {
    if policy.per_tx_limit <= 0 {
        return Err(SmartAccountError::InvalidPolicy);
    }
    if policy.daily_limit < policy.per_tx_limit {
        return Err(SmartAccountError::InvalidPolicy);
    }
    if policy.allowed_merchants.len() > MAX_MERCHANTS {
        return Err(SmartAccountError::TooManyMerchants);
    }
    if policy.expires_at != 0 && policy.expires_at <= env.ledger().timestamp() {
        return Err(SmartAccountError::InvalidPolicy);
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::{
        testutils::{Address as _, Ledger as _},
        vec, IntoVal,
    };

    const XLM: i128 = 10_000_000;
    const T0: u64 = 1_797_163_200;

    #[test]
    fn webauthn_client_fields_are_unambiguous_and_same_origin() {
        let env = Env::default();
        let origin = Bytes::from_slice(&env, b"https://sorofence.stellar.org");
        let challenge = base64url_encode_32(&PAYLOAD_A);
        let valid = Bytes::from_slice(&env, WEBAUTHN_CLIENT_JSON);
        assert_eq!(validate_client_data(&valid, &challenge, &origin), Ok(()));
        let reordered = br#" { "origin" : "https://sorofence.stellar.org", "crossOrigin": false, "challenge":"rf1xp_OGVRjA5FuTjBDVxKnDh4Cr7G-Q4Lo2UThDKFI", "type":"webauthn.get" } "#;
        assert_eq!(validate_client_data(&Bytes::from_slice(&env, reordered), &challenge, &origin), Ok(()));
        let chromium = br#"{"type":"webauthn.get","challenge":"rf1xp_OGVRjA5FuTjBDVxKnDh4Cr7G-Q4Lo2UThDKFI","origin":"https://sorofence.stellar.org","crossOrigin":false,"other_keys_can_be_added_here":"do not compare clientDataJSON against a template","tokenBinding":{"status":"supported"},"topOrigin":"https://sorofence.stellar.org"}"#;
        assert_eq!(validate_client_data(&Bytes::from_slice(&env, chromium), &challenge, &origin), Ok(()));
        for invalid in [
            br#"{"type":"webauthn.get","challenge":"rf1xp_OGVRjA5FuTjBDVxKnDh4Cr7G-Q4Lo2UThDKFI","origin":"https://evil.test"}"#.as_slice(),
            br#"{"type":"webauthn.get","challenge":"rf1xp_OGVRjA5FuTjBDVxKnDh4Cr7G-Q4Lo2UThDKFI","origin":"https://sorofence.stellar.org","crossOrigin":true}"#,
            br#"{"type":"webauthn.get","challenge":"rf1xp_OGVRjA5FuTjBDVxKnDh4Cr7G-Q4Lo2UThDKFI","origin":"https://sorofence.stellar.org","origin":"https://evil.test"}"#,
            br#"{"nested":{"type":"webauthn.get","challenge":"rf1xp_OGVRjA5FuTjBDVxKnDh4Cr7G-Q4Lo2UThDKFI","origin":"https://sorofence.stellar.org"}}"#,
            br#"{"type":"webauthn.get","challenge":"rf1xp_OGVRjA5FuTjBDVxKnDh4Cr7G-Q4Lo2UThDKFI","origin":"https://sorofence.stellar.org"} trailing"#,
            br#"{"type":"webauthn.get","challenge":"rf1xp_OGVRjA5FuTjBDVxKnDh4Cr7G-Q4Lo2UThDKFI","origin":"https://sorofence.stellar.org",}"#,
        ] {
            assert!(validate_client_data(&Bytes::from_slice(&env, invalid), &challenge, &origin).is_err());
        }
        let account = env.register(SoroFenceSmartAccount, (BytesN::from_array(&env, &OWNER_PK),));
        let client = SoroFenceSmartAccountClient::new(&env, &account);
        assert!(client.try_set_webauthn_policy(&Some(WebAuthnPolicy {
            rp_id_hash: BytesN::from_array(&env, &[1; 32]), origin,
        })).is_err());
    }

    // Deterministic test-only Ed25519 & P-256 public keys and signatures (zero secret seeds).
    const OWNER_PK: [u8; 32] = [
        213, 215, 232, 171, 120, 230, 66, 202, 161, 225, 167, 223, 169, 60, 96, 129, 51, 75, 116,
        194, 82, 248, 63, 217, 149, 48, 2, 227, 65, 254, 5, 178,
    ];
    const SESSION_PK: [u8; 32] = [
        129, 242, 0, 19, 75, 162, 130, 117, 238, 14, 35, 167, 13, 39, 48, 254, 168, 149, 137, 117,
        102, 233, 5, 251, 153, 117, 154, 116, 13, 82, 169, 8,
    ];
    const PAYLOAD_A: [u8; 32] = [
        173, 253, 113, 167, 243, 134, 85, 24, 192, 228, 91, 147, 140, 16, 213, 196, 169, 195, 135,
        128, 171, 236, 111, 144, 224, 186, 54, 81, 56, 67, 40, 82,
    ];
    const PAYLOAD_B: [u8; 32] = [
        227, 2, 229, 195, 63, 5, 170, 94, 17, 71, 67, 205, 116, 221, 255, 87, 68, 193, 187, 129,
        125, 7, 183, 64, 52, 184, 133, 244, 100, 90, 122, 182,
    ];
    const OWNER_SIG_A: [u8; 64] = [
        254, 184, 25, 133, 165, 153, 119, 54, 212, 156, 80, 227, 202, 117, 227, 101, 92, 171, 195,
        104, 146, 132, 232, 12, 29, 81, 250, 28, 232, 151, 125, 46, 159, 171, 60, 63, 232, 209, 38,
        142, 34, 29, 187, 21, 200, 241, 223, 40, 218, 232, 237, 211, 58, 170, 40, 232, 213, 68,
        120, 130, 211, 91, 91, 13,
    ];
    const SESSION_SIG_A: [u8; 64] = [
        214, 94, 45, 244, 2, 117, 205, 211, 230, 59, 57, 219, 90, 34, 23, 53, 130, 56, 158, 132,
        89, 12, 85, 169, 229, 208, 61, 33, 9, 149, 107, 224, 221, 158, 60, 45, 35, 218, 10, 250,
        16, 18, 10, 37, 1, 164, 77, 234, 128, 215, 41, 221, 28, 217, 224, 119, 94, 92, 132, 1, 212,
        92, 135, 7,
    ];
    const SESSION_SIG_B: [u8; 64] = [
        95, 6, 83, 217, 30, 31, 33, 94, 119, 4, 120, 53, 60, 240, 37, 215, 70, 204, 16, 112, 110,
        28, 221, 235, 41, 147, 176, 239, 16, 224, 138, 131, 40, 243, 18, 178, 47, 184, 39, 56, 254,
        212, 193, 64, 230, 170, 255, 51, 47, 205, 104, 117, 231, 205, 222, 140, 205, 10, 134, 22,
        10, 80, 73, 9,
    ];

    // Real ephemeral P-256 (secp256r1) low-S test vectors for PAYLOAD_A (zero secret keys).
    const PASSKEY_PK: [u8; 65] = [
        4, 249, 128, 178, 67, 212, 55, 201, 71, 156, 43, 104, 93, 85, 201, 209, 255, 191, 202, 169,
        52, 60, 171, 47, 18, 121, 185, 27, 61, 179, 168, 59, 221, 53, 59, 214, 49, 185, 145, 170,
        129, 216, 30, 10, 77, 226, 25, 110, 197, 244, 76, 94, 7, 141, 99, 88, 12, 152, 88, 101,
        103, 206, 32, 169, 92,
    ];
    const PASSKEY_P256_SIG_A: [u8; 64] = [
        171, 164, 25, 0, 189, 253, 159, 247, 22, 40, 156, 132, 37, 235, 232, 161, 51, 60, 155, 185,
        39, 98, 46, 141, 0, 147, 54, 125, 131, 228, 16, 171, 89, 120, 168, 119, 159, 104, 122, 28,
        168, 70, 14, 140, 61, 169, 9, 221, 91, 169, 56, 181, 24, 254, 242, 91, 231, 184, 184, 44,
        122, 67, 131, 124,
    ];
    const WEBAUTHN_AUTH_DATA: [u8; 37] = [
        196, 73, 237, 59, 82, 11, 45, 157, 135, 117, 113, 70, 56, 107, 109, 206, 44, 43, 178, 100,
        90, 197, 190, 244, 64, 14, 128, 89, 140, 46, 217, 162, 5, 0, 0, 0, 1,
    ];
    const WEBAUTHN_CLIENT_JSON: &[u8] =
        br#"{"type":"webauthn.get","challenge":"rf1xp_OGVRjA5FuTjBDVxKnDh4Cr7G-Q4Lo2UThDKFI","origin":"https://sorofence.stellar.org"}"#;
    const WEBAUTHN_SIG_A: [u8; 64] = [
        33, 190, 46, 40, 228, 161, 138, 167, 125, 169, 254, 83, 44, 77, 82, 15, 56, 84, 132, 6,
        140, 190, 73, 166, 110, 48, 13, 5, 185, 207, 188, 188, 112, 113, 165, 228, 175, 61, 18,
        163, 195, 13, 72, 80, 161, 236, 118, 60, 148, 148, 112, 112, 132, 148, 73, 180, 121, 44,
        27, 96, 78, 57, 56, 198,
    ];

    fn setup() -> (Env, Address, Address, Address, Address) {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(T0);
        let owner_pk = BytesN::from_array(&env, &OWNER_PK);
        let account_id = env.register(SoroFenceSmartAccount, (owner_pk,));
        let token = Address::generate(&env);
        let merchant = Address::generate(&env);
        let rogue = Address::generate(&env);

        let client = SoroFenceSmartAccountClient::new(&env, &account_id);
        let session_pk = BytesN::from_array(&env, &SESSION_PK);
        client.add_session_key(
            &session_pk,
            &SessionPolicy {
                active: true,
                allowed_token: token.clone(),
                allowed_merchants: vec![&env, merchant.clone()],
                per_tx_limit: 4 * XLM,
                daily_limit: 6 * XLM,
                expires_at: T0 + 3600,
            },
        );
        (env, account_id, token, merchant, rogue)
    }

    fn transfer_ctx(
        env: &Env,
        token: &Address,
        from: &Address,
        to: &Address,
        amount: i128,
    ) -> Context {
        Context::Contract(ContractContext {
            contract: token.clone(),
            fn_name: Symbol::new(env, "transfer"),
            args: (from.clone(), to.clone(), amount).into_val(env),
        })
    }

    #[test]
    fn session_authorization_tracks_registry_quorum_and_clearance() {
        use sorofence_immune_registry::{SoroFenceImmuneRegistry, SoroFenceImmuneRegistryClient};

        let (env, account_id, token, merchant, _) = setup();
        let account = SoroFenceSmartAccountClient::new(&env, &account_id);
        let governor = Address::generate(&env);
        let first_reporter = Address::generate(&env);
        let second_reporter = Address::generate(&env);
        let registry_id = env.register(SoroFenceImmuneRegistry, (governor, 2_u32, 100_u32));
        let registry = SoroFenceImmuneRegistryClient::new(&env, &registry_id);
        registry.set_vault_accredited(&first_reporter, &true);
        registry.set_vault_accredited(&second_reporter, &true);
        account.set_immune_registry(&Some(registry_id));

        // Exercise the real registry with valid precomputed signature fixtures.
        // The testutils hook calls __check_auth directly; this is not a submitted transaction.
        let session_pk = BytesN::from_array(&env, &SESSION_PK);
        let signature =
            AccountSignature::Ed25519(session_pk.clone(), BytesN::from_array(&env, &SESSION_SIG_A));
        let contexts = vec![
            &env,
            transfer_ctx(&env, &token, &account_id, &merchant, XLM),
        ];
        let authorize = || {
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &BytesN::from_array(&env, &PAYLOAD_A),
                signature.clone().into_val(&env),
                &contexts,
            )
        };

        assert_eq!(authorize(), Ok(()));
        let evidence = BytesN::from_array(&env, &[7; 32]);
        registry.report_threat(&first_reporter, &merchant, &1, &1, &evidence);
        assert!(!registry.is_blocked(&merchant));
        assert_eq!(authorize(), Ok(()));
        assert_eq!(account.get_session_daily_spend(&session_pk).spent, 2 * XLM);

        registry.report_threat(&second_reporter, &merchant, &1, &1, &evidence);
        assert!(registry.is_blocked(&merchant));
        assert_eq!(authorize(), Err(Ok(SmartAccountError::ImmuneBlocked)));
        assert_eq!(account.get_session_daily_spend(&session_pk).spent, 2 * XLM);

        registry.clear_threat(&merchant);
        assert!(!registry.is_blocked(&merchant));
        assert_eq!(authorize(), Ok(()));
        assert_eq!(account.get_session_daily_spend(&session_pk).spent, 3 * XLM);
    }

    #[test]
    fn owner_and_session_key_check_auth_enforce_x402_transfer_policies() {
        let (env, account_id, token, merchant, rogue) = setup();
        let client = SoroFenceSmartAccountClient::new(&env, &account_id);
        let session_pk = BytesN::from_array(&env, &SESSION_PK);
        let payload_a = BytesN::from_array(&env, &PAYLOAD_A);
        let payload_b = BytesN::from_array(&env, &PAYLOAD_B);

        // 1. Owner Ed25519 can authorize self-contract admin context.
        let owner_sig = AccountSignature::Ed25519(
            BytesN::from_array(&env, &OWNER_PK),
            BytesN::from_array(&env, &OWNER_SIG_A),
        );
        let self_ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: account_id.clone(),
                fn_name: Symbol::new(&env, "set_paused"),
                args: (true,).into_val(&env),
            }),
        ];
        assert!(env
            .try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                owner_sig.into_val(&env),
                &self_ctx,
            )
            .is_ok());

        // 2. Session key authorizes a compliant SEP-41 transfer (3 XLM <= 4 per-tx, 6 daily).
        let sess_sig_a =
            AccountSignature::Ed25519(session_pk.clone(), BytesN::from_array(&env, &SESSION_SIG_A));
        let ok_ctx = vec![
            &env,
            transfer_ctx(&env, &token, &account_id, &merchant, 3 * XLM),
        ];
        assert!(env
            .try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                sess_sig_a.clone().into_val(&env),
                &ok_ctx,
            )
            .is_ok());
        assert_eq!(client.get_session_daily_spend(&session_pk).spent, 3 * XLM);

        // 3. Session key blocked on unlisted merchant.
        let rogue_ctx = vec![&env, transfer_ctx(&env, &token, &account_id, &rogue, XLM)];
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                sess_sig_a.clone().into_val(&env),
                &rogue_ctx,
            ),
            Err(Ok(SmartAccountError::MerchantNotAllowed))
        );

        // 4. Session key blocked on per-tx limit (5 XLM > 4 XLM).
        let over_tx = vec![
            &env,
            transfer_ctx(&env, &token, &account_id, &merchant, 5 * XLM),
        ];
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                sess_sig_a.clone().into_val(&env),
                &over_tx,
            ),
            Err(Ok(SmartAccountError::AmountExceedsPerTx))
        );

        // 5. Batch-split attack blocked: two 2-XLM transfers in one auth (3 + 4 = 7 > 6 daily)!
        let sess_sig_b =
            AccountSignature::Ed25519(session_pk.clone(), BytesN::from_array(&env, &SESSION_SIG_B));
        let split_ctx = vec![
            &env,
            transfer_ctx(&env, &token, &account_id, &merchant, 2 * XLM),
            transfer_ctx(&env, &token, &account_id, &merchant, 2 * XLM),
        ];
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_b,
                sess_sig_b.clone().into_val(&env),
                &split_ctx,
            ),
            Err(Ok(SmartAccountError::AmountExceedsDailyLimit))
        );

        // 6. Session key blocked from self-escalation.
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                sess_sig_a.clone().into_val(&env),
                &self_ctx,
            ),
            Err(Ok(SmartAccountError::SelfCallForbidden))
        );

        // 7. Session key blocked on non-transfer function (`approve`).
        let approve_ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: token.clone(),
                fn_name: Symbol::new(&env, "approve"),
                args: (account_id.clone(), merchant.clone(), XLM).into_val(&env),
            }),
        ];
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                sess_sig_a.clone().into_val(&env),
                &approve_ctx,
            ),
            Err(Ok(SmartAccountError::UnauthorizedFunction))
        );

        // 8. Empty auth contexts rejected.
        let empty_ctx: Vec<Context> = Vec::new(&env);
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                sess_sig_a.clone().into_val(&env),
                &empty_ctx,
            ),
            Err(Ok(SmartAccountError::EmptyAuthContexts))
        );

        // 9. Bad Ed25519 signature traps cryptographic verification.
        assert!(env
            .try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                sess_sig_b.into_val(&env),
                &ok_ctx,
            )
            .is_err());

        // 10. Revoking session key immediately blocks future transfers.
        client.revoke_session_key(&session_pk);
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                sess_sig_a.into_val(&env),
                &ok_ctx,
            ),
            Err(Ok(SmartAccountError::SessionRevoked))
        );
    }

    #[test]
    fn passkey_p256_and_webauthn_owner_authorize_check_auth() {
        let (env, account_id, _token, _merchant, _rogue) = setup();
        let client = SoroFenceSmartAccountClient::new(&env, &account_id);
        let payload_a = BytesN::from_array(&env, &PAYLOAD_A);
        let payload_b = BytesN::from_array(&env, &PAYLOAD_B);
        let self_ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: account_id.clone(),
                fn_name: Symbol::new(&env, "set_paused"),
                args: (true,).into_val(&env),
            }),
        ];

        // Before configuring passkey, PasskeyP256 fails closed.
        let p256_sig = AccountSignature::PasskeyP256(BytesN::from_array(&env, &PASSKEY_P256_SIG_A));
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                p256_sig.clone().into_val(&env),
                &self_ctx,
            ),
            Err(Ok(SmartAccountError::PasskeyNotConfigured))
        );

        // Reject invalid SEC1 prefix (must start with 0x04).
        let bad_pk = BytesN::from_array(&env, &[0x02u8; 65]);
        assert_eq!(
            client.try_set_owner_passkey(&Some(bad_pk)),
            Err(Ok(SmartAccountError::InvalidPasskey))
        );

        // Configure valid uncompressed P-256 Passkey.
        let mut invalid_point = [0u8; 65];
        invalid_point[0] = 4;
        assert!(client.try_set_owner_passkey(&Some(BytesN::from_array(&env, &invalid_point))).is_err());
        assert_eq!(client.get_webauthn_policy(), None);
        let pk65 = BytesN::from_array(&env, &PASSKEY_PK);
        client.set_owner_passkey(&Some(pk65.clone()));
        assert_eq!(client.get_owner_passkey(), Some(pk65));

        // 1. Direct native secp256r1 PasskeyP256 succeeds on PAYLOAD_A.
        assert!(env
            .try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                p256_sig.clone().into_val(&env),
                &self_ctx,
            )
            .is_ok());

        // 2. Wrong payload traps secp256r1_verify!
        assert!(env
            .try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_b,
                p256_sig.into_val(&env),
                &self_ctx,
            )
            .is_err());

        // 3. Full FIDO2/WebAuthn assertion succeeds on PAYLOAD_A!
        let wa_sig = AccountSignature::WebAuthn(WebAuthnSignature {
            authenticator_data: Bytes::from_slice(&env, &WEBAUTHN_AUTH_DATA),
            client_data_json: Bytes::from_slice(&env, WEBAUTHN_CLIENT_JSON),
            signature: BytesN::from_array(&env, &WEBAUTHN_SIG_A),
        });
        assert_eq!(env.try_invoke_contract_check_auth::<SmartAccountError>(
            &account_id, &payload_a, wa_sig.clone().into_val(&env), &self_ctx,
        ), Err(Ok(SmartAccountError::WebAuthnPolicyNotConfigured)));
        client.set_webauthn_policy(&Some(WebAuthnPolicy {
            rp_id_hash: BytesN::from_array(&env, &WEBAUTHN_AUTH_DATA[..32].try_into().unwrap()),
            origin: Bytes::from_slice(&env, b"https://sorofence.stellar.org"),
        }));
        assert_eq!(env.try_invoke_contract_check_auth::<SmartAccountError>(
            &account_id, &payload_a,
            AccountSignature::PasskeyP256(BytesN::from_array(&env, &PASSKEY_P256_SIG_A)).into_val(&env), &self_ctx,
        ), Err(Ok(SmartAccountError::InvalidWebAuthnAssertion)));
        for offset in [0u32, 32u32] {
            let mut auth = Bytes::from_slice(&env, &WEBAUTHN_AUTH_DATA);
            auth.set(offset, if offset == 32 { 1 } else { 0 });
            let bad = AccountSignature::WebAuthn(WebAuthnSignature {
                authenticator_data: auth, client_data_json: Bytes::from_slice(&env, WEBAUTHN_CLIENT_JSON),
                signature: BytesN::from_array(&env, &WEBAUTHN_SIG_A),
            });
            assert_eq!(env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id, &payload_a, bad.into_val(&env), &self_ctx,
            ), Err(Ok(SmartAccountError::InvalidWebAuthnAssertion)));
        }
        assert!(env
            .try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                wa_sig.clone().into_val(&env),
                &self_ctx,
            )
            .is_ok());

        // 4. Replaying WebAuthn assertion against PAYLOAD_B fails with WebAuthnChallengeMismatch!
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_b,
                wa_sig.into_val(&env),
                &self_ctx,
            ),
            Err(Ok(SmartAccountError::WebAuthnChallengeMismatch))
        );

        // 5. Missing User-Present bit (flags=0x00) rejected with InvalidWebAuthnAssertion.
        let mut no_up_auth = WEBAUTHN_AUTH_DATA;
        no_up_auth[32] = 0x00;
        let bad_up = AccountSignature::WebAuthn(WebAuthnSignature {
            authenticator_data: Bytes::from_slice(&env, &no_up_auth),
            client_data_json: Bytes::from_slice(&env, WEBAUTHN_CLIENT_JSON),
            signature: BytesN::from_array(&env, &WEBAUTHN_SIG_A),
        });
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                bad_up.into_val(&env),
                &self_ctx,
            ),
            Err(Ok(SmartAccountError::InvalidWebAuthnAssertion))
        );

        // 6. Unframed challenge hidden in origin (not "challenge":"...") rejected!
        let origin_smuggle = br#"{"type":"webauthn.get","challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","origin":"https://rf1xp_OGVRjA5FuTjBDVxKnDh4Cr7G-Q4Lo2UThDKFI.evil.test"}"#;
        let smuggled = AccountSignature::WebAuthn(WebAuthnSignature {
            authenticator_data: Bytes::from_slice(&env, &WEBAUTHN_AUTH_DATA),
            client_data_json: Bytes::from_slice(&env, origin_smuggle),
            signature: BytesN::from_array(&env, &WEBAUTHN_SIG_A),
        });
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                smuggled.into_val(&env),
                &self_ctx,
            ),
            Err(Ok(SmartAccountError::WebAuthnChallengeMismatch))
        );

        // 7. Wrong WebAuthn ceremony type ("webauthn.create") rejected!
        let create_json = br#"{"type":"webauthn.create","challenge":"rf1xp_OGVRjA5FuTjBDVxKnDh4Cr7G-Q4Lo2UThDKFI","origin":"https://sorofence.stellar.org"}"#;
        let wrong_type = AccountSignature::WebAuthn(WebAuthnSignature {
            authenticator_data: Bytes::from_slice(&env, &WEBAUTHN_AUTH_DATA),
            client_data_json: Bytes::from_slice(&env, create_json),
            signature: BytesN::from_array(&env, &WEBAUTHN_SIG_A),
        });
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                wrong_type.into_val(&env),
                &self_ctx,
            ),
            Err(Ok(SmartAccountError::InvalidWebAuthnAssertion))
        );
    }

    #[test]
    fn session_spend_keeps_one_token_per_utc_day() {
        let (env, account, token, merchant, _) = setup();
        let client = SoroFenceSmartAccountClient::new(&env, &account);
        let key = BytesN::from_array(&env, &SESSION_PK);
        let mut policy = client.get_session_policy(&key).unwrap();
        let other = Address::generate(&env);
        let midnight = (T0 / DAY_SECONDS + 1) * DAY_SECONDS;
        policy.expires_at = midnight + 3600;
        policy.allowed_token = other.clone();
        client.add_session_key(&key, &policy);
        policy.allowed_token = token.clone();
        client.add_session_key(&key, &policy);

        env.ledger().set_timestamp(midnight - 1);
        let signature =
            AccountSignature::Ed25519(key.clone(), BytesN::from_array(&env, &SESSION_SIG_A));
        let contexts = vec![
            &env,
            transfer_ctx(&env, &token, &account, &merchant, 2 * XLM),
        ];
        assert!(env
            .try_invoke_contract_check_auth::<SmartAccountError>(
                &account,
                &BytesN::from_array(&env, &PAYLOAD_A),
                signature.into_val(&env),
                &contexts,
            )
            .is_ok());

        policy.daily_limit = 5 * XLM;
        client.add_session_key(&key, &policy);
        assert_eq!(client.get_session_daily_spend(&key).spent, 2 * XLM);
        let mut next = policy.clone();
        next.allowed_token = other.clone();
        assert_eq!(
            client.try_add_session_key(&key, &next),
            Err(Ok(SmartAccountError::InvalidPolicy))
        );
        assert_eq!(client.get_session_policy(&key), Some(policy.clone()));
        client.revoke_session_key(&key);
        assert_eq!(
            client.try_add_session_key(&key, &next),
            Err(Ok(SmartAccountError::InvalidPolicy))
        );
        assert!(!client.get_session_policy(&key).unwrap().active);
        client.add_session_key(&key, &policy);
        assert_eq!(client.get_session_policy(&key), Some(policy));
        assert_eq!(client.get_session_daily_spend(&key).spent, 2 * XLM);

        env.ledger().set_timestamp(midnight);
        client.add_session_key(&key, &next);
        assert_eq!(client.get_session_policy(&key), Some(next));
        assert_eq!(client.get_session_daily_spend(&key).spent, 0);
        let signature =
            AccountSignature::Ed25519(key.clone(), BytesN::from_array(&env, &SESSION_SIG_B));
        let contexts = vec![&env, transfer_ctx(&env, &other, &account, &merchant, 75)];
        assert!(env
            .try_invoke_contract_check_auth::<SmartAccountError>(
                &account,
                &BytesN::from_array(&env, &PAYLOAD_B),
                signature.into_val(&env),
                &contexts,
            )
            .is_ok());
        assert_eq!(client.get_session_daily_spend(&key).spent, 75);
    }

    #[test]
    fn owner_key_cannot_be_misrepresented_as_scoped_session() {
        let (env, account, _, _, _) = setup();
        let client = SoroFenceSmartAccountClient::new(&env, &account);
        let session = BytesN::from_array(&env, &SESSION_PK);
        let owner = BytesN::from_array(&env, &OWNER_PK);
        let policy = client.get_session_policy(&session).unwrap();
        assert_eq!(client.try_add_session_key(&owner, &policy), Err(Ok(SmartAccountError::InvalidPolicy)));
        assert_eq!(client.get_session_policy(&owner), None);
        assert_eq!(client.get_session_policy(&session), Some(policy));
    }

    #[test]
    fn session_key_expires_and_respects_pause() {
        let (env, account_id, token, merchant, _rogue) = setup();
        let client = SoroFenceSmartAccountClient::new(&env, &account_id);
        let session_pk = BytesN::from_array(&env, &SESSION_PK);
        let payload_a = BytesN::from_array(&env, &PAYLOAD_A);
        let sess_sig_a =
            AccountSignature::Ed25519(session_pk, BytesN::from_array(&env, &SESSION_SIG_A));
        let ok_ctx = vec![
            &env,
            transfer_ctx(&env, &token, &account_id, &merchant, XLM),
        ];

        // Pause blocks session key.
        client.set_paused(&true);
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                sess_sig_a.clone().into_val(&env),
                &ok_ctx,
            ),
            Err(Ok(SmartAccountError::AccountPaused))
        );
        client.set_paused(&false);

        // Past expiry_at blocks session key.
        env.ledger().set_timestamp(T0 + 3601);
        assert_eq!(
            env.try_invoke_contract_check_auth::<SmartAccountError>(
                &account_id,
                &payload_a,
                sess_sig_a.into_val(&env),
                &ok_ctx,
            ),
            Err(Ok(SmartAccountError::SessionExpired))
        );
    }
}
