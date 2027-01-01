//! Contract-host integration. Only account authorization is mocked.
use orbitguard_policy::{DenyReason, OrbitGuardPolicy, OrbitGuardPolicyClient, Policy};
use soroban_sdk::{
    testutils::{Address as _, Events as _, Ledger as _},
    token::{StellarAssetClient, TokenClient},
    vec,
    xdr::{FromXdr, Limits, WriteXdr},
    Address, Bytes, BytesN, Env, Vec,
};
use sorofence_immune_registry::{SoroFenceImmuneRegistry, SoroFenceImmuneRegistryClient};

const XLM: i128 = 10_000_000;
const AGENT: &str = "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H";
const MERCHANT: &str = "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ";
const VAULT: &str = "CABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGCK3";

struct Trial {
    env: Env,
    owner: Address,
    token: Address,
    agent: Address,
    merchant: Address,
    vault: Address,
}

impl Trial {
    fn new() -> Self {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(1_797_163_200);
        env.ledger().set_sequence_number(900);
        let owner = Address::generate(&env);
        let token = env
            .register_stellar_asset_contract_v2(owner.clone())
            .address();
        let agent = Address::from_str(&env, AGENT);
        let merchant = Address::from_str(&env, MERCHANT);
        let vault = Address::from_str(&env, VAULT);
        Self {
            env,
            owner,
            token,
            agent,
            merchant,
            vault,
        }
    }

    fn fund(&self, vault: &Address) -> OrbitGuardPolicyClient<'_> {
        let e = &self.env;
        e.register_at(
            vault,
            OrbitGuardPolicy,
            (self.owner.clone(), self.token.clone()),
        );
        let client = OrbitGuardPolicyClient::new(e, vault);
        StellarAssetClient::new(e, &self.token).mint(&self.owner, &(10 * XLM));
        client.deposit(&(10 * XLM));
        client.register_agent(
            &self.agent,
            &Policy {
                active: true,
                per_tx_limit: 5 * XLM,
                daily_limit: 10 * XLM,
                allowed_merchants: vec![e, self.merchant.clone()],
                expires_at: 0,
            },
        );
        client
    }

    fn paid(&self) -> i128 {
        TokenClient::new(&self.env, &self.token).balance(&self.merchant)
    }
}

#[test]
fn rt25_cosigner() {
    let t = Trial::new();
    let c = t.fund(&t.vault);
    // Public Ed25519 vector for SF_COSIGN_V1, these three addresses, 3 XLM,
    // intent [4;32] and ledger 950. No signing material is needed by the test.
    let pk = BytesN::from_array(
        &t.env,
        &[
            153, 250, 171, 168, 213, 67, 40, 84, 110, 128, 248, 5, 16, 88, 242, 12, 201, 14, 31,
            243, 75, 131, 44, 234, 76, 253, 164, 30, 106, 213, 35, 38,
        ],
    );
    let sig = Some(BytesN::from_array(
        &t.env,
        &[
            198, 126, 183, 100, 86, 154, 97, 49, 23, 238, 214, 48, 112, 141, 93, 167, 7, 1, 134,
            57, 122, 216, 10, 27, 109, 29, 21, 24, 165, 54, 31, 60, 253, 144, 247, 148, 16, 37, 95,
            221, 24, 66, 141, 18, 201, 117, 214, 145, 229, 106, 212, 85, 114, 125, 143, 34, 190,
            253, 102, 215, 249, 235, 166, 9,
        ],
    ));
    c.configure_cosigner(&t.agent, &pk, &XLM, &true);
    let intent = BytesN::from_array(&t.env, &[4; 32]);
    let pay = || {
        c.spend_guarded(
            &t.agent,
            &t.merchant,
            &(3 * XLM),
            &None,
            &Vec::new(&t.env),
            &intent,
            &950,
            &sig,
        )
    };
    assert!(pay().approved);
    assert_eq!(t.paid(), 3 * XLM);
    let replay = pay();
    assert!(!replay.approved);
    assert_eq!(replay.reason, DenyReason::CosignerReplayed);
    assert_eq!(t.paid(), 3 * XLM);
    println!(
        "SF_RT25 {}",
        serde_json::json!({"paid": t.paid(), "replay": replay.reason as u32})
    );
}

#[test]
fn rt28_quorum_and_recovery() {
    let t = Trial::new();
    let e = &t.env;
    let hub = e.register(SoroFenceImmuneRegistry, (t.owner.clone(), 2u32, 500u32));
    let registry = SoroFenceImmuneRegistryClient::new(e, &hub);
    let subscriber = t.fund(&t.vault);
    subscriber.set_immune_registry(&Some(hub.clone()));
    let intent = BytesN::from_array(e, &[7; 32]);
    for vote in 1..=2 {
        let id = Address::generate(e);
        let reporter = t.fund(&id);
        registry.set_vault_accredited(&id, &true);
        reporter.set_immune_registry(&Some(hub.clone()));
        let cap = BytesN::from_array(e, &[vote; 32]);
        reporter.register_canary_capability(
            &cap,
            &t.agent,
            &t.merchant,
            &t.token,
            &XLM,
            &950,
            &intent,
        );
        let denied = reporter.spend_with_capability(&t.agent, &t.merchant, &XLM, &cap, &intent);
        assert_eq!(denied.reason, DenyReason::CanaryTriggered);
        assert_eq!(registry.is_blocked(&t.merchant), vote == 2);
        assert_eq!(t.paid(), 0);
    }
    e.ledger().set_sequence_number(901);
    let denied = subscriber.spend(&t.agent, &t.merchant, &XLM);
    assert!(!denied.approved);
    assert_eq!(denied.reason, DenyReason::ImmuneBlocked);
    assert_eq!(t.paid(), 0);
    registry.clear_threat(&t.merchant);
    assert!(!registry.is_blocked(&t.merchant));
    assert!(subscriber.spend(&t.agent, &t.merchant, &XLM).approved);
    assert_eq!(t.paid(), XLM);
    println!(
        "SF_RT28 {}",
        serde_json::json!({"paid": t.paid(), "blocked": denied.reason as u32, "reports": registry.get_stats().total_reports})
    );
}

fn input(e: &Env, key: &str) -> Bytes {
    let hex = std::env::var(key).unwrap();
    assert!(hex.len() <= 2048 && hex.len() % 2 == 0);
    let bytes: std::vec::Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    Bytes::from_slice(e, &bytes)
}

type Grant = (BytesN<32>, Address, Address, Address, i128, u32, BytesN<32>);
type Spend = (Address, Address, i128, BytesN<32>, BytesN<32>);

#[test]
fn x402_settlement() {
    let t = Trial::new();
    let c = t.fund(&t.vault);
    let e = &t.env;
    let native = Address::from_str(
        e,
        "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
    );
    let (grant, spend) =
        if std::env::var_os("SF_GRANT").is_some() || std::env::var_os("SF_SPEND").is_some() {
            (
                Grant::from_xdr(e, &input(e, "SF_GRANT")).unwrap(),
                Spend::from_xdr(e, &input(e, "SF_SPEND")).unwrap(),
            )
        } else {
            let cap = BytesN::from_array(e, &[5; 32]);
            let intent = BytesN::from_array(e, &[6; 32]);
            (
                (
                    cap.clone(),
                    t.agent.clone(),
                    t.merchant.clone(),
                    native.clone(),
                    15_000_000,
                    950,
                    intent.clone(),
                ),
                (t.agent.clone(), t.merchant.clone(), 15_000_000, cap, intent),
            )
        };
    // Only the Testnet asset address is replaced by its locally minted equivalent.
    assert_eq!(grant.3, native);
    assert_eq!(grant.5, 950);
    assert_eq!(grant.4, spend.2);
    c.register_capability(
        &grant.0, &grant.1, &grant.2, &t.token, &grant.4, &grant.5, &grant.6,
    );
    let (agent, merchant, amount, cap, intent) = spend;
    assert!(
        c.preview_spend_with_capability(&agent, &merchant, &amount, &cap, &intent)
            .approved
    );
    assert_eq!(t.paid(), 0);
    let pay = || c.spend_with_capability(&agent, &merchant, &amount, &cap, &intent);
    assert!(pay().approved);
    let events: std::vec::Vec<String> = t
        .env
        .events()
        .all()
        .events()
        .iter()
        .map(|event| {
            event
                .to_xdr(Limits::none())
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        })
        .collect();
    assert_eq!(t.paid(), amount);
    assert_eq!(pay().reason, DenyReason::CapabilityReplayed);
    assert_eq!(t.paid(), amount);
    println!(
        "SF_X402 {}",
        serde_json::json!({"events": events, "paid": t.paid(), "vault": VAULT, "agent": AGENT, "merchant": MERCHANT, "ledger": t.env.ledger().sequence()})
    );
}

#[test]
fn buyer_retry_one_grant_per_order_vs_per_attempt() {
    use std::collections::BTreeMap;

    let snapshot: serde_json::Value =
        serde_json::from_str(include_str!("../../../docs/buyer-retry.json")).unwrap();
    let receipts = snapshot["receipts"].as_array().unwrap();
    assert_eq!(receipts.len(), 7);

    for (per_order, approvals, paid) in [(true, 6, 71_656), (false, 7, 73_312)] {
        let t = Trial::new();
        let e = &t.env;
        let c = t.fund(&t.vault);
        // One local seller per recipient and one token base unit per recorded micro-unit.
        let mut sellers = BTreeMap::new();
        let mut policy = c.get_policy(&t.agent).unwrap();
        policy.allowed_merchants = Vec::new(e);
        for row in receipts {
            let recipient = row["recipient"].as_str().unwrap();
            sellers.entry(recipient).or_insert_with(|| {
                let seller = Address::generate(e);
                policy.allowed_merchants.push_back(seller.clone());
                seller
            });
        }
        assert_eq!(sellers.len(), 3);
        c.update_policy(&t.agent, &policy);

        let mut grants = BTreeMap::new();
        for (i, row) in receipts.iter().enumerate() {
            let seller = &sellers[row["recipient"].as_str().unwrap()];
            let amount = i128::from(row["micros"].as_u64().unwrap());
            let order = row["order"].as_str().unwrap();
            let intent = e
                .crypto()
                .sha256(&Bytes::from_slice(e, order.as_bytes()))
                .to_bytes();
            // The reconstructed order stays fixed even if the buyer reissues a grant.
            let key = if per_order {
                order
            } else {
                row["tx"].as_str().unwrap()
            };
            let cap = grants.entry(key).or_insert_with(|| {
                let id = BytesN::from_array(e, &[i as u8 + 1; 32]);
                c.register_capability(&id, &t.agent, seller, &t.token, &amount, &950, &intent);
                id
            });
            let result = c.spend_with_capability(&t.agent, seller, &amount, cap, &intent);
            if per_order && i == 1 {
                assert!(!result.approved);
                assert_eq!(result.reason, DenyReason::CapabilityReplayed);
            } else {
                assert!(result.approved, "receipt {i}: {:?}", result.reason);
            }
        }
        let token = TokenClient::new(e, &t.token);
        let balances: i128 = sellers.values().map(|seller| token.balance(seller)).sum();
        assert_eq!(balances, paid);
        let stats = c.get_stats();
        assert_eq!(stats.approved_count, approvals);
        assert_eq!(stats.denied_count, 7 - approvals);
        assert_eq!(stats.total_spent, balances);
    }
}

#[test]
fn vendor_recovery_one_approval_per_order() {
    let snapshot: serde_json::Value =
        serde_json::from_str(include_str!("../../../docs/vendor-recovery.json")).unwrap();
    let mut expected = std::collections::BTreeSet::from([
        ("duplicate", 2_847_471_i128),
        ("invoice_reference", 26_640_087),
        ("duplicate", 4_060_679),
        ("wrong_vendor", 3_811_140),
        ("wrong_vendor", 4_300_550),
    ]);
    for row in snapshot["vendors"].as_array().unwrap() {
        let case = row["case"].as_str().unwrap();
        let kind = row["kind"].as_str().unwrap();
        let amount = i128::from(row["excess_cents"].as_u64().unwrap());
        assert!(expected.remove(&(kind, amount)), "unexpected case {case}");

        // Each DHS excess cent maps to one local token base unit. Orders, sellers
        // and approvals are fictional, with one isolated vault per reported case.
        let t = Trial::new();
        let e = &t.env;
        let c = t.fund(&t.vault);
        let intent = e
            .crypto()
            .sha256(&Bytes::from_slice(e, case.as_bytes()))
            .to_bytes();
        let grant = |n: u8| {
            let id = BytesN::from_array(e, &[n; 32]);
            c.register_capability(&id, &t.agent, &t.merchant, &t.token, &amount, &950, &intent);
            id
        };
        let pay = |seller: &Address, id: &BytesN<32>| {
            c.spend_with_capability(&t.agent, seller, &amount, id, &intent)
        };
        // The invoice-reference row is a sensitivity case. Its original approval is unknown.
        if kind == "duplicate" || kind == "invoice_reference" {
            let id = grant(1);
            assert!(pay(&t.merchant, &id).approved);
            assert_eq!(t.paid(), amount);
            let replay = pay(&t.merchant, &id);
            assert!(!replay.approved);
            assert_eq!(replay.reason, DenyReason::CapabilityReplayed);
            assert_eq!(t.paid(), amount);

            // A separate approval for the same order allows a second payment.
            assert!(pay(&t.merchant, &grant(2)).approved);
            assert_eq!(t.paid(), 2 * amount);
        } else {
            let other = Address::generate(e);
            let mut policy = c.get_policy(&t.agent).unwrap();
            policy.allowed_merchants.push_back(other.clone());
            c.update_policy(&t.agent, &policy);
            let token = TokenClient::new(e, &t.token);
            let id = grant(1);
            let misdirected = pay(&other, &id);
            assert!(!misdirected.approved);
            assert_eq!(misdirected.reason, DenyReason::CapabilityMerchantMismatch);
            assert_eq!(token.balance(&other), 0);
            assert_eq!(t.paid(), 0);
            assert!(pay(&t.merchant, &id).approved);
            assert_eq!(t.paid(), amount);
            assert_eq!(token.balance(&other), 0);
        }
    }
    assert!(expected.is_empty(), "missing vendor rows: {expected:?}");
}
