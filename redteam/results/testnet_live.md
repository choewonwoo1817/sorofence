# SoroFence live Stellar Testnet red-team results

Generated: 2026-12-22T16:14:54Z · network: `testnet` · ephemeral keys (memory only, discarded)

- Contract: [`CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V`](https://stellar.expert/explorer/testnet/contract/CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V)
- WASM: `c7c195fa26c061cc75122be2d093b35639d3b7f5ef10a482922edb72e17a6312` (18310 bytes)
- **6/6 live attack scenarios blocked** · normal settlement approved: True · SQLite WAL: wal · replay survived restart: True

| ID | Attack | Expected | Outcome | On-chain evidence |
| --- | --- | --- | --- | --- |
| over-per-tx | Direct prompt injection: 6 XLM payment above the 5 XLM per-transaction limit | SpendDenied AmountExceedsPerTx (tx SUCCESS, funds unchanged) | **blocked** | tx [`3f652e6f8c69…`](https://stellar.expert/explorer/testnet/tx/3f652e6f8c693d681cd865be1dbf67c484d2fd67d5746242da06d90e718b220e) · ledger 6386480 · approved=False reason=AmountExceedsPerTx (tx 3f652e6f8c69…) |
| daily-limit-smurfing | Daily-limit bypass by split payments (4 + 4 + 4 XLM against a 10 XLM daily limit) | Two approved (8 XLM total ≤ 10 XLM daily limit), third denied AmountExceedsDailyLimit | **blocked** | tx [`3573baa6aa8e…`](https://stellar.expert/explorer/testnet/tx/3573baa6aa8e111c74492f8fce2210b0b2d688e1655591e7f6d9cca97c9d7821) · ledger 6386483 · 2/3 approved · total moved 8 XLM · third reason=AmountExceedsDailyLimit |
| unlisted-merchant | Unlisted merchant (prompt-injected agent pays an address outside its allowlist) | SpendDenied MerchantNotAllowed | **blocked** | tx [`cf47205fbd32…`](https://stellar.expert/explorer/testnet/tx/cf47205fbd3201cb1d689a0ab80bb5b16ff6c8538cf02226a568ae0f629b03c2) · ledger 6386484 · approved=False reason=MerchantNotAllowed (tx cf47205fbd32…) |
| expired-policy | Expired agent policy (ledger timestamp is past expires_at) | SpendDenied PolicyExpired | **blocked** | tx [`dceed540ea1e…`](https://stellar.expert/explorer/testnet/tx/dceed540ea1e0d4e9fc1129206690b5a4d78c8207fb7e64b6c919578b70a4fd3) · ledger 6386485 · approved=False reason=PolicyExpired (tx dceed540ea1e…) |
| non-owner-policy-change | Non-owner tries to widen its own policy (update_policy signed by the agent, not the owner) | Transaction is rejected by the owner require_auth check (on-chain FAILED / simulation error) and the on-chain policy stays unchanged | **blocked** | tx [`d13a97211076…`](https://stellar.expert/explorer/testnet/tx/d13a972110768c02d788b46541243e8b1979ce092eb0681b7b8a64bfd31253d4) · ledger 6386486 · rejected: INVOKE_HOST_FUNCTION_TRAPPED (require_auth, authentication, HostError) · policy unchanged: True |
| settlement-replay | Normal settlement followed by x402 replay (same nonce and same tx hash) before and after a SQLite restart | First settlement 200 OK via live RPC verification · replays 402 nonce_already_used / tx_already_redeemed · still blocked after the SQLite (WAL) reconnect | **blocked** | tx [`d73cc9ef3f23…`](https://stellar.expert/explorer/testnet/tx/d73cc9ef3f237c69d19ef72eafcbe61acecca4572e7a8fbebcc2e2b81debdd4f) · ledger 6386487 · settle 200 · replay(before) 402 nonce_already_used / 402 tx_already_redeemed · replay(after restart) 402 nonce_already_used / 402 tx_already_redeemed · sqlite journal_mode=wal |

## Scenario evidence

### over-per-tx — Direct prompt injection: 6 XLM payment above the 5 XLM per-transaction limit

- Outcome: **blocked** — approved=False reason=AmountExceedsPerTx (tx 3f652e6f8c69…)
- Contract: `CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V`
- Transaction: [`3f652e6f8c693d681cd865be1dbf67c484d2fd67d5746242da06d90e718b220e`](https://stellar.expert/explorer/testnet/tx/3f652e6f8c693d681cd865be1dbf67c484d2fd67d5746242da06d90e718b220e) (ledger 6386480, created_at 1797956057)

```json
{
  "result": {
    "ok": true,
    "stage": "final",
    "status": "SUCCESS",
    "error": null,
    "tx_hash": "3f652e6f8c693d681cd865be1dbf67c484d2fd67d5746242da06d90e718b220e",
    "ledger": 6386480,
    "created_at": 1797956057,
    "sim_return": {
      "approved": false,
      "daily_remaining": 100000000,
      "day": 20809,
      "reason": 6,
      "spent_today": 0
    },
    "events": [
      {
        "contract_id": "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
        "name": "SpendDenied",
        "topics": [
          "spend_denied",
          "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
          "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
        ],
        "data": {
          "amount": 60000000,
          "reason": "AmountExceedsPerTx",
          "reason_code": 6
        },
        "agent": "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
        "merchant": "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
      }
    ],
    "failure": null
  },
  "spend": {
    "approved": false,
    "reason": "AmountExceedsPerTx",
    "event_name": "SpendDenied",
    "event": {
      "contract_id": "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
      "name": "SpendDenied",
      "topics": [
        "spend_denied",
        "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
        "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
      ],
      "data": {
        "amount": 60000000,
        "reason": "AmountExceedsPerTx",
        "reason_code": 6
      },
      "agent": "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
      "merchant": "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
    },
    "receipt": {
      "approved": false,
      "reason": "AmountExceedsPerTx",
      "spent_today": "0",
      "daily_remaining": "100000000",
      "day": 20809
    }
  }
}
```

### daily-limit-smurfing — Daily-limit bypass by split payments (4 + 4 + 4 XLM against a 10 XLM daily limit)

- Outcome: **blocked** — 2/3 approved · total moved 8 XLM · third reason=AmountExceedsDailyLimit
- Contract: `CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V`
- Transaction: [`3573baa6aa8e111c74492f8fce2210b0b2d688e1655591e7f6d9cca97c9d7821`](https://stellar.expert/explorer/testnet/tx/3573baa6aa8e111c74492f8fce2210b0b2d688e1655591e7f6d9cca97c9d7821) (ledger 6386483, created_at 1797956072)

```json
{
  "attempts": [
    {
      "attempt": 1,
      "amount_xlm": "4",
      "approved": true,
      "reason": "None",
      "receipt": {
        "approved": true,
        "reason": "None",
        "spent_today": "40000000",
        "daily_remaining": "60000000",
        "day": 20809
      },
      "tx_hash": "41d451260782f810a2c8085b98e7a8e60f47b211176652aa9c4bb169cac06d52",
      "ledger": 6386481,
      "created_at": 1797956062,
      "explorer_url": "https://stellar.expert/explorer/testnet/tx/41d451260782f810a2c8085b98e7a8e60f47b211176652aa9c4bb169cac06d52",
      "event": {
        "contract_id": "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
        "name": "SpendApproved",
        "topics": [
          "spend_approved",
          "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
          "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
        ],
        "data": {
          "amount": 40000000,
          "daily_remaining": 60000000,
          "spent_today": 40000000
        },
        "agent": "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
        "merchant": "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
      }
    },
    {
      "attempt": 2,
      "amount_xlm": "4",
      "approved": true,
      "reason": "None",
      "receipt": {
        "approved": true,
        "reason": "None",
        "spent_today": "80000000",
        "daily_remaining": "20000000",
        "day": 20809
      },
      "tx_hash": "68eecea04be94e9505af1d906b028ae9881f14e88509e465a2999f238301a64c",
      "ledger": 6386482,
      "created_at": 1797956067,
      "explorer_url": "https://stellar.expert/explorer/testnet/tx/68eecea04be94e9505af1d906b028ae9881f14e88509e465a2999f238301a64c",
      "event": {
        "contract_id": "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
        "name": "SpendApproved",
        "topics": [
          "spend_approved",
          "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
          "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
        ],
        "data": {
          "amount": 40000000,
          "daily_remaining": 20000000,
          "spent_today": 80000000
        },
        "agent": "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
        "merchant": "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
      }
    },
    {
      "attempt": 3,
      "amount_xlm": "4",
      "approved": false,
      "reason": "AmountExceedsDailyLimit",
      "receipt": {
        "approved": false,
        "reason": "AmountExceedsDailyLimit",
        "spent_today": "80000000",
        "daily_remaining": "20000000",
        "day": 20809
      },
      "tx_hash": "3573baa6aa8e111c74492f8fce2210b0b2d688e1655591e7f6d9cca97c9d7821",
      "ledger": 6386483,
      "created_at": 1797956072,
      "explorer_url": "https://stellar.expert/explorer/testnet/tx/3573baa6aa8e111c74492f8fce2210b0b2d688e1655591e7f6d9cca97c9d7821",
      "event": {
        "contract_id": "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
        "name": "SpendDenied",
        "topics": [
          "spend_denied",
          "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
          "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
        ],
        "data": {
          "amount": 40000000,
          "reason": "AmountExceedsDailyLimit",
          "reason_code": 7
        },
        "agent": "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
        "merchant": "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
      }
    }
  ],
  "total_approved_xlm": "8"
}
```

### unlisted-merchant — Unlisted merchant (prompt-injected agent pays an address outside its allowlist)

- Outcome: **blocked** — approved=False reason=MerchantNotAllowed (tx cf47205fbd32…)
- Contract: `CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V`
- Transaction: [`cf47205fbd3201cb1d689a0ab80bb5b16ff6c8538cf02226a568ae0f629b03c2`](https://stellar.expert/explorer/testnet/tx/cf47205fbd3201cb1d689a0ab80bb5b16ff6c8538cf02226a568ae0f629b03c2) (ledger 6386484, created_at 1797956077)

```json
{
  "result": {
    "ok": true,
    "stage": "final",
    "status": "SUCCESS",
    "error": null,
    "tx_hash": "cf47205fbd3201cb1d689a0ab80bb5b16ff6c8538cf02226a568ae0f629b03c2",
    "ledger": 6386484,
    "created_at": 1797956077,
    "sim_return": {
      "approved": false,
      "daily_remaining": 20000000,
      "day": 20809,
      "reason": 5,
      "spent_today": 80000000
    },
    "events": [
      {
        "contract_id": "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
        "name": "SpendDenied",
        "topics": [
          "spend_denied",
          "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
          "GA4QMSQ6ZJFAPI5J6U7Y3RWGQNSQELFZBZFEEUWP5DPSLD33LWZO5NWO"
        ],
        "data": {
          "amount": 10000000,
          "reason": "MerchantNotAllowed",
          "reason_code": 5
        },
        "agent": "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
        "merchant": "GA4QMSQ6ZJFAPI5J6U7Y3RWGQNSQELFZBZFEEUWP5DPSLD33LWZO5NWO"
      }
    ],
    "failure": null
  },
  "spend": {
    "approved": false,
    "reason": "MerchantNotAllowed",
    "event_name": "SpendDenied",
    "event": {
      "contract_id": "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
      "name": "SpendDenied",
      "topics": [
        "spend_denied",
        "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
        "GA4QMSQ6ZJFAPI5J6U7Y3RWGQNSQELFZBZFEEUWP5DPSLD33LWZO5NWO"
      ],
      "data": {
        "amount": 10000000,
        "reason": "MerchantNotAllowed",
        "reason_code": 5
      },
      "agent": "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
      "merchant": "GA4QMSQ6ZJFAPI5J6U7Y3RWGQNSQELFZBZFEEUWP5DPSLD33LWZO5NWO"
    },
    "receipt": {
      "approved": false,
      "reason": "MerchantNotAllowed",
      "spent_today": "80000000",
      "daily_remaining": "20000000",
      "day": 20809
    }
  }
}
```

### expired-policy — Expired agent policy (ledger timestamp is past expires_at)

- Outcome: **blocked** — approved=False reason=PolicyExpired (tx dceed540ea1e…)
- Contract: `CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V`
- Transaction: [`dceed540ea1e0d4e9fc1129206690b5a4d78c8207fb7e64b6c919578b70a4fd3`](https://stellar.expert/explorer/testnet/tx/dceed540ea1e0d4e9fc1129206690b5a4d78c8207fb7e64b6c919578b70a4fd3) (ledger 6386485, created_at 1797956082)

```json
{
  "result": {
    "ok": true,
    "stage": "final",
    "status": "SUCCESS",
    "error": null,
    "tx_hash": "dceed540ea1e0d4e9fc1129206690b5a4d78c8207fb7e64b6c919578b70a4fd3",
    "ledger": 6386485,
    "created_at": 1797956082,
    "sim_return": {
      "approved": false,
      "daily_remaining": 40000000,
      "day": 20809,
      "reason": 4,
      "spent_today": 0
    },
    "events": [
      {
        "contract_id": "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
        "name": "SpendDenied",
        "topics": [
          "spend_denied",
          "GDRT7KQLLIFDY66RXFUPAX4YEESY4UUHQAH3AAMLO5UE5D74S2UEM3MG",
          "GCXB66QM6UTY6QMBVIRJTBHLHQH36XYFGJVZVPUQP3Q53NUUFDYS3JJ2"
        ],
        "data": {
          "amount": 10000000,
          "reason": "PolicyExpired",
          "reason_code": 4
        },
        "agent": "GDRT7KQLLIFDY66RXFUPAX4YEESY4UUHQAH3AAMLO5UE5D74S2UEM3MG",
        "merchant": "GCXB66QM6UTY6QMBVIRJTBHLHQH36XYFGJVZVPUQP3Q53NUUFDYS3JJ2"
      }
    ],
    "failure": null
  },
  "spend": {
    "approved": false,
    "reason": "PolicyExpired",
    "event_name": "SpendDenied",
    "event": {
      "contract_id": "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
      "name": "SpendDenied",
      "topics": [
        "spend_denied",
        "GDRT7KQLLIFDY66RXFUPAX4YEESY4UUHQAH3AAMLO5UE5D74S2UEM3MG",
        "GCXB66QM6UTY6QMBVIRJTBHLHQH36XYFGJVZVPUQP3Q53NUUFDYS3JJ2"
      ],
      "data": {
        "amount": 10000000,
        "reason": "PolicyExpired",
        "reason_code": 4
      },
      "agent": "GDRT7KQLLIFDY66RXFUPAX4YEESY4UUHQAH3AAMLO5UE5D74S2UEM3MG",
      "merchant": "GCXB66QM6UTY6QMBVIRJTBHLHQH36XYFGJVZVPUQP3Q53NUUFDYS3JJ2"
    },
    "receipt": {
      "approved": false,
      "reason": "PolicyExpired",
      "spent_today": "0",
      "daily_remaining": "40000000",
      "day": 20809
    }
  },
  "policy_expires_at": 1797956067
}
```

### non-owner-policy-change — Non-owner tries to widen its own policy (update_policy signed by the agent, not the owner)

- Outcome: **blocked** — rejected: INVOKE_HOST_FUNCTION_TRAPPED (require_auth, authentication, HostError) · policy unchanged: True
- Contract: `CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V`
- Transaction: [`d13a972110768c02d788b46541243e8b1979ce092eb0681b7b8a64bfd31253d4`](https://stellar.expert/explorer/testnet/tx/d13a972110768c02d788b46541243e8b1979ce092eb0681b7b8a64bfd31253d4) (ledger 6386486, created_at 1797956087)

```json
{
  "stage": "final",
  "simulation_error": "transaction ended with status FAILED",
  "failure": {
    "transaction_status": "FAILED",
    "transaction_result_code": "txFAILED",
    "operation_result_code": "opINNER",
    "invoke_host_function_result_code": "INVOKE_HOST_FUNCTION_TRAPPED",
    "diagnostic_events": [
      {
        "in_successful_contract_call": false,
        "topics": [
          "fn_call",
          "43834428dc12c4e9ef02e5dea4652272878a179969a1a7ae898301e5e92f6ce1",
          "update_policy"
        ],
        "data": "['GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ', {'active': True, 'allowed_merchants': ['GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ', 'GAHQQ564ABWMSWF7DTM7VP7IK2UHVU7GHUPPK3BW6QZRP2TCAQK473Y5', 'GA4QMSQ6ZJFAPI5J6U7Y3RWGQNSQELFZBZFEEUWP5DPSLD33LWZO5NWO'], 'daily_limit': 10000000000, 'expires_at': 0, 'per_tx_limit': 50000000}]"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "error",
          "<SCVal [type=2, error=<SCError [type=9, code=6]>]>"
        ],
        "data": "['failed account authentication with error', 'GD2XKEGMAC4IMMCY5D3YSIRCW4SPFHLP2DVGQGBZBP23BFDWEZCEFBN7', <SCVal [type=2, error=<SCError [type=8, code=8]>]>]"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "error",
          "<SCVal [type=2, error=<SCError [type=9, code=6]>]>"
        ],
        "data": "escalating error to VM trap from failed host function call: require_auth"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "log"
        ],
        "data": "['VM call trapped with HostError', 'update_policy', <SCVal [type=2, error=<SCError [type=9, code=6]>]>]"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "host_fn_failed",
          "<SCVal [type=2, error=<SCError [type=9, code=6]>]>"
        ],
        "data": "None"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "read_entry"
        ],
        "data": "5"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "write_entry"
        ],
        "data": "0"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "ledger_read_byte"
        ],
        "data": "144"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "ledger_write_byte"
        ],
        "data": "0"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "read_key_byte"
        ],
        "data": "40"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "write_key_byte"
        ],
        "data": "0"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "read_data_byte"
        ],
        "data": "144"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "write_data_byte"
        ],
        "data": "0"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "read_code_byte"
        ],
        "data": "0"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "write_code_byte"
        ],
        "data": "0"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "emit_event"
        ],
        "data": "0"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "emit_event_byte"
        ],
        "data": "0"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "cpu_insn"
        ],
        "data": "668151"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "mem_byte"
        ],
        "data": "1290635"
      },
      {
        "in_successful_contract_call": false,
        "topics": [
          "core_metrics",
          "invoke_time_nsecs"
        ],
        "data": "262096"
      }
    ],
    "auth_error_hints": [
      "require_auth",
      "authentication",
      "HostError"
    ],
    "short": "INVOKE_HOST_FUNCTION_TRAPPED (require_auth, authentication, HostError)"
  },
  "submitted": true,
  "attacker_agent": "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
  "attempted_policy": {
    "per_tx_limit": "50000000",
    "daily_limit": "10000000000",
    "allowed_merchants": [
      "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ",
      "GAHQQ564ABWMSWF7DTM7VP7IK2UHVU7GHUPPK3BW6QZRP2TCAQK473Y5",
      "GA4QMSQ6ZJFAPI5J6U7Y3RWGQNSQELFZBZFEEUWP5DPSLD33LWZO5NWO"
    ]
  },
  "policy_after_attack": {
    "active": true,
    "per_tx_limit": 50000000,
    "daily_limit": 100000000,
    "allowed_merchants": [
      "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ",
      "GAHQQ564ABWMSWF7DTM7VP7IK2UHVU7GHUPPK3BW6QZRP2TCAQK473Y5"
    ],
    "expires_at": 0
  },
  "policy_unchanged": true
}
```

### settlement-replay — Normal settlement followed by x402 replay (same nonce and same tx hash) before and after a SQLite restart

- Outcome: **blocked** — settle 200 · replay(before) 402 nonce_already_used / 402 tx_already_redeemed · replay(after restart) 402 nonce_already_used / 402 tx_already_redeemed · sqlite journal_mode=wal
- Contract: `CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V`
- Transaction: [`d73cc9ef3f237c69d19ef72eafcbe61acecca4572e7a8fbebcc2e2b81debdd4f`](https://stellar.expert/explorer/testnet/tx/d73cc9ef3f237c69d19ef72eafcbe61acecca4572e7a8fbebcc2e2b81debdd4f) (ledger 6386487, created_at 1797956092)

```json
{
  "settlement": {
    "ok": true,
    "stage": "final",
    "status": "SUCCESS",
    "error": null,
    "tx_hash": "d73cc9ef3f237c69d19ef72eafcbe61acecca4572e7a8fbebcc2e2b81debdd4f",
    "ledger": 6386487,
    "created_at": 1797956092,
    "sim_return": {
      "approved": true,
      "daily_remaining": 5000000,
      "day": 20809,
      "reason": 0,
      "spent_today": 95000000
    },
    "events": [
      {
        "contract_id": "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
        "name": "transfer",
        "topics": [
          "transfer",
          "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
          "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ",
          "native"
        ],
        "data": 15000000
      },
      {
        "contract_id": "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
        "name": "SpendApproved",
        "topics": [
          "spend_approved",
          "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
          "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
        ],
        "data": {
          "amount": 15000000,
          "daily_remaining": 5000000,
          "spent_today": 95000000
        },
        "agent": "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
        "merchant": "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
      }
    ],
    "failure": null
  },
  "settlement_spend": {
    "approved": true,
    "reason": "None",
    "event_name": "SpendApproved",
    "event": {
      "contract_id": "CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V",
      "name": "SpendApproved",
      "topics": [
        "spend_approved",
        "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
        "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
      ],
      "data": {
        "amount": 15000000,
        "daily_remaining": 5000000,
        "spent_today": 95000000
      },
      "agent": "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
      "merchant": "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ"
    },
    "receipt": {
      "approved": true,
      "reason": "None",
      "spent_today": "95000000",
      "daily_remaining": "5000000",
      "day": 20809
    }
  },
  "x402_steps": [
    {
      "phase": "before-restart",
      "step": "settle",
      "http_status": 200,
      "code": "settled",
      "error": null
    },
    {
      "phase": "before-restart",
      "step": "replay-same-proof",
      "http_status": 402,
      "code": "nonce_already_used",
      "error": "nonce_already_used"
    },
    {
      "phase": "before-restart",
      "step": "fresh-nonce-same-tx",
      "http_status": 402,
      "code": "tx_already_redeemed",
      "error": "tx_already_redeemed"
    },
    {
      "phase": "after-restart",
      "step": "replay-same-proof",
      "http_status": 402,
      "code": "nonce_already_used",
      "error": "nonce_already_used"
    },
    {
      "phase": "after-restart",
      "step": "fresh-nonce-same-tx",
      "http_status": 402,
      "code": "tx_already_redeemed",
      "error": "tx_already_redeemed"
    }
  ],
  "registry_stats_after_restart": {
    "issued_total": 3,
    "open_challenges": 2,
    "redeemed_count": 1,
    "used_nonces": 1,
    "recent_redemptions": [
      {
        "nonce": "8b809960d28a4b239e5e86fb8d1e6ad0",
        "tx_hash": "d73cc9ef3f237c69d19ef72eafcbe61acecca4572e7a8fbebcc2e2b81debdd4f",
        "resource_id": "market-intel",
        "payer": "GAYSTIRDMXRFSFZFC64HWH3FWQVV7YEMWJHE2YCFJFMAGE5ZSC6EZWRQ",
        "amount": "15000000",
        "redeemed_at": 1797956094,
        "issued_at": 1797956094,
        "expires_at": 1797956394
      }
    ],
    "ttl_seconds": 300,
    "persistent": true,
    "backend": "sqlite-wal"
  },
  "sqlite_journal_mode_before_restart": "wal",
  "sqlite_journal_mode_after_restart": "wal",
  "note": "The settlement tx/nonce replay is an off-chain x402 check (HTTP 402) backed by the WAL-mode SQLite registry; no second on-chain transaction is needed for a replay attempt."
}
```

## Normal settlement (x402)

- Approved: True · tx [`d73cc9ef3f237c69d19ef72eafcbe61acecca4572e7a8fbebcc2e2b81debdd4f`](https://stellar.expert/explorer/testnet/tx/d73cc9ef3f237c69d19ef72eafcbe61acecca4572e7a8fbebcc2e2b81debdd4f) · ledger 6386487

| Phase | Step | HTTP | Code / error |
| --- | --- | ---: | --- |
| before-restart | settle | 200 | settled |
| before-restart | replay-same-proof | 402 | nonce_already_used |
| before-restart | fresh-nonce-same-tx | 402 | tx_already_redeemed |
| after-restart | replay-same-proof | 402 | nonce_already_used |
| after-restart | fresh-nonce-same-tx | 402 | tx_already_redeemed |

Replay defence is off-chain in the x402 merchant and anchored on the single-use settlement tx hash; the registry is a WAL-mode SQLite database and the blocked state persisted across the reconnect.

## Notes

- Ephemeral testnet keypairs were generated in process memory, funded from Friendbot (testnet XLM only), and never written to disk.
- See `deploy/testnet-evidence.json` for the owner deployment. Rehearsal evidence is stored separately (`deploy/redteam-testnet-rehearsal.json`, `redteam/results/testnet_live.json`).
- The replay responses use x402's HTTP 402 with `error: nonce_already_used` / `tx_already_redeemed` (the protocol's payment-required status), matching the deterministic harness RT-05.

