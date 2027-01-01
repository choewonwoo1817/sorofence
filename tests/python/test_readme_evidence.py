"""Check published transaction links and the cost table against recorded receipts."""

import gzip
import json
import re
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TX_URL = re.compile(r"https://stellar\.expert/explorer/testnet/tx/([^) ]+)")


def recorded_steps():
    receipts = {}
    paths = [p for p in (ROOT / "deploy").glob("*-onchain-*.json") if p.name != "current-onchain-proof.json"]
    assert len(paths) == 6
    for path in paths:
        proof = json.loads(path.read_text(encoding="utf-8"))
        for group in [proof, *(x for x in proof.values() if isinstance(x, dict))]:
            for step in group.get("steps", []):
                tx = step["tx_hash"]
                assert step["status"] == "SUCCESS"
                assert step["explorer_url"] == f"https://stellar.expert/explorer/testnet/tx/{tx}"
                receipts[tx] = step
    from stellar_sdk import Network, TransactionEnvelope, xdr

    batch = json.loads(gzip.decompress((ROOT / "docs/batch-trial.json.gz").read_bytes()))
    for row in batch:
        tx = row["txHash"]
        envelope = TransactionEnvelope.from_xdr(row["envelopeXdr"], Network.TESTNET_NETWORK_PASSPHRASE)
        assert envelope.hash_hex() == tx and row["status"] == "SUCCESS"
        data = envelope.to_xdr_object().v1.tx.ext.soroban_data
        if data is not None:
            receipts[tx] = {
                "fee_charged_stroops": xdr.TransactionResult.from_xdr(row["resultXdr"]).fee_charged.int64,
                "cpu_insns": data.resources.instructions.uint32,
            }
    return receipts


def test_all_readme_transaction_links_match_complete_receipt_hashes():
    receipts = recorded_steps()
    payment = json.loads((ROOT / "deploy/x402-capability-proof.json").read_bytes())
    archived = json.loads(gzip.decompress((ROOT / "docs/x402-capability-xdr.json.gz").read_bytes()))
    assert len(archived) == 6
    assert payment["settlement_tx"] == payment["transactions"][-1]
    for row, record in zip(payment["transactions"], archived, strict=True):
        digest = row["hash"]
        assert re.fullmatch(r"[0-9a-f]{64}", digest) and digest not in receipts
        assert (digest, row["ledger"], "SUCCESS") == (record["txHash"], record["ledger"], record["status"])
        assert row["explorer"] == f"https://stellar.expert/explorer/testnet/tx/{digest}"
        receipts[digest] = row
    rehearsal = json.loads((ROOT / "deploy/redteam-testnet-rehearsal.json").read_text(encoding="utf-8"))
    failed, = (r for r in rehearsal["scenarios"] if r["id"] == "non-owner-policy-change")
    assert failed["error_code"] == "transaction ended with status FAILED"
    assert failed["explorer_url"] == f"https://stellar.expert/explorer/testnet/tx/{failed['tx_hash']}"
    assert failed["tx_hash"] not in receipts
    assert failed["explorer_url"] in (ROOT / "README.md").read_text(encoding="utf-8")
    receipts[failed["tx_hash"]] = failed
    for filename in ("README.md", "README.ko.md"):
        text = (ROOT / filename).read_text(encoding="utf-8")
        links = TX_URL.findall(text)
        assert links, filename
        assert payment["receipt"]["transaction"] == payment["settlement_tx"]["hash"] in links
        assert not set(links).difference(receipts), filename


def test_cost_table_matches_charged_fees_and_declared_instructions():
    receipts = recorded_steps()
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    block = text.split("| Operation | Outcome | Measured Fee | Instruction budget | Testnet Tx |", 1)[1]
    rows = block.strip().split("\n\n", 1)[0].splitlines()[1:]
    assert len(rows) >= 8
    assert any("12-bit, single MSM" in row and "Proof verification" in row for row in rows)
    assert any("16-bit, single MSM" in row and "Payment" in row for row in rows)
    for row in rows:
        _, _, _, fee, instructions, link, _ = row.split("|")
        tx, = TX_URL.findall(link)
        receipt = receipts[tx]
        charged = receipt["fee_charged_stroops"]
        assert f"{charged:,} stroops" in fee
        assert f"{Decimal(charged) / 10_000_000:.4f} XLM" in fee
        assert int(instructions.replace(",", "")) == receipt["cpu_insns"]


def _contract_ids(value):
    if isinstance(value, dict):
        if isinstance(value.get("contract_id"), str):
            yield value["contract_id"]
        for child in value.values():
            yield from _contract_ids(child)
    elif isinstance(value, list):
        for child in value:
            yield from _contract_ids(child)


def test_readme_contract_links_and_smart_account_simulations():
    deployments = {
        path.stem: json.loads(path.read_text(encoding="utf-8"))
        for path in (ROOT / "deploy").glob("*.json")
    }
    known = set(_contract_ids(deployments))
    for filename in ("README.md", "README.ko.md"):
        text = (ROOT / filename).read_text(encoding="utf-8")
        links = re.findall(r"https://stellar\.expert/explorer/testnet/contract/([^) ]+)", text)
        assert deployments["testnet-evidence"]["contract_id"] in links
        assert set(links) <= known, filename
        for feature, section in [("canary", "smart_account"), ("passkey", "smart_account_v2")]:
            account = deployments[f"{feature}-onchain-proof"][section]
            count = len(account["rejected_simulations"])
            label = f"거절 시뮬레이션 {count}건" if filename == "README.ko.md" else f"{count} rejected simulations"
            rows = [line for line in text.splitlines() if line.startswith("|") and account["contract_id"] in line]
            assert any(label in row for row in rows), (filename, section)


def test_canary_followup_denial_is_a_separate_transaction_in_the_next_ledger():
    steps = recorded_steps()
    trigger = steps["ad91fa6c52af99a3874b9147c87a7687c3cde2202300926020947b8d71699e7c"]
    followup = steps["a10baa6ffa128c886e25c1c5ad1f68e41bd68082626364409dd8543be83e31e0"]
    assert followup["ledger"] == trigger["ledger"] + 1
    assert followup["fee_charged_stroops"] == 9953
    text = (ROOT / "README.ko.md").read_text(encoding="utf-8")
    assert trigger["explorer_url"] in text and followup["explorer_url"] in text


def test_verification_scope_matches_recorded_inventory():
    from console.verification import _live_records

    expected = {}
    for name, record in _live_records(ROOT):
        filename = name.split(".", 1)[0] + ".json"
        tx_count, owners = expected.get(filename, (0, 0))
        expected[filename] = (
            tx_count + len(record["transactions"]),
            owners + int(not record["skip_get_config"]),
        )

    text = (ROOT / "README.md").read_text(encoding="utf-8")
    table = text.split("| Evidence file | Transactions | Vault owners |", 1)[1].strip().split("\n\n", 1)[0]
    rows = table.splitlines()[1:]
    assert len(rows) == len(expected) + 1
    tx_total = owner_total = 0
    for row in rows[:-1]:
        _, link, transactions, owners, _ = row.split("|")
        filename, = re.findall(r"\]\(deploy/([a-z0-9-]+\.json)\)", link)
        assert (int(transactions), int(owners)) == expected.pop(filename)
        tx_total += int(transactions)
        owner_total += int(owners)
    assert not expected
    assert (tx_total, owner_total) == (137, 8)
    assert rows[-1] == f"| **Total** | **{tx_total}** | **{owner_total}** |"


def test_judge_results_distinguish_payment_events_from_transaction_counts():
    text = (ROOT / "docs/TEST_RESULTS.md").read_text(encoding="utf-8")
    table = text.split("| Evidence | Records | Interpretation |", 1)[1].strip().split("\n\n", 1)[0]
    records = {}
    for line in table.splitlines()[1:]:
        _, link, count, meaning, _ = line.split("|")
        path, = re.findall(r"\]\(\.\./([a-z0-9_./-]+\.json)\)", link)
        assert path not in records
        records[path] = (int(count), meaning.strip())

    def evidence(path, key):
        data = json.loads((ROOT / path).read_text(encoding="utf-8"))
        count, description = records.pop(path)
        rows = data["x402"][key] if key == "scenarios" else data[key]
        assert len(rows) == count
        return data, description

    vault, description = evidence("deploy/testnet-evidence.json", "transactions")
    assert vault["status"] == "DEPLOYED" and "`DEPLOYED`" in description
    events, description = evidence("console/owner-spend-events.json", "receipts")
    assert events["contract_id"] == vault["contract_id"]
    spends = [tx["hash"] for tx in vault["transactions"] if tx["kind"] == "spend"]
    assert sorted(spends) == sorted(row["hash"] for row in events["receipts"])
    approvals = sum(row["decision"] == "SpendApproved" for row in events["receipts"])
    denials = sum(row["decision"] == "SpendDenied" for row in events["receipts"])
    assert approvals + denials == len(spends)
    assert f"{approvals} approvals and {denials} denials" in description

    session, description = evidence("deploy/x402-session-evidence.json", "scenarios")
    assert session["contract_id"] != vault["contract_id"]
    purchases = session["x402"]["scenarios"]
    settled = sum(row["http_status"] == 200 and row["receipt"]["approved"] is True for row in purchases)
    refused = sum(row["http_status"] == 403 and row["receipt"]["approved"] is False for row in purchases)
    assert settled + refused == len(purchases)
    assert f"{settled} settlements and {refused} policy denials" in description
    replays = sum(len(row.get("replay", [])) for row in purchases)
    assert f"excludes {replays} replay checks" in description

    quorum, _ = evidence("deploy/registry-quorum-onchain-proof.json", "steps")
    recovery, _ = evidence("deploy/registry-immune-onchain-proof.json", "steps")
    registry_id = quorum["contracts"]["immune_registry"]["contract_id"]
    assert registry_id != recovery["contracts"]["immune_registry"]["contract_id"]
    assert quorum["quorum"] == 2 and quorum["steps"][-1]["outcome"] == "DENIED:ImmuneBlocked"
    assert [row["outcome"] for row in recovery["steps"][-2:]] == ["THREAT_CLEARED", "APPROVED"]
    assert not records


def test_judge_guides_link_to_existing_local_artifacts():
    for name in ("README.md", "README.ko.md", "AGENTS.md", "SUBMISSION_CHECKLIST.md",
                 "docs/FRAMEWORK.md", "docs/RESEARCH_BASIS.md", "docs/SECURITY.md"):
        page = ROOT / name
        for link in re.findall(r"\]\(([^ )#]+)", page.read_text(encoding="utf-8")):
            if ":" not in link:
                assert (page.parent / link).exists(), (name, link)


def test_docker_quickstarts_bind_the_demo_to_loopback():
    for name in ("Dockerfile", "README.md", "README.ko.md", "AGENTS.md", "SUBMISSION_CHECKLIST.md"):
        lines = (ROOT / name).read_text(encoding="utf-8").splitlines()
        examples = [line for line in lines if "docker run " in line and "-p " in line]
        assert examples and all("-p 127.0.0.1:8787:8787 " in line for line in examples), name


def test_demo_navigation_matches_the_published_records():
    page = (ROOT / "docs/index.html").read_text(encoding="utf-8")
    trial = (ROOT / "docs/FIELD_TRIAL.md").read_text(encoding="utf-8")
    source = re.search(r"https://github\.com/Dexter-DAO/dexter-x402-sdk/blob/[0-9a-f]{40}/FINDINGS-[\w-]+\.md", trial)
    assert source and source.group() in page
    assert "/docs/BATCH_TRIAL.md" in page and "assets/order-demo.mp4" in page
    sections = re.findall(r'<section id="([^"]+)">', page)
    assert sections[:2] == ["race", "comparison"] and sections[-1] == "film"
    for asset in ("recover.mjs", "route-cost.mjs", "worker-race.json"):
        assert f'"{asset}"' in page and (ROOT / "docs" / asset).is_file()
    assert all(f'id="{name}"' in page for name in ("recover-race", "saved-race", "costs"))
    assert len(sections) == len(set(sections))
    assert all(not label[:2].isdigit() for label in re.findall(r'<section id="[^"]+">\s*<small>([^<]+)', page))
    for link in re.finditer(r'<a href="#([\w-]+)">[^<]*([↑↓])</a>', page):
        target, arrow = link.groups()
        assert target in sections
        assert (page.index(f'<section id="{target}">') > link.start()) == (arrow == "↓"), target
    assert '<a href="live.html#desk">' in page
    assert "Back to the comparison ↑" in page
    for filename in ("README.md", "README.ko.md"):
        text = (ROOT / filename).read_text(encoding="utf-8")
        assert text.count("docs/assets/judge-overview.png") == 1
        assert "verify-capability-payment.py --optimized" in text


def test_offline_order_commands_match_in_both_languages():
    commands = [line.removeprefix('"$python" ') for line in (ROOT / "verify.sh").read_text().splitlines()
                if line.startswith(('"$python" scripts/', '"$python" trials/', '"$python" -I '))]
    assert len(commands) == len(set(commands)) == 18
    assert commands[:2] == ["trials/agent-pair/verify.py", "trials/agent-pair/market.py"]
    assert {"scripts/merchant-desk.py", "scripts/verify-translation.py", "scripts/verify-public-report.py",
            "scripts/verify-parcel.py"} <= set(commands)
    windows = (ROOT / "README.md").read_text(encoding="utf-8").split('```powershell', 1)[1].split('```', 1)[0]
    assert windows.strip().splitlines() == ["python " + cmd for cmd in commands]
    for path in ("README.ko.md", "SUBMISSION_CHECKLIST.md"):
        lines = (ROOT / path).read_text(encoding="utf-8").splitlines()
        assert all(any(line.split("#")[0].strip() == "python3 " + cmd for line in lines) for cmd in commands), path
