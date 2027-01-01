import { TestnetRecords } from "./TestnetRecords";
import { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, Cpu, Fingerprint, KeyRound, Lock, Play, RotateCcw, ShieldAlert, ShieldCheck } from "lucide-react";
import { endpoints, type CanaryProof, type PasskeyProof, type PrivateBudgetProof, type BudgetProofResponse, type RegistryProof } from "../api";
import { matchesBudgetRequest } from "../paymentDisplay";
import type { Lang } from "../i18n";
import { formatXlm, shortId } from "../i18n";
import { Badge, Callout, ExternalLink, KeyValue, Panel, Spinner, type BadgeTone } from "./primitives";

const P256_N = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
const P256_HALF_N = P256_N >> 1n;

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function normalizeLowS64(raw64: Uint8Array): Uint8Array {
  const r = raw64.slice(0, 32);
  let s = BigInt("0x" + bytesToHex(raw64.slice(32, 64)));
  if (s > P256_HALF_N) s = P256_N - s;
  const sHex = s.toString(16).padStart(64, "0");
  const out = new Uint8Array(64);
  out.set(r, 0);
  for (let i = 0; i < 32; i += 1) {
    out[32 + i] = parseInt(sHex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function derEcdsaToLowS64(der: Uint8Array): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) throw new Error("invalid ASN.1 DER signature");
  let offset = 2;
  if (der[1] & 0x80) offset = 2 + (der[1] & 0x7f);
  if (der[offset] !== 0x02) throw new Error("missing r integer");
  const rLen = der[offset + 1];
  const rBytes = der.slice(offset + 2, offset + 2 + rLen);
  offset = offset + 2 + rLen;
  if (der[offset] !== 0x02) throw new Error("missing s integer");
  const sLen = der[offset + 1];
  const sBytes = der.slice(offset + 2, offset + 2 + sLen);

  const pad32 = (src: Uint8Array): Uint8Array => {
    const trimmed = src.length > 32 ? src.slice(src.length - 32) : src;
    const out = new Uint8Array(32);
    out.set(trimmed, 32 - trimmed.length);
    return out;
  };
  const raw = new Uint8Array(64);
  raw.set(pad32(rBytes), 0);
  raw.set(pad32(sBytes), 32);
  return normalizeLowS64(raw);
}

interface PasskeyDemoResult {
  mode: "webauthn" | "webcrypto-p256";
  verified: boolean;
  sec1PubkeyHex: string;
  signatureLowSHex: string;
}

interface ArenaStage {
  id: string;
  layer: string;
  title: string;
  titleKo: string;
  verdict: string;
  outcomeTone: BadgeTone;
  xlmMoved: string;
  feeLabel: string;
  detail: string;
  detailKo: string;
  txHash: string | null;
  explorerUrl: string | null;
  ledger: number | null;
}

export function AttackArenaView({ lang }: { lang: Lang }) {
  const [passkeyReport, setPasskeyReport] = useState<PasskeyProof | null>(null);
  const [canaryReport, setCanaryReport] = useState<CanaryProof | null>(null);
  const [budgetReport, setBudgetReport] = useState<PrivateBudgetProof | null>(null);
  const [registryReport, setRegistryReport] = useState<RegistryProof | null>(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [activeStep, setActiveStep] = useState<number>(5);
  const [simulateOmission, setSimulateOmission] = useState(false);
  const [zkLimit, setZkLimit] = useState<number>(100);
  const [zkSpent, setZkSpent] = useState<number>(40);
  const [zkAmount, setZkAmount] = useState<number>(50);
  const [zkBusy, setZkBusy] = useState(false);
  const [zkRes, setZkRes] = useState<BudgetProofResponse | null>(null);
  const [zkErr, setZkErr] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [passkeyRes, setPasskeyRes] = useState<PasskeyDemoResult | null>(null);
  const [passkeyErr, setPasskeyErr] = useState(false);
  const passkeyIpHost = /^\d+\.\d+\.\d+\.\d+$/.test(window.location.hostname) || window.location.hostname.includes(":");
  const passkeyLoopback = ["127.0.0.1", "[::1]"].includes(window.location.hostname);
  const [missing, setMissing] = useState<string[]>([]);
  const timersRef = useRef<number[]>([]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [passkeyResult, canaryResult, budgetResult, registryResult] = await Promise.allSettled([
          endpoints.passkeyProof(),
          endpoints.canaryProof(),
          endpoints.privateBudgetProof(),
          endpoints.registryProof(),
        ]);
        if (cancelled) return;
        if (passkeyResult.status === "fulfilled") setPasskeyReport(passkeyResult.value);
        if (canaryResult.status === "fulfilled") setCanaryReport(canaryResult.value);
        if (budgetResult.status === "fulfilled") setBudgetReport(budgetResult.value);
        if (registryResult.status === "fulfilled") setRegistryReport(registryResult.value);
        const reports = [canaryResult, passkeyResult, budgetResult, registryResult];
        const labels = ["Canary", "Passkey", "Private budget", "Registry"];
        setMissing(reports.flatMap((r, i) => r.status === "fulfilled" && r.value.available ? [] : [labels[i]]));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
      timersRef.current.forEach((id) => window.clearTimeout(id));
    };
  }, []);

  const runZkProver = async (limitUnits: number, spentBefore: number, spendAmt: number) => {
    setZkLimit(limitUnits);
    setZkSpent(spentBefore);
    setZkAmount(spendAmt);
    setZkBusy(true);
    setZkRes(null);
    setZkErr(false);
    try {
      const res = await endpoints.provePrivateBudget({
        limit_units: limitUnits,
        spent_before_units: spentBefore,
        spend_amount_units: spendAmt,
      });
      if (!matchesBudgetRequest(res, limitUnits, spentBefore, spendAmt)) {
        setZkErr(true);
        return;
      }
      setZkRes(res);
    } catch {
      setZkErr(true);
    } finally {
      setZkBusy(false);
    }
  };

  const runWebCryptoP256Demo = async () => {
    setPasskeyBusy(true);
    setPasskeyRes(null);
    setPasskeyErr(false);
    try {
      const kp = await window.crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      );
      const rawPub = new Uint8Array(await window.crypto.subtle.exportKey("raw", kp.publicKey));
      const payload = new Uint8Array(32);
      window.crypto.getRandomValues(payload);
      const prefix = new TextEncoder().encode("SF_PASSKEY_V1");
      const msg = new Uint8Array(prefix.length + payload.length);
      msg.set(prefix, 0);
      msg.set(payload, prefix.length);

      const rawSig = new Uint8Array(
        await window.crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, msg),
      );
      const lowSSig = normalizeLowS64(rawSig);
      const verified = await window.crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        kp.publicKey,
        lowSSig,
        msg,
      );
      setPasskeyRes({
        mode: "webcrypto-p256",
        verified,
        sec1PubkeyHex: bytesToHex(rawPub),
        signatureLowSHex: bytesToHex(lowSSig),
      });
    } catch {
      setPasskeyErr(true);
    } finally {
      setPasskeyBusy(false);
    }
  };

  const runHardwarePasskeyDemo = async () => {
    setPasskeyBusy(true);
    setPasskeyRes(null);
    setPasskeyErr(false);
    try {
      if (passkeyIpHost || !window.isSecureContext || typeof window.PublicKeyCredential === "undefined" || !navigator.credentials) {
        throw new Error("WebAuthn navigator.credentials not supported in this browser — use WebCrypto P-256 mode.");
      }
      const userId = new Uint8Array(16);
      window.crypto.getRandomValues(userId);
      const regChallenge = new Uint8Array(32);
      window.crypto.getRandomValues(regChallenge);

      const cred = (await navigator.credentials.create({
        publicKey: {
          challenge: regChallenge,
          rp: { name: "SoroFence SmartAccount", id: window.location.hostname || "localhost" },
          user: { id: userId, name: "owner@sorofence.local", displayName: "SoroFence Vault Owner" },
          pubKeyCredParams: [{ type: "public-key", alg: -7 }], // ES256 (NIST P-256 / secp256r1)
          authenticatorSelection: { userVerification: "required" },
          timeout: 30000,
        },
      })) as PublicKeyCredential | null;
      if (!cred) throw new Error("Passkey registration cancelled.");

      const attResp = cred.response as AuthenticatorAttestationResponse;
      const spki = attResp.getPublicKey?.();
      if (!spki) throw new Error("Browser did not expose SPKI public key; try Chrome/Edge/Safari.");
      const imported = await window.crypto.subtle.importKey(
        "spki",
        spki,
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["verify"],
      );
      const rawPub = new Uint8Array(await window.crypto.subtle.exportKey("raw", imported));

      const signChallenge = new Uint8Array(32);
      window.crypto.getRandomValues(signChallenge);
      const assertion = (await navigator.credentials.get({
        publicKey: {
          challenge: signChallenge,
          allowCredentials: [{ id: cred.rawId, type: "public-key" }],
          userVerification: "required",
          timeout: 30000,
        },
      })) as PublicKeyCredential | null;
      if (!assertion) throw new Error("Passkey assertion cancelled.");

      const assertResp = assertion.response as AuthenticatorAssertionResponse;
      const authData = new Uint8Array(assertResp.authenticatorData);
      const clientHash = new Uint8Array(await window.crypto.subtle.digest("SHA-256", assertResp.clientDataJSON));
      const signedPreimage = new Uint8Array(authData.length + clientHash.length);
      signedPreimage.set(authData, 0);
      signedPreimage.set(clientHash, authData.length);

      const lowSSig = derEcdsaToLowS64(new Uint8Array(assertResp.signature));
      const verified = await window.crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        imported,
        lowSSig as unknown as BufferSource,
        signedPreimage,
      );
      setPasskeyRes({
        mode: "webauthn",
        verified,
        sec1PubkeyHex: bytesToHex(rawPub),
        signatureLowSHex: bytesToHex(lowSSig),
      });
    } catch {
      setPasskeyErr(true);
    } finally {
      setPasskeyBusy(false);
    }
  };

  const stages: ArenaStage[] = useMemo(() => {
    const p8Steps = passkeyReport?.policy_v8?.steps ?? [];
    const sa2Steps = passkeyReport?.smart_account_v2?.steps ?? [];
    const p7Steps = canaryReport?.policy_v7?.steps ?? [];

    const byId = (
      list: Array<{ id: string; outcome: string; tx_hash: string; explorer_url: string; ledger: number; fee_charged_stroops: number | null }>,
      id: string,
    ) => list.find((s) => s.id === id);

    const merkleDeny = byId(p8Steps, "v8-03-merkle-rogue-denied");
    const cosignDeny = byId(p8Steps, "v8-05-tier2-missing-cosign");
    const cosignReplay = byId(p8Steps, "v8-07-tier2-cosign-replayed");
    const canaryHit = byId(p7Steps, "v7-03-canary-trap");
    const frozenReal = byId(p7Steps, "v7-04-frozen-real");
    const webauthnGrant = byId(sa2Steps, "sa-v8-02-webauthn-add-session");
    const passkeyPause = byId(sa2Steps, "sa-v8-04-passkey-emergency-pause");
    if (merkleDeny?.outcome !== "DENIED:MerkleProofInvalid" ||
        cosignDeny?.outcome !== "DENIED:CosignerRequired" ||
        cosignReplay?.outcome !== "DENIED:CosignerReplayed" ||
        canaryHit?.outcome !== "DENIED:CanaryTriggered" ||
        frozenReal?.outcome !== "DENIED:AgentQuarantined" ||
        webauthnGrant?.outcome !== "AUTHORIZED_BY___check_auth(WebAuthn_secp256r1)" ||
        passkeyPause?.outcome !== "AUTHORIZED_BY___check_auth(PasskeyP256_secp256r1)") return [];
    return [
      {
        id: "stage-1-merkle",
        layer: "1 · Merchant allowlist",
        title: "The merchant did not match the allowlist proof",
        titleKo: "허용 목록 증명과 결제 대상이 일치하지 않아 거절",
        verdict: "DENIED · MerkleProofInvalid",
        outcomeTone: "err",
        xlmMoved: "0 XLM",
        feeLabel: merkleDeny?.fee_charged_stroops != null ? `${merkleDeny.fee_charged_stroops.toLocaleString()} stroops` : "—",
        detail:
          "The policy stores a 32-byte root for four merchants. The payment transaction still identifies its destination.",
        detailKo: "가맹점 네 곳의 목록을 32바이트 루트로 저장합니다. 거래에는 결제 대상이 표시됩니다.",
        txHash: merkleDeny?.tx_hash ?? null,
        explorerUrl: merkleDeny?.explorer_url ?? null,
        ledger: merkleDeny?.ledger ?? null,
      },
      {
        id: "stage-2-cosign",
        layer: "2 · Payment co-signature",
        title: "A 3 XLM payment requires a fresh co-signature",
        titleKo: "3 XLM을 결제하려면 새 공동 서명이 필요합니다",
        verdict: "DENIED · CosignerRequired / CosignerReplayed",
        outcomeTone: "warn",
        xlmMoved: "0 XLM",
        feeLabel:
          cosignDeny?.fee_charged_stroops != null && cosignReplay?.fee_charged_stroops != null
            ? `${cosignDeny.fee_charged_stroops.toLocaleString()} / ${cosignReplay.fee_charged_stroops.toLocaleString()} stroops`
            : "—",
        detail:
          "An Ed25519 co-signature authorizes one payment for a specific contract, agent, merchant, amount, intent and expiry. The vault records its use and rejects a second attempt.",
        detailKo: "Ed25519 공동 서명은 계약, 에이전트, 가맹점, 금액, 구매 목적과 만료 시각이 일치하는 결제 한 건에만 유효합니다. 금고는 사용 기록을 남기고 같은 서명을 다시 받으면 거절합니다.",
        txHash: cosignReplay?.tx_hash ?? cosignDeny?.tx_hash ?? null,
        explorerUrl: cosignReplay?.explorer_url ?? cosignDeny?.explorer_url ?? null,
        ledger: cosignReplay?.ledger ?? cosignDeny?.ledger ?? null,
      },
      {
        id: "stage-3-canary",
        layer: "3 · Canary grant",
        title: "Decoy capability touched once → 0 XLM moved + instant 1-ledger quarantine",
        titleKo: "미끼 카나리 capability 1회 접촉 → 0 XLM 출금 + 같은 거래에서 온체인 격리",
        verdict: "DENIED · CanaryTriggered → AUTO-QUARANTINED",
        outcomeTone: "err",
        xlmMoved: "0 XLM",
        feeLabel: canaryHit?.fee_charged_stroops != null ? `${canaryHit.fee_charged_stroops.toLocaleString()} stroops` : "—",
        detail:
          "The recorded Soroban transaction committed a denial receipt and quarantined the agent together.",
        detailKo: "이 소로반 거래는 결제 거절 영수증과 에이전트 격리를 함께 기록했습니다.",
        txHash: canaryHit?.tx_hash ?? null,
        explorerUrl: canaryHit?.explorer_url ?? null,
        ledger: canaryHit?.ledger ?? null,
      },
      {
        id: "stage-4-frozen",
        layer: "4 · Agent quarantine",
        title: "Even legitimate allowlisted capabilities are atomically frozen",
        titleKo: "정상 허용 가맹점용 합법 capability까지 온체인 자동 동결",
        verdict: "DENIED · AgentQuarantined",
        outcomeTone: "err",
        xlmMoved: "0 XLM",
        feeLabel: frozenReal?.fee_charged_stroops != null ? `${frozenReal.fee_charged_stroops.toLocaleString()} stroops` : "—",
        detail:
          "Zero off-chain watcher needed. Every subsequent spend fails closed on-chain until the human owner triages and clears quarantine.",
        detailKo: "외부 감시 서버 없이 온체인에서 자동 차단. 오너가 사고 조사 후 해제할 때까지 모든 지출이 동결됩니다.",
        txHash: frozenReal?.tx_hash ?? null,
        explorerUrl: frozenReal?.explorer_url ?? null,
        ledger: frozenReal?.ledger ?? null,
      },
      {
        id: "stage-5-passkey",
        layer: "5 · Passkey authorization",
        title: "A software P-256 key authorized an emergency pause",
        titleKo: "소프트웨어 P-256 키로 긴급 정지 승인",
        verdict: "AUTHORIZED · secp256r1_verify (__check_auth)",
        outcomeTone: "ok",
        xlmMoved: "0 XLM",
        feeLabel:
          passkeyPause?.fee_charged_stroops != null
            ? `${passkeyPause.fee_charged_stroops.toLocaleString()} stroops (pause)`
            : "—",
        detail:
          "The linked transaction paused the account. A separate software-generated WebAuthn assertion authorized the session key.",
        detailKo: "아래 거래에서 계정을 정지했습니다. 세션 키 발급은 소프트웨어로 생성한 WebAuthn 서명을 사용한 별도 거래입니다.",
        txHash: passkeyPause?.tx_hash ?? webauthnGrant?.tx_hash ?? null,
        explorerUrl: passkeyPause?.explorer_url ?? webauthnGrant?.explorer_url ?? null,
        ledger: passkeyPause?.ledger ?? webauthnGrant?.ledger ?? null,
      },
    ];
  }, [passkeyReport, canaryReport]);

  const launchSimulation = () => {
    timersRef.current.forEach((id) => window.clearTimeout(id));
    timersRef.current = [];
    setRunning(true);
    setSimulateOmission(false);
    setActiveStep(0);
    for (let i = 1; i <= 5; i++) {
      const tid = window.setTimeout(() => {
        setActiveStep(i);
        if (i === 5) setRunning(false);
      }, i * 650);
      timersRef.current.push(tid);
    }
  };

  const resetArena = () => {
    timersRef.current.forEach((id) => window.clearTimeout(id));
    timersRef.current = [];
    setRunning(false);
    setActiveStep(0);
    setSimulateOmission(false);
  };

  const auditEntries = passkeyReport?.policy_v8?.audit_chain_entries ?? [];
  const auditHead = passkeyReport?.policy_v8?.audit_head_hex ?? "";
  const auditSeq = passkeyReport?.policy_v8?.audit_head_seq ?? 0;
  const verification = passkeyReport?.policy_v8?.audit_chain_verification;
  const omission = passkeyReport?.policy_v8?.audit_chain_tamper_omit_proof;
  const auditMatched = verification?.ok === true && verification.computed_head === auditHead &&
    verification.verified_entries === auditSeq && auditSeq > 0 && auditEntries.length === auditSeq;
  const displayedEntries = simulateOmission ? auditEntries.slice(1) : auditEntries;

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <div className="kicker">
            {lang === "ko"
              ? "Stellar 테스트넷 · 저장된 거래 기록"
              : "Stellar Testnet · Recorded transactions"}
          </div>
          <h1 className="page-title">{lang === "ko" ? "결제 정책 시연" : "Payment policy walkthrough"}</h1>
          <p className="page-sub">
            {lang === "ko"
              ? "다섯 단계로 저장된 거래와 정책 판정을 살펴봅니다. 다시 보기 버튼은 새 거래를 전송하지 않습니다."
              : "Follow five examples of how the policy handled payment requests. Replay shows recorded decisions without sending new transactions."}
          </p>
        </div>
        <div className="page-actions" style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <button type="button" className="btn primary" onClick={launchSimulation} disabled={running || !stages.length}>
            <Play size={14} />
            <span>
              {running
                ? lang === "ko"
                  ? "기록 재생 중…"
                  : "Replaying…"
                : lang === "ko"
                  ? "다섯 단계 다시 보기"
                  : "Replay five steps"}
            </span>
          </button>
          <button type="button" className="btn" disabled={!auditMatched || omission?.ok !== false || omission.error !== "sequence_gap"} onClick={() => setSimulateOmission((v) => !v)}>
            <AlertTriangle size={14} />
            <span>
              {simulateOmission
                ? lang === "ko"
                  ? "원본 기록 보기"
                  : "Show original record"
                : lang === "ko"
                  ? "첫 항목을 제외한 기록 보기"
                  : "Show record without first entry"}
            </span>
          </button>
          <button type="button" className="btn" onClick={resetArena} disabled={running}>
            <RotateCcw size={14} />
            <span>{lang === "ko" ? "초기화" : "Reset"}</span>
          </button>
        </div>
      </header>
      <TestnetRecords lang={lang} />

      {missing.length > 0 && <Callout tone="warn">{lang === "ko" ? "불러올 수 없는 기록" : "Records unavailable"} · {missing.join(", ")}</Callout>}

      <div className="stat-strip cols-4">
        <div className="stat-cell">
          <div className="stat-label">{lang === "ko" ? "다시 보기 중 송금액" : "Sent during replay"}</div>
          <div className="stat-value" style={{ color: "var(--ok)" }}>
            0 XLM
          </div>
          <div className="stat-sub">{lang === "ko" ? "저장된 기록만 조회" : "Read-only playback"}</div>
        </div>
        <div className="stat-cell">
          <div className="stat-label">{lang === "ko" ? "평문 가맹점 수" : "Plaintext merchants"}</div>
          <div className="stat-value">{passkeyReport?.policy_v8?.plaintext_allowed_merchants_count ?? "—"}</div>
          <div className="stat-sub">{lang === "ko" ? "허용 목록의 평문 항목 수" : "Plaintext entries in the allowlist"}</div>
        </div>
        <div className="stat-cell">
          <div className="stat-label">{lang === "ko" ? "Passkey 듀얼 커브" : "Dual-Curve __check_auth"}</div>
          <div className="stat-value">P-256 + Ed25519</div>
          <div className="stat-sub">{lang === "ko" ? "스마트 계정 기록" : "Smart account records"}</div>
        </div>
        <div className="stat-cell">
          <div className="stat-label">{lang === "ko" ? "O(1) 감사 체인 상태" : "O(1) Audit Chain"}</div>
          <div
            className="stat-value"
            style={{
              color: simulateOmission
                ? "var(--err)"
                : auditMatched
                  ? "var(--ok)"
                  : "var(--muted)",
            }}
          >
            {simulateOmission
              ? "RECORDED GAP"
              : auditMatched
                ? `VERIFIED #${auditSeq}`
                : "UNAVAILABLE"}
          </div>
          <div className="stat-sub mono">
            {simulateOmission ? "sequence_gap (entry #1 omitted)" : shortId(auditHead, 10, 8)}
          </div>
        </div>
      </div>

      <Panel
        title={lang === "ko" ? "1. 거래 성공과 결제 승인의 차이" : "1. Did the payment go through?"}
        sub={lang === "ko" ? "아래 사례는 서로 다른 테스트넷 거래입니다." : "Each example comes from a separate Testnet transaction."}
      >
        {lang === "ko"
          ? "거래가 성공해도 결제는 거절될 수 있습니다. 영수증의 판정과 송금액을 확인하세요. 거래 수수료는 송금액과 별개입니다."
          : "A successful transaction can record a denied payment. Check the receipt and the amount transferred. Transaction fees are separate."}
      </Panel>

      <Panel
        title={lang === "ko" ? "2. 결제 정책 판정" : "2. Payment decisions"}
        sub={
          lang === "ko"
            ? "각 단계의 링크에서 해당 거래의 원장 번호와 결과를 확인하세요."
            : "Open a transaction link to compare the ledger and outcome with the recorded example."
        }
        actions={
          <Badge tone={stages.length > 0 && activeStep >= 5 ? "ok" : "info"}>
            {stages.length ? activeStep : 0} / 5 {lang === "ko" ? "단계 표시" : "steps shown"}
          </Badge>
        }
      >
        {loading ? (
          <Spinner label={lang === "ko" ? "기록을 불러오는 중…" : "Loading recorded transactions…"} />
        ) : stages.length === 0 ? (
          <Callout tone="warn">{lang === "ko" ? "거래 기록과 판정 결과가 일치할 때 다섯 사례를 표시합니다." : "The five examples require matching transaction records."}</Callout>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
            {stages.map((st, idx) => {
              const revealed = idx < activeStep;
              return (
                <div
                  key={st.id}
                  style={{
                    padding: "12px 14px",
                    borderRadius: "8px",
                    border: revealed
                      ? st.outcomeTone === "ok"
                        ? "1px solid rgba(74, 222, 128, 0.35)"
                        : "1px solid rgba(248, 113, 113, 0.32)"
                      : "1px solid var(--border)",
                    background: revealed ? "rgba(255, 255, 255, 0.025)" : "rgba(255, 255, 255, 0.008)",
                    opacity: revealed ? 1 : 0.42,
                    transition: "all 0.25s ease",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                      {st.outcomeTone === "ok" ? (
                        <Fingerprint size={16} color="#4ade80" />
                      ) : revealed ? (
                        <ShieldAlert size={16} color="#f87171" />
                      ) : (
                        <Lock size={15} />
                      )}
                      <span className="mono muted" style={{ fontSize: "12px" }}>
                        {lang === "ko" ? [ "1 · 가맹점 허용 목록", "2 · 결제 공동 서명", "3 · 카나리 권한", "4 · 에이전트 격리", "5 · 패스키 인증" ][stages.indexOf(st)] : st.layer}
                      </span>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                      <Badge tone={revealed ? st.outcomeTone : "neutral"}>{revealed
                        ? lang === "ko" ? st.verdict.replace("DENIED", "거절").replace("AUTHORIZED", "승인").replace("AUTO-QUARANTINED", "자동 격리") : st.verdict
                        : lang === "ko" ? "대기" : "PENDING"}</Badge>
                      <Badge tone="neutral">{st.xlmMoved}</Badge>
                      <span className="mono muted" style={{ fontSize: "11.5px" }}>
                        {st.feeLabel}
                      </span>
                    </div>
                  </div>

                  <div style={{ fontWeight: 600, marginTop: "6px", fontSize: "14px" }}>{lang === "ko" ? st.titleKo : st.title}</div>
                  <div className="muted" style={{ fontSize: "12.5px", marginTop: "3px" }}>
                    {lang === "ko" ? st.detailKo : st.detail}
                  </div>

                  {st.txHash && st.explorerUrl && (
                    <div style={{ marginTop: "6px", fontSize: "12px" }}>
                      <ExternalLink href={st.explorerUrl}>
                        <span className="mono">
                          Testnet Tx {shortId(st.txHash, 10, 8)} {st.ledger ? `(L${st.ledger})` : ""}
                        </span>
                      </ExternalLink>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </Panel>

      <Panel
        title={
          lang === "ko"
            ? "3. 감사 기록"
            : "3. Audit chain"
        }
        sub={
          lang === "ko"
            ? "저장된 검증 결과를 비교합니다. 첫 항목을 빼면 순서가 2부터 시작합니다."
            : "Compare the recorded verification results. Without the first entry, the sequence starts at 2."
        }
        actions={
          simulateOmission ? (
            <Badge tone="err">{lang === "ko" ? "순서 누락" : "sequence_gap"}</Badge>
          ) : auditMatched ? (
            <Badge tone="ok">
              <CheckCircle2 size={12} style={{ marginRight: 4 }} />
              {auditEntries.length}/{auditSeq} {lang === "ko" ? "기록상 일치" : "MATCHED IN RECORD"}
            </Badge>
          ) : (
            <Badge tone="neutral">{lang === "ko" ? "조회 불가" : "UNAVAILABLE"}</Badge>
          )
        }
      >
        <div className="kv-list" style={{ marginBottom: "12px" }}>
          <KeyValue label={`${lang === "ko" ? "온체인 헤드 (순서" : "On-Chain Head (seq"} #${auditSeq})`}>
            <code className="mono">{auditHead || "—"}</code>
          </KeyValue>
          <KeyValue label={lang === "ko" ? "검증 결과" : "Cryptographic Verification"}>
            {simulateOmission ? (
              <Badge tone="err">{omission?.detail} ({omission?.error})</Badge>
            ) : auditMatched ? (
              <Badge tone="ok">{lang === "ko" ? "기록된 검증 결과 일치" : "Recorded verification passed"}</Badge>
            ) : (
              <Badge tone="neutral">{lang === "ko" ? "온체인 증빙을 불러오지 못함" : "No on-chain proof loaded"}</Badge>
            )}
          </KeyValue>
        </div>
        {displayedEntries.length > 0 && (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{lang === "ko" ? "순서" : "SEQ"}</th>
                  <th>{lang === "ko" ? "사유" : "REASON"}</th>
                  <th>{lang === "ko" ? "금액" : "AMOUNT"}</th>
                  <th>{lang === "ko" ? "새 헤드 (SHA-256)" : "NEW HEAD (SHA-256)"}</th>
                  <th>{lang === "ko" ? "원장" : "LEDGER"}</th>
                </tr>
              </thead>
              <tbody>
                {displayedEntries.map((e) => (
                  <tr key={e.seq}>
                    <td className="mono">#{e.seq}</td>
                    <td>
                      <Badge tone={e.reason === "None" ? "ok" : "err"}>{e.reason === "None" ? "APPROVED" : e.reason}</Badge>
                    </td>
                    <td className="mono">{formatXlm(e.amount)}</td>
                    <td className="mono">{shortId(e.new_head, 12, 10)}</td>
                    <td className="mono">L{e.ledger}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {passkeyReport?.available && (
        <Panel
          title={
            lang === "ko"
              ? "4. 테스트넷 거래와 인증 시뮬레이션"
              : "4. Testnet transactions and authorization simulations"
          }
          sub={lang === "ko" ? "허용 목록, 공동 서명 및 소프트웨어로 만든 P-256 키의 거래 기록입니다." : "Allowlist, co-signature and software-generated P-256 key records."}
          actions={
            <Badge tone="ok">
              <ShieldCheck size={12} style={{ marginRight: 4 }} />
              {passkeyReport.summary?.total_txs} {lang === "ko" ? "건의 거래 기록" : "RECORDED TRANSACTIONS"}
            </Badge>
          }
        >
          <div className="kv-list" style={{ marginBottom: "12px" }}>
            {passkeyReport.policy_v8 && (
              <KeyValue label={`SoroFence policy (${passkeyReport.policy_v8.wasm.size.toLocaleString()} B · ${lang === "ko" ? "허용 목록 비공개" : "no plaintext allowlist"})`}>
                <ExternalLink href={passkeyReport.policy_v8.explorer_url}>
                  <span className="mono">{passkeyReport.policy_v8.contract_id}</span>
                </ExternalLink>
              </KeyValue>
            )}
            {passkeyReport.smart_account_v2 && (
              <KeyValue label={`SoroFenceSmartAccount (${passkeyReport.smart_account_v2.wasm.size.toLocaleString()} B · WebAuthn P-256 + Ed25519)`}>
                <ExternalLink href={passkeyReport.smart_account_v2.explorer_url}>
                  <span className="mono">{passkeyReport.smart_account_v2.contract_id}</span>
                </ExternalLink>
              </KeyValue>
            )}
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{lang === "ko" ? "컨트랙트" : "CONTRACT"}</th>
                  <th>{lang === "ko" ? "검증 단계" : "PROOF STEP"}</th>
                  <th>{lang === "ko" ? "결과" : "OUTCOME"}</th>
                  <th>{lang === "ko" ? "수수료 (스트룹)" : "FEE (STROOPS)"}</th>
                  <th>{lang === "ko" ? "거래 명령어 예산" : "Instruction budget"}</th>
                  <th>{lang === "ko" ? "테스트넷 거래" : "TESTNET TX"}</th>
                </tr>
              </thead>
              <tbody>
                {[
                  ...(passkeyReport.policy_v8?.steps ?? []).map((s) => ({ ...s, contractLabel: "Policy" })),
                  ...(passkeyReport.smart_account_v2?.steps ?? []).map((s) => ({ ...s, contractLabel: "SmartAccount" })),
                ].map((s) => (
                  <tr key={s.id}>
                    <td>
                      <Badge tone={s.contractLabel === "Policy" ? "info" : "ok"}>{s.contractLabel}</Badge>
                    </td>
                    <td>{s.id === "v8-01-set-merkle-root"
                      ? lang === "ko" ? "가맹점 네 곳의 허용 목록 루트 등록" : "Register the allowlist root for four merchants"
                      : s.id === "v8-02-merkle-approved"
                        ? lang === "ko" ? "등록된 가맹점에 1 XLM 결제" : "Pay 1 XLM to a listed merchant"
                        : s.id === "sa-v8-02-webauthn-add-session"
                          ? lang === "ko" ? "소프트웨어 WebAuthn 서명으로 세션 키 등록" : "Register a session key with a software-generated WebAuthn assertion"
                          : s.id === "sa-v8-04-passkey-emergency-pause"
                            ? lang === "ko" ? "소프트웨어 P-256 키로 긴급 일시정지" : "Emergency pause with a software P-256 key"
                            : s.label}</td>
                    <td>
                      <Badge tone={s.outcome.startsWith("DENIED") ? "err" : "ok"}>{s.outcome}</Badge>
                    </td>
                    <td className="mono">{s.fee_charged_stroops != null ? s.fee_charged_stroops.toLocaleString() : "—"}</td>
                    <td className="mono">{s.cpu_insns != null ? s.cpu_insns.toLocaleString() : "—"}</td>
                    <td>
                      <ExternalLink href={s.explorer_url}>
                        <span className="mono">
                          {shortId(s.tx_hash, 8, 6)} (L{s.ledger})
                        </span>
                      </ExternalLink>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {Array.isArray(passkeyReport.smart_account_v2?.rejected_simulations) &&
            passkeyReport.smart_account_v2.rejected_simulations.length > 0 && (
              <div className="kv-list">
                <p className="muted small">{lang === "ko"
                  ? "별도 시뮬레이션입니다. InvalidAction만으로는 예상 오류 코드를 확인할 수 없습니다."
                  : "Separate simulations. InvalidAction alone does not confirm the expected error code."}</p>
                {passkeyReport.smart_account_v2.rejected_simulations.map((row) => (
                  <KeyValue key={row.id} label={(lang === "ko" ? "예상 오류 · " : "Expected · ") + row.expected}>
                    <code className="mono small">{row.error}</code>
                  </KeyValue>
                ))}
              </div>
            )}
        </Panel>
      )}

      {registryReport?.available && (
        <Panel
          title={
            lang === "ko"
              ? "가맹점 공동 차단 · 신고 한 건으로 차단"
              : "Shared merchant block · one report required"
          }
          sub={lang === "ko"
            ? "B와 D의 거절 및 해제 후 D의 승인은 테스트넷 거래입니다. 명령어 수는 각 거래에 지정한 실행 예산입니다."
            : "Testnet receipts show B and D denying payment, then D approving after clearance. The instruction budget comes from each signed transaction."}
          actions={
            <Badge tone="info">
              {registryReport.steps?.length ?? 0} {lang === "ko" ? "건의 기록된 거래" : "recorded transactions"}
            </Badge>
          }
        >
          <div className="kv-list" style={{ marginBottom: "12px" }}>
            {registryReport.contracts?.immune_registry && (
              <KeyValue label={`SoroFenceImmuneRegistry (${registryReport.contracts.immune_registry.wasm_bytes.toLocaleString()} B · ${lang === "ko" ? "계약 간 공유 레지스트리" : "Cross-Contract Hub"})`}>
                <ExternalLink href={registryReport.contracts.immune_registry.explorer_url}>
                  <span className="mono">{registryReport.contracts.immune_registry.contract_id}</span>
                </ExternalLink>
              </KeyValue>
            )}
            {registryReport.authorization_simulation && (
              <KeyValue label={lang === "ko" ? "C 스마트 계정 · 인증 시뮬레이션" : "C smart account · authorization simulation"}>
                <code className="mono small">{registryReport.authorization_simulation.observed_error}</code>
                <div className="muted small">
                  {lang === "ko"
                    ? "시뮬레이션 결과는 인증 거절입니다."
                    : "The simulation rejected authorization."}
                </div>
              </KeyValue>
            )}
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{lang === "ko" ? "조직 / 컨트랙트" : "ORG / CONTRACT"}</th>
                  <th>{lang === "ko" ? "기록된 단계" : "RECORDED STEP"}</th>
                  <th>{lang === "ko" ? "결과" : "OUTCOME"}</th>
                  <th>{lang === "ko" ? "수수료 (스트룹)" : "FEE (STROOPS)"}</th>
                  <th>{lang === "ko" ? "거래 명령어 예산" : "Instruction budget"}</th>
                  <th>{lang === "ko" ? "테스트넷 거래" : "TESTNET TX"}</th>
                </tr>
              </thead>
              <tbody>
                {(registryReport.steps ?? []).map((s) => (
                  <tr key={s.id}>
                    <td>
                      <Badge tone={s.id.includes("orgA") ? "warn" : s.outcome.startsWith("DENIED") ? "err" : "ok"}>{s.org}</Badge>
                    </td>
                    <td>{s.label}</td>
                    <td>
                      <Badge tone={s.outcome.startsWith("DENIED") ? "err" : "ok"}>{s.outcome}</Badge>
                    </td>
                    <td className="mono">{s.fee_charged_stroops != null ? s.fee_charged_stroops.toLocaleString() : "—"}</td>
                    <td className="mono">{s.cpu_insns != null ? s.cpu_insns.toLocaleString() : "—"}</td>
                    <td>
                      <ExternalLink href={s.explorer_url}>
                        <span className="mono">
                          {shortId(s.tx_hash, 8, 6)} (L{s.ledger})
                        </span>
                      </ExternalLink>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {budgetReport?.available && (
        <Panel
          title={
            lang === "ko"
              ? "5. 일일 한도를 공개하지 않고 결제 검증하기"
              : "5. Verify a payment without revealing the daily limit"
          }
          sub={lang === "ko" ? "SoroFenceZKBudget · BN254 · 페더슨 커밋먼트 · 12/16비트 범위 증명" : "SoroFenceZKBudget · BN254 · Pedersen commitment · 12/16-bit range proofs"}
          actions={
            <Badge tone="ok">
              <Cpu size={12} style={{ marginRight: 4 }} />
              {budgetReport.steps?.length} {lang === "ko" ? "건의 BN254 거래 기록" : "RECORDED BN254 TRANSACTIONS"}
            </Badge>
          }
        >
          <div className="kv-list" style={{ marginBottom: "12px" }}>
            {budgetReport.contract && (
              <KeyValue label={`SoroFenceZKBudget (${budgetReport.contract.wasm_bytes.toLocaleString()} B · ${lang === "ko" ? "한도 평문 비공개" : "hidden limit"})`}>
                <ExternalLink href={budgetReport.contract.explorer_url}>
                  <span className="mono">{budgetReport.contract.contract_id}</span>
                </ExternalLink>
              </KeyValue>
            )}
            {budgetReport.demo_scenario && (
              <KeyValue label={lang === "ko" ? "온체인 한도 커밋먼트 (BN254 G1 · 64 B)" : "On-Chain Limit Commitment (BN254 G1 · 64 B)"}>
                <code className="mono">{shortId(budgetReport.demo_scenario.limit_commitment_hex, 16, 12)}</code>{" "}
                <Badge tone="info">daily_limit field: {budgetReport.demo_scenario.has_plaintext_daily_limit_field ? "EXPOSED" : "ABSENT (0 B)"}</Badge>
              </KeyValue>
            )}
          </div>

          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              gap: "8px",
              alignItems: "center",
              padding: "10px 12px",
              marginBottom: "12px",
              borderRadius: "8px",
              background: "var(--surface-2, rgba(255,255,255,0.03))",
              border: "1px solid var(--border, rgba(255,255,255,0.08))",
            }}
          >
            <strong style={{ fontSize: "0.85rem" }}>
              {lang === "ko" ? "로컬 예산 검증 · 송금 없음" : "Local budget check · no transfer"}
            </strong>
            <button
              type="button"
              className="btn primary"
              disabled={zkBusy}
              onClick={() => runZkProver(100, 40, 50)}
            >
              {lang === "ko" ? "4 XLM 사용 후 5 XLM 요청" : "Request 5 XLM after spending 4"}
            </button>
            <button
              type="button"
              className="btn"
              disabled={zkBusy}
              onClick={() => runZkProver(100, 90, 20)}
            >
              {lang === "ko" ? "9 XLM 사용 후 2 XLM 요청" : "Request 2 XLM after spending 9"}
            </button>
            <span className="mono" style={{ fontSize: "0.78rem", opacity: 0.75 }}>
              {lang === "ko" ? "한도" : "Limit"} {zkLimit / 10} XLM · {lang === "ko" ? "사용" : "Spent"} {zkSpent / 10} XLM · {lang === "ko" ? "요청" : "Request"} {zkAmount / 10} XLM
            </span>
          </div>

          {zkBusy && <Spinner label={lang === "ko" ? "예산 확인 중…" : "Checking budget…"} />}
          {zkErr && (
            <Callout tone="warn">{lang === "ko" ? "예산 결과를 확인하지 못했습니다. 다시 시도하세요." : "Budget check unavailable. Try again."}</Callout>
          )}
          {zkRes && (
            <div className="kv-list" style={{ marginBottom: "12px" }} role="status">
              <KeyValue label={lang === "ko" ? "로컬 검증 결과" : "Local result"}>
                <Badge tone={zkRes.approved ? "ok" : "err"}>
                  {zkRes.approved
                    ? lang === "ko" ? "증명 검증 성공" : "Proof verified"
                    : zkRes.remaining_units < 0
                      ? lang === "ko" ? "한도 초과 · 증명 생성 생략" : "Over budget · no proof generated"
                      : lang === "ko" ? "증명 검증 실패" : "Proof verification failed"}
                </Badge>{" "}
                {zkRes.bit_width}-bit · {lang === "ko" ? "판정 후 잔액" : "Remaining after decision"} {(zkRes.approved ? zkRes.remaining_units : zkLimit - zkSpent) / 10} XLM
              </KeyValue>
              <KeyValue label={lang === "ko" ? "Pedersen C_limit 및 실행 시간" : "Pedersen C_limit & Timing"}>
                <code className="mono">{shortId(zkRes.limit_commitment_hex, 14, 10)}</code>
                {zkRes.prover_ms != null && (
                  <span className="mono" style={{ marginLeft: 8, fontSize: "0.8rem" }}>
                    prove {zkRes.prover_ms} ms · verify {zkRes.verifier_ms} ms · 0 B plaintext limit
                  </span>
                )}
              </KeyValue>
            </div>
          )}

          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{lang === "ko" ? "단계" : "STEP"}</th>
                  <th>{lang === "ko" ? "결과" : "OUTCOME"}</th>
                  <th>{lang === "ko" ? "수수료 (스트룹)" : "FEE (STROOPS)"}</th>
                  <th>{lang === "ko" ? "거래 명령어 예산" : "Instruction budget"}</th>
                  <th>{lang === "ko" ? "테스트넷 거래" : "TESTNET TX"}</th>
                </tr>
              </thead>
              <tbody>
                {(budgetReport.steps ?? []).map((s) => (
                  <tr key={s.id}>
                    <td>{s.label}</td>
                    <td>
                      <Badge tone={s.outcome.startsWith("DENIED") ? "err" : "ok"}>{s.outcome}</Badge>
                    </td>
                    <td className="mono">{s.fee_charged_stroops != null ? s.fee_charged_stroops.toLocaleString() : "—"}</td>
                    <td className="mono">{s.cpu_insns != null ? s.cpu_insns.toLocaleString() : "—"}</td>
                    <td>
                      <ExternalLink href={s.explorer_url}>
                        <span className="mono">
                          {shortId(s.tx_hash, 8, 6)} (L{s.ledger})
                        </span>
                      </ExternalLink>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      <Panel
        title={
          lang === "ko"
            ? "6. 브라우저에서 P-256 서명 확인"
            : "6. Check a P-256 signature in this browser"
        }
        sub={lang === "ko" ? "브라우저 안에서만 검증합니다. 지갑을 연결하거나 거래를 전송하지 않습니다." : "Local signature check only. No wallet connection or transaction submission."}
        actions={
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            <button type="button" className="btn primary" disabled={passkeyBusy || passkeyIpHost || !window.isSecureContext} onClick={runHardwarePasskeyDemo}>
              <Fingerprint size={14} style={{ marginRight: 4 }} />
              {passkeyBusy ? (lang === "ko" ? "확인 중…" : "Waiting…") : lang === "ko" ? "테스트 패스키 생성 및 서명" : "Create a test passkey and sign"}
            </button>
            <button type="button" className="btn" disabled={passkeyBusy || !window.isSecureContext || !window.crypto?.subtle} onClick={runWebCryptoP256Demo}>
              <KeyRound size={14} style={{ marginRight: 4 }} />
              {lang === "ko" ? "WebCrypto P-256 즉시 검증" : "Use a temporary WebCrypto key"}
            </button>
          </div>
        }
      >
        {passkeyIpHost && <p role="status">{lang === "ko" ? "패스키는 IP 주소에서 사용할 수 없습니다. HTTPS 호스트 이름으로 접속하세요. " : "Passkeys require a domain name. Open this site's HTTPS hostname. "}{passkeyLoopback && <a href={`${window.location.protocol}//localhost${window.location.port ? `:${window.location.port}` : ""}/#/arena`}>{lang === "ko" ? "localhost로 열기" : "Open on localhost"}</a>}</p>}
        {!window.isSecureContext && <p role="status">{lang === "ko" ? "HTTPS 또는 localhost에서 접속하세요." : "Open this page over HTTPS or localhost."}</p>}
        {passkeyErr && (
          <div style={{ color: "var(--warn, #f59e0b)", fontSize: "0.84rem", marginBottom: "8px" }}>{lang === "ko" ? "서명을 확인하지 못했습니다. 임시 키로 다시 시도하세요." : "Signature check incomplete. Try the temporary key."}</div>
        )}
        {passkeyRes ? (
          <div className="kv-list">
            <KeyValue label={lang === "ko" ? "검증" : "Verification"}>
              <Badge tone={passkeyRes.verified ? "ok" : "err"}>
                {passkeyRes.verified ? "P-256 VERIFIED · CAP-0051 LOW-S" : "FAILED"}
              </Badge>{" "}
              <Badge tone="info">{passkeyRes.mode}</Badge>
            </KeyValue>
            <KeyValue label={lang === "ko" ? "SEC1 비압축 P-256 공개키 (65 B · set_owner_passkey)" : "SEC1 Uncompressed P-256 Pubkey (65 B · set_owner_passkey)"}>
              <code className="mono">{shortId(passkeyRes.sec1PubkeyHex, 20, 14)}</code>
            </KeyValue>
            <KeyValue label={lang === "ko" ? "Low-S 서명 (64 B r||s · secp256r1_verify)" : "Low-S Signature (64 B r||s · secp256r1_verify)"}>
              <code className="mono">{shortId(passkeyRes.signatureLowSHex, 20, 14)}</code>
            </KeyValue>
            <KeyValue label={lang === "ko" ? "검증 범위" : "Scope"}>
              {lang === "ko" ? "브라우저에서 서명만 확인합니다. 스마트 계정의 승인 여부는 확인하지 않습니다." : "The browser checks the signature. Smart account authorization is untested here."}
            </KeyValue>
          </div>
        ) : (
          <div style={{ fontSize: "0.85rem", opacity: 0.8 }}>
            {lang === "ko"
              ? "테스트 패스키를 만들면 기기 또는 비밀번호 관리자에 저장될 수 있습니다. 임시 키를 선택하면 패스키를 등록하지 않습니다."
              : "A test passkey may be saved on your device or in your password manager. The temporary key option skips registration."}
          </div>
        )}
      </Panel>
    </div>
  );
}
