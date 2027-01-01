import type { Lang } from "../i18n";
import { ExternalLink } from "./primitives";

const records = "https://github.com/choewonwoo1817/sorofence/blob/main/deploy/";

export function TestnetRecords({ lang, payment = false }: { lang: Lang; payment?: boolean }) {
  const ko = lang === "ko";
  return <aside className="callout" aria-label={ko ? "테스트넷 증빙" : "Testnet evidence"}>
    {payment ? <>
      <strong>{ko ? "일회성 결제 권한" : "Single-use payment"}</strong> ·{" "}
      <ExternalLink href={records + "x402-capability-proof.json"}>x402 · 402 → 200 → 402 → 402</ExternalLink>
      <p>{ko ? "로컬 API가 결제 증빙을 한 번만 승인했습니다. 테스트넷 금고 잔액은 18.5 XLM입니다." :
        "The local API accepted one receipt. The Testnet vault retained 18.5 XLM."}</p>
      <ExternalLink href="https://stellar.expert/explorer/testnet/tx/61297337db8eba878496e779f21e51a66dd9d5f9db8e4da146fed24e8c37e0eb">
        {ko ? "1.5 XLM 이체 확인" : "Inspect the 1.5 XLM transfer"}
      </ExternalLink>
    </> : <>
      <ExternalLink href={records + "current-onchain-proof.json"}>
        {ko ? "공동 차단과 복구 · 계약 5개" : "Block and recovery · 5 contracts"}
      </ExternalLink>{" · "}
      <ExternalLink href={records + "current-webauthn-proof.json"}>
        {ko ? "WebAuthn 소프트웨어 서명 · 거래 12건" : "WebAuthn software signatures · 12 transactions"}
      </ExternalLink>
    </>}
  </aside>;
}
