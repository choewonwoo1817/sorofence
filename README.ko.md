# SoroFence

**두 에이전트가 각자 서명해도 판매자에게는 한 번만 지급됩니다.**

리서치팀이 고가의 API 보고서 한 건을 승인합니다. 첫 에이전트가 응답하지 않으면 다른 에이전트가 자기 키로 서명합니다. 두 에이전트는 주문 DB를 공유할 필요 없이 Stellar에 등록한 같은 일회성 승인권을 사용합니다. 새 승인권을 발급하면 다시 결제할 수 있습니다.

[**두 서명 확인하기**](https://choewonwoo1817.github.io/sorofence/pair.html) · [1분 시연 영상](https://choewonwoo1817.github.io/sorofence/pair.html#film) · [테스트넷에서 직접 결제](https://choewonwoo1817.github.io/sorofence/live.html) · [English](README.md)

Stellar 테스트넷 원장 **6,554,093**에서 두 호출이 모두 성공했지만 판매자는 **1.5 테스트 XLM을 한 번만** 받았습니다. 금고는 가격이 같은 다른 보고서의 결제도 거절했습니다. [서명된 거래 10건과 비용](trials/agent-pair/README.md)

## 주문 승인은 무엇을 확인하나요?

[별도 실험](https://choewonwoo1817.github.io/sorofence/#comparison)에서 에이전트 하나가 보고서 A를 요청한 뒤 승인된 보고서 B를 구매하고 B 결제를 재시도했습니다.

| Stellar 테스트넷 · 결제 정책 | 다른 보고서 A | 승인한 보고서 B | B 재시도 | 판매자 수령액 |
|---|---:|---:|---:|---:|
| 판매자와 금액만 확인 | 1.5 | 1.5 | 1.5 | 4.5 XLM |
| 결제 ID로 중복 확인 | 1.5 | 1.5 | 0 | 3 XLM |
| SoroFence 일회성 주문 권한 | 0 | 1.5 | 0 | 1.5 XLM |

승인권에는 주문과 판매자, 결제 한도, 유효 기간이 지정됩니다. 모든 작업자가 같은 DB를 신뢰하고 쓸 수 있다면 DB에서 주문을 대조하는 편이 더 저렴할 수 있습니다. [결제 방식 네 가지 비교](https://choewonwoo1817.github.io/sorofence/#costs) · [중복 지급 비용](docs/NET_COST.md#who-bears-a-second-payout)

[콘솔 의존성](SUBMISSION_CHECKLIST.md#2-independent-verification-commands)과 Node.js 22.12 이상을 설치한 뒤 Bash에서 `./verify.sh`를 실행하세요. 두 서명을 검증하고 가격이 같은 주문 84쌍을 재현하는 것부터 시작해 18개 항목을 오프라인으로 확인합니다. [Windows 명령](README.md#offline-purchase-checks)

## 구매 데스크의 동작 방식

**[한 계정으로 실행한 거래 27건](docs/FIELD_TRIAL.md#buyer-desk)** 기록을 별도 구매 데스크에서 Horizon과 대조할 수 있습니다. 비공개 예산 금고에서 스마트 계정으로 자금을 보내고, 에이전트가 Mooring에 0.001 테스트 USDC를 직접 지급했습니다. 별도로 승인한 보고서 한 건에만 1.5 테스트 XLM이 지급됐고, 두 번째 차단 투표 다음 원장에서 추가 지급이 거절됐습니다. 가상 인증기와 임시 투표 계정 두 개를 썼습니다. 차단 대상은 실험용 보고서 판매자였습니다.

**[새 패스키 세션](https://choewonwoo1817.github.io/sorofence/live.html#session)** 한 번으로 0.01 테스트 XLM 조회 두 건을 자동 결제합니다. 1.5 XLM 보고서에는 별도 승인이 필요합니다. 같은 가격의 다른 보고서와 재시도에는 돈이 나가지 않습니다. [거래 15건 확인](docs/BATCH_TRIAL.md#spending-session)

**[별도 Mooring 직접 결제](docs/FIELD_TRIAL.md#direct-session)** 실험에서 비공개 예산 금고가 스마트 계정에 자금을 공급했습니다. 세션 키가 승인한 이체 한 건으로 판매자에게 0.001 테스트 USDC가 지급됐습니다. 두 계약은 같은 차단 목록을 조회합니다. 예산 금고의 한도는 비공개이고 세션 한도와 이체액은 공개됩니다.

**결제 응답을 잃었을 때** [발급처](docs/HANDOFF.md#issue-one-payment-per-order)는 같은 주문 번호로 원래 서명한 결제만 복구합니다. 외부 결제는 [이체와 서비스 수령을 따로 확인](docs/FIELD_TRIAL.md#recover-a-missing-seller-response)합니다. 로컬 실험에서는 모의 판매자가 응답에 서명해 다시 보냈고 구매자는 추가 결제 없이 서명과 내용을 검증했습니다.

**[별도 중계 결제 4건](https://choewonwoo1817.github.io/sorofence/#shop)** 기록에서 Stellar·Mooring·Nirium·Rail402에 지급한 총 0.062 테스트 USDC를 확인할 수 있습니다. Node.js 22.12 이상을 설치한 뒤 `python3 scripts/verify-checkout.py`로 구매 데스크와 별도 직접 결제, 중계 결제 4건, 브라우저 주문, [Rail402 날씨 주문 거래 8건](docs/BUYER_CHECK.md#one-approval-two-cities)을 확인합니다. `python3 scripts/verify-field.py`는 [CSV 주문 세 건과 중단 후 복구 기록](docs/FIELD_TRIAL.md#three-external-sellers)을 검증합니다.

<details>
<summary>주문과 거래를 직접 대조하는 방법</summary>

[비교표의 **Verify grant and 8 calls**](https://choewonwoo1817.github.io/sorofence/#comparison)는 새 거래 없이 소유자의 승인 내역과 결제 요청 8건의 호출 인자, 실제 송금액을 Horizon에서 대조합니다.

실행 중 **Compare the two order hashes**를 열면 보고서 종류만 다른 두 주문과 각 해시가 보입니다. 구매 프로그램이 요청과 해시를 연결하고, [금고의 일회성 결제 함수](docs/RESEARCH_BASIS.md#where-the-order-is-checked)가 해시를 확인해 권한 사용과 송금을 한 거래로 처리합니다. 시연에는 임시 판매자와 예시 보고서를 사용합니다.

[공개 API 목록 한 곳](docs/FIELD_TRIAL.md#catalog-check)에서 기업공개 보고서와 판매자 조사 보고서는 각각 5센트였습니다. **이미 보고서 구매를 건별로 승인하는 팀**을 위한 도구입니다. 주문별 권한을 발급하려면 금고 소유자의 서명이 필요합니다. 기본 시연은 임시 키를 씁니다. **Use a device passkey**를 선택하면 기기에서 주문 하나를 직접 승인할 수 있습니다. [공개 사이트의 가상 인증기 시연과 비공개 예산 검증](docs/BATCH_TRIAL.md)에는 테스트넷 거래 25건이 담겨 있습니다. 동일한 12비트 증명의 검증에 설정된 CPU 명령어 예산이 73.9% 줄었습니다. 실제 수수료는 거래마다 달랐습니다. 4 테스트 XLM을 보낸 별도 결제에서 12비트 거래의 수수료는 39.8488 테스트 XLM, 16비트 거래는 0.1080 테스트 XLM이었습니다. 기존 결재를 활용할 때와 사람이 다시 검토할 때의 차이는 [승인 비용 계산기](https://choewonwoo1817.github.io/sorofence/#field)에서 비교할 수 있습니다.

[동일 조건 비교](https://choewonwoo1817.github.io/sorofence/#comparison)에서 같은 에이전트가 같은 판매자에게 건당 1.5 테스트 XLM을 요청했습니다.

</details>

## 결제 내역과 파일 복구

[승인 기록으로 결제 찾기](https://choewonwoo1817.github.io/sorofence/#race) · 이 [영수증 조회 실험](docs/HANDOFF.md#recover-from-the-grant)에서는 한 에이전트의 거래 수수료를 두 계정이 각각 부담합니다. 두 응답을 모두 놓친 상황에서 Horizon으로 판매자에게 지급한 거래를 찾습니다. [Rail402 응답 복구와 서명 비용 비교](docs/MERCHANT.md)

[**판매자에게 다시 요청하지 않고 파일 복구하기**](https://choewonwoo1817.github.io/sorofence/parcel.html) · 구매자가 결제 전에 암호화된 파일을 저장합니다. 두 작업자가 각각 서명한 결제 중 한 건만 처리됐고, 다른 프로세스가 원장과 저장본으로 38,661바이트 보고서를 복구했습니다. Stellar 테스트넷에서 파일 결제와 일반 결제의 수수료는 각각 100 stroops였습니다.

[보고서](docs/PARCEL.md)는 자동 구매자 한 곳이 유효한 응답을 확인하지 못한 291건을 Base 원장의 실제 출금 11.506812 USDC와 대조합니다. 환불 전 금액입니다. Stellar 결제 실험에서는 SoroFence가 구매자와 판매자를 모두 운영했습니다. [짧은 보고서 복구](docs/DELIVERY.md) · [구매 내역 대조](docs/delivery.html#watch)

- **[장애 후 복구](https://choewonwoo1817.github.io/sorofence/#handoff)** · 공유 DB 없이 세 프로세스가 같은 거래를 전송하고 종료됐습니다. 네 번째 프로세스가 영수증을 복구했습니다. [결제 수수료](docs/HANDOFF.md)는 공유 SQLite를 쓴 경우와 같은 62,021스트룹이었습니다.
- **[외부 판매자 결제](https://choewonwoo1817.github.io/sorofence/#weather)** · Rail402에서 서울과 이스탄불 날씨의 가격은 같았습니다. 사전 승인한 서울 요청에만 0.001 테스트 USDC가 지급됐습니다.
- **[테스트넷 지급 시뮬레이션](https://choewonwoo1817.github.io/sorofence/live.html#desk)** · 배포된 계약 네 개의 현재 상태로 지급을 시뮬레이션합니다. 지갑 연결이나 서명, 송금 없이 결과를 확인할 수 있습니다.

## 주문별 승인 비용

**기존 주문 대조** Python 3.10 이상에서 `python3 -I -S scripts/order_audit.py --example`을 실행합니다. [오프라인 대조 도구](docs/BUYER_CHECK.md)는 같은 영수증의 중복 기록과 별개 송금을 구분합니다. 예시 주문 4건 중 3건에서 추가 확인이 필요합니다. 지갑 연결과 파일 업로드는 필요 없습니다.

**손익분기점** 이미 보고서별로 구매를 승인하는 리서치팀을 가정했습니다. 테스트넷 실측 수수료를 주문 1,000건에 적용하면 건당 1.5 XLM의 손실을 9번 막아야 추가 수수료를 회수합니다. 시간당 12 XLM을 들여 매번 30초씩 다시 검토하면 76번을 막아야 합니다. [계산 근거](docs/FIELD_TRIAL.md#approval-work)

<details>
<summary>공개 결제 사례, 재현 실험과 환불 조건</summary>

**[결제 실패로 표시돼 18초 뒤 다시 결제한 사례](docs/BUYER_CHECK.md#one-buyer-seven-debits)** · 같은 구매자가 다른 판매자에게선 24초 간격으로 가격이 같은 서로 다른 상품을 샀습니다. [30초 규칙](https://choewonwoo1817.github.io/sorofence/#retry-window)은 두 번째 결제를 둘 다 막습니다. 공개된 Base 송금 7건을 로컬 계약에서 주문별 승인으로 재현하면 재시도 0.001656 USDC만 거절됩니다. 첫 결제는 지급액에 포함됩니다.

**[공유 DB를 쓸 때와 비용 비교](docs/NET_COST.md)** · 미국 국토안보부가 기록한 업체 오지급 5건은 총 416,599.27달러로 전액 회수됐습니다. 수취인과 주문을 대조하는 공유 DB와 금고는 로컬 재현에서 같은 결과를 냈습니다. 별도 테스트넷 실험에서 운영비가 같고 전액 환불된다면 금고가 결제 ID보다 0.0139478 테스트 XLM, 공유 DB 추정치보다 0.0153210 테스트 XLM 더 듭니다. [환불률과 운영비 조정](https://choewonwoo1817.github.io/sorofence/#refund-model)

**[외부 구매 실험](docs/BUYER_CHECK.md#ten-paired-retries)** · Base에서 주문 10건에 대조군은 20회, 외부 구매 도구는 10회 지급했습니다. 같은 가격과 수취인으로 SoroFence 정책을 로컬에서 재생한 결과 재시도 10건을 모두 거절했습니다. 비교 기준은 환불 전 지급 건수입니다.

[Stellar 메인넷 사례](docs/BUYER_CHECK.md#what-two-stellar-debits-tell-us)에서 같은 주소끼리 167초 간격으로 0.02 USDC가 두 번 지급된 것을 확인했습니다. 판매자가 실험 비용을 지원했고 첫 결제에 대한 응답과 환불을 받지 못했다는 내용은 구매자의 보고입니다.

**결제 후 응답이 불분명한 사례** · [Settled의 자동 구매 기록](docs/BUYER_CHECK.md#when-a-paid-request-fails)에서 Base 결제 7,134건 중 288건은 유효한 응답을 받았는지 불분명했습니다. 이 288건의 총 출금액은 환불 전 기준 11.456812 USDC입니다. 로컬에서 같은 금액과 수취 주소로 재시도한 288건은 모두 거절됐고 새로 승인한 288건은 모두 허용됐습니다.

[API 수취 주소 두 곳에 91일간 입금된 내역](docs/BUYER_CHECK.md#what-we-measured) 545건 중 478건은 0.01 USDC 이하였습니다. 같은 발신자와 수취인 사이에서 15분 이내 두 건씩 묶을 수 있는 경우는 63쌍이었고, 그중 57쌍은 발신 주소 하나에 집중됐습니다. [두 작업자가 같은 승인으로 결제한 실험](docs/FIELD_TRIAL.md#two-workers-one-grant)

[외부 x402 사례](docs/FIELD_TRIAL.md)에서 시간 초과 후 재시도했다는 보고와 함께 Base 원장의 0.25 USDC 송금 두 건을 대조했습니다. 또 별도의 Stellar 테스트넷 실험에서 승인한 주문에 한해 임시 결제 계정에 자금을 지급하고, 구매 프로그램이 공식 상점의 견적을 다시 확인한 뒤 0.01 테스트 USDC를 결제했습니다. 구매자 쪽에 저장한 6,851바이트의 응답은 원본과 일치했습니다. 판매자에게서 재수령하는 경우는 [자체 판매자 실험](docs/ORDER_EVIDENCE.md)으로 검증했습니다.

공개 API 한 곳에서 28일간 관측한 송금 103건 중 5분 안에 같은 주소와 금액이 반복된 경우는 한 건입니다. [비용 계산기](https://choewonwoo1817.github.io/sorofence/#field)에서 손실액과 검토 비용을 바꿔볼 수 있습니다.

</details>

정상 주문 세 건의 일회성 권한 발급과 결제 수수료 합계는 120일 기본 TTL에서 0.6688126 XLM, 단기 TTL에서 0.0466791 XLM이었습니다. 기본 결제는 0.0077684 XLM으로 가장 저렴했습니다. 초기 설정 비용은 제외했습니다. `python3 scripts/verify-purchase-cost.py --live`로 확인할 수 있습니다.

한 공급자의 [공개 가격표 집계](docs/catalog-prices.json)에서 Stellar USDC 고정가 API 592개 중 576개는 다른 API와 가격이 같았습니다. 이 수치는 상품 구별 문제를 보여줍니다. 실제 오결제 비율과 도입 효과는 고객의 승인 기록과 청구서를 대조해야 알 수 있습니다.

### 2 XLM 위임 실험

리서치 팀이 에이전트에게 2 XLM짜리 보고서 한 건을 사도록 허용했습니다. 같은 업체가 같은 가격에 파는 다른 보고서도 결제해도 될까요? [테스트넷 실험](deploy/capability-onchain-benchmark.json)에서 SoroFence는 바뀐 요청을 거절하고, 원래 요청만 승인한 뒤 재사용을 거절했습니다.

- **용도가 정해진 일회성 권한**으로 5 XLM 중 2 XLM을 다른 에이전트에게 위임하면 원래 에이전트에게는 3 XLM이 남습니다.
- **비공개 일일 한도**는 [12·16비트 BN254 영지식 증명](docs/BATCH_TRIAL.md)으로 확인합니다. 결제 금액은 공개됩니다.
- **공동 차단** 실험에서 A가 두 번 신고해도 한 표였습니다. B가 확인한 다음 원장에 C의 금고가 해당 판매자 결제를 거절했습니다.

[장면별 시연 가이드](docs/DEMO.md) · [검증 결과](docs/TEST_RESULTS.md)

**[1.5 XLM 테스트넷 결제](https://stellar.expert/explorer/testnet/tx/61297337db8eba878496e779f21e51a66dd9d5f9db8e4da146fed24e8c37e0eb)** · [x402 요청과 영수증](deploy/x402-capability-proof.json)

소유자가 원장 6506492에 시장 보고서 한 건을 살 권한을 등록했습니다. 에이전트는 다음 원장에서 1.5 XLM을 결제했습니다. 판매자는 영수증을 확인하고 보고서를 한 번만 전달했습니다. 같은 증빙으로 다시 요청하거나 새 요청에 같은 거래를 첨부하면 HTTP 402를 반환합니다.

### 로컬 콘솔 실행

저장소 루트에서 Python 3.10 이상으로 `python3 scripts/run-demo.py`를 실행하면 [로컬 콘솔](http://127.0.0.1:8787)이 열립니다. Windows 명령은 `python scripts/run-demo.py`입니다. 첫 실행 시 필요한 패키지는 `.venv-demo`에 설치됩니다. 화면은 저장소에 포함돼 있어 Node.js나 지갑 없이 열 수 있습니다.

개요 화면에서 다음 기록을 확인할 수 있습니다.

- **구매 기록으로 비교** — 테스트넷 결제 네 건을 다시 계산합니다. 일일 한도가 8 XLM이면 3 XLM만 남아 마지막 5 XLM 결제가 보류됩니다. 10 XLM이면 네 건 모두 승인됩니다. 실제 송금은 없습니다.

- **두 표로 차단** — A가 두 번 보고해도 한 표입니다. B가 확인한 뒤 C가 결제를 거절하는 과정을 [거래 4건](deploy/registry-quorum-onchain-proof.json)으로 확인합니다.
- **해제 후 복구** — 첫 보고 다음 원장에서 B가 결제를 거절했습니다. 이후 D가 거절하고 등록 해제 뒤 다시 승인하는 과정을 [거래 5건](deploy/registry-immune-onchain-proof.json)으로 확인합니다.
- **결정 기록** — 소유자 금고의 [결제 판정 13건](deploy/testnet-evidence.json)과 최근 원장 9,000개에서 가져온 실시간 기록 최대 25건을 나누어 표시합니다. 체인에 거래가 기록돼도 지출은 거절될 수 있습니다.

**예산 단위** — 비공개 예산은 사용량을 단위 수로 기록합니다. 예를 들어 1단위가 0.1 XLM이면 40단위는 4 XLM입니다. 에이전트가 결제한 날에는 UTC 자정까지 단위당 금액을 유지하고 같은 단위로 한도를 조정할 수 있습니다. [예산 검증 기록](docs/BATCH_TRIAL.md)과 [빌드 해시](deploy/build.json)를 대조할 수 있습니다.

**스마트 계정** — 세션 키별 사용액은 해당 토큰의 최소 단위로 집계합니다. 지출한 키의 토큰은 UTC 자정부터 변경할 수 있습니다. 같은 날 한도를 바꾸거나 키를 해지하고 다시 등록해도 기존 사용액이 유지됩니다. [WebAuthn 실험 기록](deploy/current-webauthn-proof.json)은 소프트웨어 서명으로 세션을 만들고 결제한 과정을 보여줍니다.

**계약 빌드 검증** — [배포 빌드](deploy/release.json)는 소스와 빌드 입력 26개의 해시를 고정합니다. 구매 데스크와 새 브라우저 세션은 이 빌드의 스마트 계정을 사용합니다. [공동 차단 실험의 빌드 자료](docs/registry-source.zip)로 계약 4개의 크기와 SHA-256을 재현할 수 있습니다. [소스와 배포 해시 대조 방법](AGENTS.md#verify-the-contract-build)

[독립 검증 안내 (`AGENTS.md`)](AGENTS.md) · [보안 모델](docs/SECURITY.md) · [MCP 가이드 (도구 10개)](docs/MCP_INTEGRATION.md) · [레드팀 리포트 (로컬 검사 27건·기록 대조 1건)](redteam/README.md) · [비교 평가](evaluation/REPORT.md) · [연구 근거](docs/RESEARCH_BASIS.md)

---

## 두 에이전트에 결제 한도 나누기

**캐퍼빌리티**에서 데모를 초기화하고 활성 상태인 1.5 XLM 권한을 선택합니다. **위임 허용 (깊이 2)** 버튼을 누른 뒤 기본값 0.5 XLM으로 **하위 에이전트에 위임**을 선택하면 상위 한도는 1 XLM이 됩니다. 자동으로 선택된 하위 권한에서 **사용**을 누르면 데이터 API에 0.5 XLM을 지출합니다.

모의 보조 에이전트 `agent-data`는 데이터 API에만 건당 1 XLM, 하루 2 XLM까지 쓸 수 있습니다. 이메일 API 전용인 `agent-outreach`를 수신자로 고르면 결제가 거절된다는 안내를 볼 수 있습니다. 이 실험은 실제 자금을 이동하지 않습니다.

## 일일 한도를 낮추면 어떤 구매가 보류될까?

유료 데이터 API를 사용하는 팀이 정책 변경 전에 기존 구매 기록으로 영향을 계산할 수 있습니다. 저장소 루트에서 Python 3.10 이상으로 실행합니다. 패키지 설치나 네트워크 연결은 필요 없습니다.

```bash
python3 -m console.budget --agent agent-research --per-tx 5 --daily 8 10 --details
```

테스트넷 기록 11건 중 연구 에이전트가 정산한 네 건은 1.5, 3, 0.5, 5 XLM 순입니다. 일일 한도가 8 XLM이라면 처음 세 건을 처리하고 남은 3 XLM으로 마지막 5 XLM 결제를 처리할 수 없어 한 건이 보류됩니다. 10 XLM이라면 네 건 모두 승인됩니다. 두 경우 모두 같은 하루치 기록에 가상의 한도를 적용했습니다.

일일 한도를 올려도 승인 건수는 줄어들 수 있습니다. [4건의 구매 예시](docs/BUDGET_TRIAL.md#when-raising-the-cap-reduces-the-approval-count)에서 한도를 6에서 7 XLM으로 올리면 앞선 3 XLM 구매가 승인되면서 뒤의 1 XLM 구매 두 건이 보류됩니다. `--details`로 결과가 바뀐 행 번호를 확인할 수 있습니다.

한도를 정한 뒤 [나중 기간의 구매로 검증](docs/BUDGET_TRIAL.md#check-a-later-period)할 때는 같은 CSV에서 `--before-date`로 기준일 전 기록을, `--from-date`로 기준일을 포함한 이후 기록을 선택합니다. 날짜는 UTC 기준입니다.

[운영팀의 검토 부담 비교](docs/BUDGET_TRIAL.md#compare-operator-workload)에서는 CSV에 기존 수동 검토 여부(`manual_review`)와 필수 결제 여부(`essential`)를 표시해 결제 100건당 검토 건수와 필수 결제 보류율을 비교합니다. 합성 결제 4건의 예시에서 일일 한도 7 XLM을 적용하면 검토 건수는 기존과 같지만 기존에 자동 처리한 필수 결제 2건이 모두 보류됩니다. 6 XLM에서는 두 건 모두 승인됩니다. `--details`로 어떤 필수 결제가 검토 대상에 추가되거나 빠졌는지 확인할 수 있습니다. 필수 결제가 없는 기간에는 보류율을 계산할 수 없다고 표시합니다.

**x402 랩 → 전체 실행**은 새 결제를 보내지 않고 [기록된 거래 11건](deploy/x402-session-evidence.json)을 RPC로 확인합니다. 예상 결과는 정산 5건과 정책 거절 6건입니다. 첫 시나리오에는 중복 요청 차단 확인 2건도 포함됩니다. 예상대로 거절된 결제도 시나리오를 통과할 수 있습니다. 결과 미확인 건은 별도로 집계합니다.

승인 큐·감사에서 **검증됨**을 선택하면 예산 비교에 사용할 구매 내역을 받을 수 있습니다. **전체**를 선택하면 거부와 미검증 내역도 포함합니다. CSV와 JSON에는 선택한 조건에 맞는 모든 페이지가 포함됩니다.

감사 기록의 정산 건수는 HTTP 200 응답 수입니다. 검증 건수는 저장한 거래, 영수증, 정산 결과와 결제 당사자가 일치하는지 확인해 거래당 한 번만 집계합니다. 실시간 원장 조회는 수행하지 않습니다.

[구매 내역 비교](docs/BUDGET_TRIAL.md)는 로컬에서 실행됩니다. 콘솔에서 내보낸 감사 기록은 `--csv receipts.csv`로 지정하고, JSON 결과가 필요하면 `--json`을 추가합니다. 파일은 로컬에서 읽으며 거래를 전송하지 않습니다.

두 표시 열을 모두 채운 CSV와 일일 한도 하나를 지정하고 `--pilot-summary`를 붙이면 [시범 운영용 집계 결과](docs/BUDGET_TRIAL.md#export-a-pilot-summary)를 JSON으로 확인할 수 있습니다. 이름, 날짜, 금액과 개별 구매 내역은 제외됩니다.

`--validate-from`으로 [앞 기간에서 고른 한도를 다음 기간에 검증](docs/BUDGET_TRIAL.md#freeze-a-cap-and-test-it-on-later-purchases)할 수 있습니다. 합성 예제에서는 6 XLM 한도로 이틀 모두 예상 검토 건수가 줄지만 둘째 날 필수 결제가 보류됩니다. 실제 정책은 바뀌지 않습니다.

## 콘솔과 레지스트리 시연

[해제 후 복구 실험](docs/assets/judge-recovery.png)

[52초 콘솔·레지스트리 영상](docs/assets/sorofence.mp4)의 첫 20초는 별도 레지스트리에서 진행한 두 테스트넷 실험을, 이후 25초는 UTC 자정 전후의 로컬 SDK 계산을 보여 줍니다. 마지막 화면에 실행 명령이 나옵니다.

테스트넷 원장 6475638에서 A가 신고했습니다. B는 6475639, D는 6475640에서 결제를 거절했습니다. C의 스마트 계정 인증 시뮬레이션은 `InvalidAction`을 반환했습니다. [거래별 결과 보기](docs/DEMO.md)

- [영상 재생성 환경과 실행 방법](SUBMISSION_CHECKLIST.md#4-regenerating-visuals--on-chain-proofs)

![테스트넷 표결 기록과 로컬 SDK 한도 비교](docs/assets/judge-overview.png)

### 레지스트리와 결제 판정

금고가 판매자를 신고하면 다른 금고는 결제를 처리할 때 레지스트리를 조회합니다. 아래 두 실험은 서로 다른 레지스트리와 차단 기준을 사용합니다.

```mermaid
flowchart TD
  subgraph two["두 표로 차단 · L6475886–6475889"]
    A["정책 금고 A"] -->|"두 번 신고해도 한 표"| R2["레지스트리 · 2표 충족"]
    B["정책 금고 B"] -->|"두 번째 표"| R2
    C["ZK 금고 C"] -->|"판매자 조회"| R2
    C --> D["결제 거절"]
  end
  subgraph one["한 표로 차단 · L6475638–6475642"]
    S["정책 금고 A"] -->|"신고"| R1["레지스트리 · 1표 충족"]
    Z["ZK 금고 B"] -->|"조회 후 거절"| R1
    P["정책 금고 D"] -->|"조회 후 거절"| R1
    G["관리자"] -->|"신고 해제"| R1
    P --> F["해제 후 결제 승인"]
  end
```

[두 표 실험 거래](deploy/registry-quorum-onchain-proof.json) · [해제 실험 거래](deploy/registry-immune-onchain-proof.json). 해제 실험에서 C는 스마트 계정이며, 별도 인증 시뮬레이션에만 참여했습니다.

---

## 실행과 독립 검증

Node.js가 있다면 `npm run budget -- --details`로 구매 기록을 비교할 수 있습니다. npm 실행기는 활성화된 Python 가상환경을 우선 사용하고 없으면 `.venv-demo`를 확인합니다.

콘솔 의존성을 설치한 뒤 `python3 scripts/verify-registry-events.py`를 실행하면 테스트넷 거래 9건의 이벤트를 확인합니다. 첫 실험의 보고 수는 **1 → 1 → 2**입니다. 별도 복구 실험에서 금고 D의 결제 요청 두 건은 모두 거래로 기록됐지만, 차단 해제 후 두 번째 요청에서만 같은 판매자에게 **1 XLM**이 전송됐습니다. RPC가 해당 거래를 보관하는 동안 확인할 수 있습니다.

콘솔 의존성을 설치한 뒤 `python3 -m console.spend_events`를 실행하면 소유자 금고의 결제 이벤트 13건을 테스트넷에서 다시 읽습니다. 거래 자체가 성공해도 결제는 거절될 수 있습니다. 거래 기록에서는 **5건 승인, 8건 거절**입니다.

[x402 세션](deploy/x402-session-evidence.json)은 별도 금고입니다. `python3 -m console.spend_events --x402 --json`으로 결제 11건을 대조하면 5건 승인, 6건 거절입니다. 승인 합계 **11.5 XLM**에는 리서치 에이전트의 10 XLM과 아웃리치 에이전트의 1.5 XLM이 포함됩니다. 예산 비교 예시는 리서치 에이전트의 결제만 사용합니다.

`--json`을 붙이면 거래별 판정과 원장 마감 시각, 검증 출처가 표시됩니다. RPC 조회 기간을 벗어난 거래는 Horizon에서 서명된 거래와 실행 결과를 가져옵니다. 승인 건은 XLM 송금 내역까지, 거절 건은 거절 사유까지 대조합니다. 결과가 다르면 종료 코드 1을 반환합니다.

오프라인에서는 **결정 기록 → 배포 기록**의 `20:23:20` 항목에서 거절 사유를 볼 수 있습니다. 원장 6475868의 1 XLM 결제는 허용되지 않은 판매자라 거절됐습니다. 원장 마감 시각은 [테스트넷 대조 결과](console/owner-spend-events.json)에서 가져옵니다. 소유자 배포의 결제 내역 전체가 일치할 때만 시각을 표시합니다.

Bash 환경에서 [전체 검사 준비 절차](SUBMISSION_CHECKLIST.md#2-independent-verification-commands)를 마친 뒤 `./scripts/test-all.sh --require-all`을 실행하면 검사 단계가 실패했을 때 1, 실패 없이 오프라인 단계가 생략됐을 때 2를 반환합니다. 옵션을 생략하면 일부 단계가 생략돼도 나머지가 통과할 경우 0을 반환합니다. 개별 pytest 테스트의 건너뛰기와 선택 사항인 실시간 RPC 검사는 이 집계에 들어가지 않습니다.

포트를 열기 전에 `python3 scripts/run-demo.py --check`로 확인할 수도 있습니다. 이 명령은 메모리 DB를 사용합니다. 실행 중에는 `/api/health`에서 API 상태를, `/api/ready`에서 화면 진입 파일과 JS·CSS 및 정책 판정 정합성까지 확인합니다. 준비되지 않았으면 HTTP 503을 반환합니다. 실시간 RPC 상태는 화면에 별도로 표시됩니다.

개요의 ‘시작 시 Python 검사’는 서버가 시작될 때 읽은 `shared/parity_vectors.json`의 26개 사례를 비교한 결과입니다. ‘배포 당시 검사’는 저장된 기록입니다. 시작 시 Rust 테스트를 실행하지 않습니다. `/api/parity`에 누락되거나 형식이 잘못된 사례가 표시됩니다. 서버를 다시 시작하면 파일을 다시 읽습니다.

독립 검증 명령은 저장소 루트의 다른 터미널에서 실행합니다. 새 가상환경에서는 `python3 -m pip install -r console/runtime.txt -r console/build-tools.txt`로 해시가 고정된 패키지를 설치하고 `python3 -m pip install --no-build-isolation --no-deps .` 후 `sorofence-console`을 실행합니다. [의존성 관리](SUBMISSION_CHECKLIST.md#5-reviewing-dependency-updates)

설치본의 기본 DB는 `~/.sorofence/.data/sorofence.db`이며 소스에서 실행하면 저장소의 `.data/sorofence.db`를 사용합니다. `SOROFENCE_DB_PATH`에는 쓰기 가능한 로컬 경로나 SQLite 파일 URI를 지정할 수 있습니다. `:memory:`는 연결별로 격리됩니다. `file:demo?mode=memory&cache=shared`는 한 프로세스 안에서 공유되고 마지막 연결을 닫으면 사라집니다.

```bash

# 1. 별도 터미널에서 실행기가 만든 가상환경 활성화
if [ -f .venv-demo/bin/activate ]; then source .venv-demo/bin/activate; fi

# 로컬 증빙 12개 항목 확인 (네트워크 불필요)
python3 scripts/verify-submission.py

# 2. 금고 8개의 소유자와 Testnet 거래 137건의 상태 및 원장 번호 대조
python3 scripts/verify-submission.py --horizon # Horizon 거래와 RPC 소유자 실시간 대조
python3 scripts/verify-submission.py --archive # 저장한 XDR과 소유자 기록을 오프라인에서 대조
# 저장한 기록으로 소스·계정·비용·주문 검증
python3 scripts/verify-records.py
python3 scripts/verify-registry-events.py --account-archive
python3 scripts/verify-purchase-cost.py
python3 trials/agent-pair/verify.py
python3 trials/agent-pair/market.py
python3 scripts/verify-orders.py
python3 scripts/verify-checkout.py
python3 scripts/merchant-desk.py
python3 scripts/verify-translation.py
python3 scripts/verify-public-report.py
python3 scripts/verify-parcel.py
python3 scripts/verify-field.py
python3 -I -S scripts/order_audit.py --example
python3 -I -S scripts/order_audit.py --compare docs/baseline.csv docs/candidate.csv
python3 scripts/verify-buyer.py
python3 scripts/verify-contract-trial.py
python3 scripts/verify-contract-trial.py --batch
python3 scripts/verify-wasm.py --trial --compare-source
python3 scripts/verify-wasm.py --current --compare-source
python3 scripts/verify-wasm.py --purchase --compare-source
python3 scripts/retry-evidence.py
python3 scripts/buyer_retry.py
python3 scripts/vendor_costs.py
python3 scripts/verify-handoff.py
python3 scripts/order-economics.py

python3 scripts/verify-capability-payment.py             # 120일 기본 TTL, 거래 6건
python3 scripts/verify-capability-payment.py --optimized # 단기 TTL, 별도 거래 6건
python3 scripts/verify-capability-payment.py --live # 실시간 Horizon·RPC와 사용 기록·잔액 대조
python3 scripts/verify-capability-payment.py --horizon # 실시간 거래와 저장한 이벤트 대조
python3 -m redteam --contracts --no-write --check # Cargo 필요, RT-25·28과 x402 결제 실행
python3 scripts/verify-submission.py --live    # RPC 조회 범위를 벗어나면 Horizon으로 전체 거래 대조

# 등록된 계약과 배포 해시 대조
python3 scripts/verify-registry-events.py --current
python3 scripts/verify-registry-events.py --webauthn

# 3. 소유자 금고 검증 (지갑이나 서명 불필요)
# 저장소 루트에서 Node.js 22.12 이상으로 실행
npm ci --ignore-scripts --no-audit --no-fund
node scripts/verify-testnet.mjs                # → 24/24 checks passed — VERIFIED
node scripts/verify-testnet.mjs --horizon      # Horizon 기록으로 같은 거래 인자 대조
python3 scripts/verify-orders.py --live        # 판매자 영수증과 전송 이벤트 조회
python3 scripts/verify-checkout.py --live      # 브라우저·금고·외부 결제 및 Rail402 날씨 거래 8건 조회

# 4. Docker 실행 (Render Blueprint 설정은 render.yaml 참고)
docker build -t sorofence . && docker run --rm -p 127.0.0.1:8787:8787 sorofence
```

Horizon에서 거래 137건을 조회해 원장 번호와 실행 결과를 대조합니다. 결제 37건은 [검증 코드](console/spend_receipts.py)가 계약 반환값과 이벤트를 순서대로 인코딩한 뒤 SHA-256 해시를 원장에 기록된 값과 비교합니다. `--archive`는 저장된 거래를 오프라인으로 검사합니다. 계약별 이벤트는 `--current`와 `--webauthn`으로 확인합니다.

`--contracts`는 1.5 XLM짜리 시장 보고서에 대해 HTTP 402 요청, 일회성 권한 등록·미리보기·결제, 계약 이벤트 XDR 대조, 200 응답, 재사용 시 402를 확인합니다. 로컬 Soroban 호스트에서 계정 인증과 RPC 응답의 거래 정보, 자산 식별자를 모의 처리합니다. RT-25는 공동서명 재사용 거절을, RT-28은 두 신고와 별도 정책 금고의 차단·해제를 실행합니다. 기존 x402 거래 11건은 일반 `spend` 기록입니다. `python3 scripts/demo-live-x402.py --capability`는 별도 테스트넷 계약을 배포하고 새 거래에 서명합니다.

이미지를 빌드한 뒤 `python3 scripts/verify-container.py sorofence`로 기본 포트, 빈 `PORT`와 사용자 지정 포트, 호스팅 환경의 `PORT` 우선순위를 확인할 수 있습니다. 외부 네트워크 연결과 포트 공개 없이 컨테이너 네 개를 차례로 실행하고 검사 후 제거합니다.

---

### FastAPI 유료 경로 확인

콘솔 의존성이나 wheel을 설치한 뒤 `python3 -m x402_demo.example_paid_app --check`를 실행합니다. 포트를 열거나 송금하지 않고 [예제 앱](x402_demo/example_paid_app.py)의 응답 본문과 `PAYMENT-REQUIRED` 헤더에서 경로, 가격, 수취인, 자산과 금고 주소를 대조합니다. `/premium`은 1.5 XLM, `/partner-feed`는 1 XLM을 요청하며 결제 전에는 둘 다 HTTP 402를 반환합니다. `--check`를 빼면 `http://127.0.0.1:8791`에서 예제 서버가 실행됩니다.

## 미끼 권한을 사용하면 어떻게 되나요?

[미끼 권한 실험](deploy/canary-onchain-proof.json)에서는 미끼 권한을 사용하자 `CanaryTriggered`가 기록되고 에이전트가 격리됐습니다. [미끼 요청](https://stellar.expert/explorer/testnet/tx/ad91fa6c52af99a3874b9147c87a7687c3cde2202300926020947b8d71699e7c) 다음 원장에서 [정상 권한을 사용한 별도 결제](https://stellar.expert/explorer/testnet/tx/a10baa6ffa128c886e25c1c5ad1f68e41bd68082626364409dd8543be83e31e0)도 `AgentQuarantined`로 거절됐습니다.

레지스트리는 서로 다른 금고의 신고를 집계합니다. 두 표 실험에서는 ZK 금고가 거절했고, 별도의 한 표 실험에서는 차단 해제 후 1 XLM이 이체됐습니다. [두 실험의 차이](docs/DEMO.md)를 거래별로 확인할 수 있습니다.

## 지갑 없이 지출 한도 확인하기

개요의 **같은 결제, 자정 전과 후**에서는 일일 한도와 ‘오늘 최대’, ‘최대 + 1스트룹’에 따라 SDK가 브라우저에서 두 시점의 잔여액을 계산합니다.

저장소 루트에서 `node packages/sorofence-sdk/examples/pilot.mjs`를 실행하면 별도 설치 없이 합성 결제 4건의 한도별 검토 건수와 필수 결제 보류 건수를 비교합니다. `--json`을 붙이면 각 결제의 판정도 확인할 수 있습니다.

[Node SDK 예제](packages/sorofence-sdk/README.md)는 하루 한도가 10 XLM이고 이미 8.5 XLM을 사용한 상태에서 두 금액을 따로 평가합니다. 1.5 XLM은 승인되고 1.5000001 XLM은 일일 한도 초과로 거절됩니다. 실제 송금은 발생하지 않습니다.

저장소 루트에서 `node --test packages/sorofence-sdk/test/policy.test.mjs`를 실행하면 별도 패키지 설치 없이 공통 사례 26건을 대조할 수 있습니다.

[세션 결제와 차단 해제](deploy/current-onchain-proof.json) 실험에서 C는 신고 전과 해제 후에 송금했습니다. `python3 scripts/verify-wasm.py --payment --compare-source`는 [해당 실험의 입력 13개](docs/payment-source.zip)를 대조하고, `python3 scripts/verify-registry-events.py --current`는 배포 해시 5개와 거래 7건을 확인합니다.

## 한눈에 보는 검증 상태

| 항목 | 결과 |
| --- | --- |
| **공동 차단과 해제** | [`CDSRYQ2F…KGZK`](https://stellar.expert/explorer/testnet/contract/CDSRYQ2FWO6UB74E5E2VMNP63DAP472T7AKAM62TVNNFOYD3VT7KKGZK)에서 차단 해제 후 D가 1 XLM을 송금했습니다. 별도 실험 [`CAPRC6AH…OJAU`](https://stellar.expert/explorer/testnet/contract/CAPRC6AHC2MMACOKPH4EVF22FK57ZNGXFHX6K6VAWUM6HQHR44NSOJAU)에서는 독립된 두 번째 신고 이후 C가 결제를 거절했습니다. |
| **소유자 금고** | [`CAY3NGCDVHNE5CS76ZJ5WW5AHGRTD6LN27J36QYKLMG6MJOFELQBYPP7`](https://stellar.expert/explorer/testnet/contract/CAY3NGCDVHNE5CS76ZJ5WW5AHGRTD6LN27J36QYKLMG6MJOFELQBYPP7)의 거래 22건 중 결제 판정은 13건입니다. 5건을 승인하고 8건을 거절했습니다. |
| **비공개 한도** | [`CAABG4WB…HXI4`](https://stellar.expert/explorer/testnet/contract/CAABG4WBOM3A6EHOLWWDPOXX33IV4JKQWP6JVSCPAYIOQ65F6AL2HXI4)에서 한도 10 XLM에 대해 4, 5, 1 XLM을 승인했습니다. 계약에는 한도의 커밋먼트를 저장하며 실험 문서에는 실제 한도를 공개했습니다. |
| **공동 서명과 스마트 계정** | [`CBKOS7NL…PXQY`](https://stellar.expert/explorer/testnet/contract/CBKOS7NL7KKKOFIISJDCRQRYWOB72YE5JNCTPE7JEL7WUS5MOUJ2PXQY)는 Merkle 허용 목록과 공동 서명을 확인했습니다. [`CCIAICHZ…TNXI`](https://stellar.expert/explorer/testnet/contract/CCIAICHZ3P6YV7MOYJLAZXAHNQLMLGJ6ZRNAHBBBPRZURJOWRYNUTNXI)는 소프트웨어로 생성한 WebAuthn 서명과 세션 키 송금을 확인했습니다. 별도로 거절 시뮬레이션 2건을 기록했습니다. |
| **격리와 세션 결제** | [`CAOSXHX3…IPDM`](https://stellar.expert/explorer/testnet/contract/CAOSXHX3SOGVPYQZ4X5D75NJCYUBB4M3WNSTM5ZNVAGPYRHXCNCWIPDM)는 미끼 권한 사용 후 에이전트를 격리했습니다. [`CCBNJI7O…74J4`](https://stellar.expert/explorer/testnet/contract/CCBNJI7O25UBOVUVFMNJ6WVQ7PQJFFB2NIUBXFU5AKQMPWFGLBNN74J4)는 세션 키로 1.5 XLM을 송금했습니다. 별도로 거절 시뮬레이션 2건을 기록했습니다. |
| **구매 권한 위임** | [`CDDMOONH…RGVS`](https://stellar.expert/explorer/testnet/contract/CDDMOONHA5R22VTQUYWDT3VVQEF7BXZZEJ5DMJC4ZHOIGMAN4VIARGVS)에서 다른 용도로 바꾼 요청, 승인한 요청, 재사용 요청이 각각 거절·승인·거절됐습니다. |
| **GitHub Actions CI** | [테스트 결과와 증빙 구분](docs/TEST_RESULTS.md)에서 항목별 통과·건너뛰기 수와 실시간 조회 범위를 확인할 수 있습니다. |
| **로컬 검증** | Node.js 22.12 이상에서 루트의 `npm ci --ignore-scripts`와 `npm run ui:install`을 실행한 뒤 `npm run test:js`와 `npm run test:ui`로 확인합니다. [전체 실행 방법](AGENTS.md#3-full-test-suites) |
| **GuardLint** | 규칙 20개로 계약 4개를 확인했습니다. [외부 계약 21개 벤치마크](guardlint/BENCHMARK.md)에는 이 중 17개를 적용했습니다. |
| **비교 평가** | [선정 사례](evaluation/REPORT.md)에서 A와 B는 각각 10건 중 1건, C는 10건을 차단했습니다. C가 거절한 정상 요청은 표본 12건 중 0건입니다. |
| **MCP 서버와 TypeScript SDK** | stdio JSON-RPC 도구 10개로 예산 증명과 공동 차단 등을 확인합니다. [SDK](packages/sorofence-sdk/README.md)로 주문 정보를 구성할 수 있습니다. |
| **거래 검증** | `python3 scripts/verify-submission.py --horizon`은 금고 8개의 소유자와 [거래 137건의 상태 및 원장 번호](README.md#testnet-verification-scope)를 대조합니다. 기록상 성공 136건과 비소유자 정책 변경 실패 1건입니다. 결제 승인 여부는 `python3 -m console.spend_events`로 따로 확인합니다. |

별도 Testnet 배포 옵션은 `node scripts/deploy-testnet.mjs --help`에서 확인할 수 있습니다. 소유자 모드에서는 기존 계정을 명시적으로 지정해야 합니다. 리허설 모드의 임시 키는 메모리에서만 사용하며 새 보고서는 기본적으로 `output/` 아래 별도 폴더에 저장됩니다.

`npm run verify:owner-xdr`로 [일시정지와 재개 거래](deploy/owner-xdr-rehearsal.json)를 확인합니다. Horizon에서 원장 6385649와 6385650의 서명된 거래를 읽고, 소유자·금고·호출 인자와 서명 전 XDR 해시를 대조합니다.

## 라이선스

MIT — [`LICENSE`](LICENSE)

[콘솔에 포함된 라이브러리와 글꼴의 라이선스](console/ui/dist/assets/third-party-notices.txt)

[대회 요건](RULES.md)
