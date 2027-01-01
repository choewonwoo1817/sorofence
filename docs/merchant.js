"use strict";
(() => {
  const pin = "cd893894d8567ba99a0e14611aecafb742c5544d6a10560f5ec3d806e1e46799";
  const horizon = "https://horizon-testnet.stellar.org/transactions/";
  const $ = id => document.getElementById(id);
  const names = ["seoul","busan","translation"];
  const titles = ["Seoul","Busan","Translation"];
  const korean = ["서울","부산","번역"];
  const staticLabels = [...document.querySelectorAll("[data-ko]")].map(el => [el,el.textContent]);
  let ko = navigator.language.startsWith("ko"), selected = 0, archive, state = "offline", count = 0;
  const t = (en,kr) => ko ? kr : en;
  const put = (id,value) => { $(id).textContent = value; };
  const title = i => t(titles[i],korean[i]);
  const testnetHash = row => row.hash || row.transaction;
  const records = () => [
    archive.control_setup, archive.weather.setup, archive.translation.setup,
    ...names.map(name=>archive.cases[name].payment),
    ...Object.values(archive.controls).map(c=>c.packet.data.payment)
  ];
  const texts = {
    offline:["Archive digest matched. Horizon unchecked.","보관 파일 해시 일치 · 원장 대조 전"],
    reading:["Matching signed transactions…","서명 거래 대조 중…"],
    complete:["All 8 envelopes, ledgers and results match Horizon.","거래 8건의 봉투·원장 번호·결과 일치"],
    unavailable:["Horizon unavailable. Showing the saved records.","원장 조회 불가 · 보관 기록 표시 중"],
    mismatch:["Horizon mismatch. Review the archived order before use.","원장 불일치 · 사용 전 원본 확인 필요"],
    corrupt:["Invalid archive. No records opened.","보관 파일 오류 · 열기 중단"]
  };
  function status() {
    put("progress",t(...texts[state])+(state==="reading"?" "+count+"/8":""));
    $("download").disabled = ["mismatch","corrupt","reading"].includes(state);
  }
  function row(parent,values,tag) {
    const tr=document.createElement(tag==="td"?"tr":"span");
    for (const v of values) {
      const el=document.createElement(tag);
      el.textContent=v;
      tr.append(el);
    }
    parent.append(tr);
  }
  function requestForTranslation(c) {
    const a=archive.translation.account,plan=c.plan.data;
    return {domain:"sorofence.testnet.redelivery",order:a.batch+"-POST-"+plan.content,
      intent:c.intent,transaction:c.payment.hash,payer:a.payer,merchant:c.offer.accepts[0].payTo,
      method:plan.method,url:plan.url,body_sha256:plan.content};
  }
  function choose(i) {
    selected=i;
    const hold=i===2, key=names[i], c=archive.cases[key];
    [...$("rows").children].forEach((button,index)=>button.setAttribute("aria-pressed",String(i===index)));
    put("product",title(i));
    put("status",hold?t("Review","확인 필요"):t("Received","수령 완료"));
    $("status").classList.toggle("hold",hold);
    put("signed",hold?t("Separate pair","별도 키 쌍"):t("Owner + ","소유자 + ")+(i===1?"B":"A"));
    put("settled",t("Settled","결제 완료"));
    put("delivered",hold?"HTTP 402":"HTTP 200");
    $("delivered").classList.toggle("hold",hold);
    put("explain",hold
      ?t("The first client read zero bytes. The same payment ID returned 402 on retry. Request the result or a refund with the original receipt.",
         "첫 요청에서 읽은 응답은 0바이트였다. 같은 결제 ID로 다시 요청하자 402가 돌아왔다. 원결제 영수증으로 결과 또는 환불을 요청한다.")
      :t("The seller received one payment. Stellar rejected the alternate key in a simulation after settlement. The response matches the single-signer purchase byte for byte.",
         "판매자 지급은 한 번이었다. 결제 후 대체 키로 시뮬레이션하자 거절됐다. 응답은 단일 키 주문과 바이트 단위로 일치한다."));
    const payload=hold?requestForTranslation(c):JSON.parse(atob(c.response.body));
    put("body",JSON.stringify(hold?{method:payload.method,paid:"0.002 test USDC",retry:402,transaction:payload.transaction}:payload,null,2));
    $("tx").href=horizon+c.payment.hash;
    $("compare").hidden=hold;
    if (!hold) $("compare").href=horizon+archive.controls[key].packet.data.payment.transaction;
    put("download",hold?t("Save request","재전송 요청서 저장"):t("Save response","응답 저장"));
    $("download").onclick=()=>{
      const blob=new Blob([hold?JSON.stringify(payload):atob(c.response.body)],{type:"application/json"});
      const a=document.createElement("a");
      a.download=hold?"translation-request.json":key+".json";
      a.href=URL.createObjectURL(blob);
      a.click();
      setTimeout(()=>URL.revokeObjectURL(a.href),2000);
    };
  }
  function render() {
    document.documentElement.lang=ko?"ko":"en";
    put("language",ko?"English":"한국어");
    for (const [el,en] of staticLabels) el.textContent=ko?el.dataset.ko:en;
    status();
    if (!archive) return;
    $("rows").replaceChildren();
    names.forEach((name,i)=>{
      const c=archive.cases[name],button=document.createElement("button");
      button.className="row";
      button.onclick=()=>choose(i);
      row(button,[title(i),(Number(c.offer.accepts[0].amount)/1e7).toFixed(3)+" USDC"],"span");
      row(button,["#"+c.payment.ledger,i===2?t("Review","확인 필요"):t("Received","수령 완료")],"small");
      $("rows").append(button);
    });
    $("fees").replaceChildren();
    row($("fees"),[t("One signer","단일 키"),archive.control_setup.fee_charged,"0",archive.controls.seoul.sponsor_fee.toLocaleString("en")],"td");
    row($("fees"),[t("Owner + A or B","소유자 + A 또는 B"),archive.weather.setup.fee_charged,"0",
      Number(archive.cases.seoul.payment.fee_charged).toLocaleString("en")],"td");
    choose(selected);
  }
  $("language").onclick=()=>{ko=!ko;render();};
  $("live").onclick=async()=>{
    if ($("live").disabled) return;
    const unresolved = state === "mismatch";
    $("live").disabled=true;
    count=0;state="reading";status();
    try {
      for (const r of records()) {
        const res=await fetch(horizon+testnetHash(r),{cache:"no-store",credentials:"omit",
          redirect:"error",signal:AbortSignal.timeout(12000)});
        if (!res.ok) throw Error();
        const tx=await res.json();
        if (tx.successful!==true || tx.hash!==testnetHash(r) || tx.ledger!==r.ledger ||
            tx.envelope_xdr!==r.envelope_xdr || tx.result_xdr!==r.result_xdr) {
          state="mismatch";return;
        }
        count++;status();
      }
      state="complete";
    } catch {
      // A network outage cannot clear an earlier discrepancy.
      state = unresolved ? "mismatch" : "unavailable";
    }
    finally { $("live").disabled=false;status(); }
  };
  async function load() {
    try {
      const bytes=Uint8Array.from(atob(globalThis.merchantRecords),c=>c.charCodeAt(0));
      const hash=await crypto.subtle.digest("SHA-256",bytes);
      if (Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,"0")).join("")!==pin) throw Error();
      archive=JSON.parse(new TextDecoder().decode(bytes));
      if(new Set(records().map(testnetHash)).size!==8) throw Error();
      render();
      $("desk").hidden=false;
      $("live").disabled=false;
    } catch { archive=null; state="corrupt"; render(); }
  }
  load();
})();
