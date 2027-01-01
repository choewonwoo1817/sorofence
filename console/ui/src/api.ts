/* Typed fetch client for the SoroFence console FastAPI backend. */

let apiToken = "";
// Deliberately memory-only: refresh/closing the page clears the credential.
export function setApiToken(token: string): boolean {
  if (/[^\x20-\x7e]/.test(token)) return false;
  apiToken = token.trim();
  return true;
}

export function mergeLiveStatus(previous: LiveStatus | null, next: LiveStatus): LiveStatus {
  // Stale state is for display only: ok remains false, disabling signing.
  if (!next.ok && previous && next.contract_id === previous.contract_id) return { ...previous, ...next };
  return next;
}

export class ApiError extends Error {
  status: number;
  detail: unknown;
  constructor(status: number, message: string, detail?: unknown) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}

function detailMessage(detail: unknown, fallback: string): string {
  if (typeof detail === "string") return detail;
  if (detail && typeof detail === "object") {
    const obj = detail as Record<string, unknown>;
    if (typeof obj.detail === "string") return obj.detail;
    if (typeof obj.code === "string") return `${obj.code}: ${obj.detail ?? ""}`;
    return JSON.stringify(detail);
  }
  return fallback;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    signal: init?.signal ?? (init?.method === "POST" ? undefined : AbortSignal.timeout(30_000)),
  });
  const text = await res.text();
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  if (!res.ok) {
    if (res.status === 401 && typeof window !== "undefined") window.dispatchEvent(new Event("api-auth-required"));
    const detail = (body as { detail?: unknown } | null)?.detail ?? body;
    throw new ApiError(res.status, detailMessage(detail, `HTTP ${res.status}`), detail);
  }
  // All console endpoints return a JSON object. Some hosting fallback
  // pages return the HTML shell with HTTP 200 while a service is starting.
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new ApiError(res.status, "Expected a JSON object from " + path.split("?")[0]);
  }
  return body as T;
}

export function apiGet<T>(path: string): Promise<T> {
  const refresh = /^\/api\/live\/(?:status|events|agent)\?/.test(path)
    && !path.includes("\\") && new URLSearchParams(path.slice(path.indexOf("?") + 1)).get("refresh") === "1";
  return request<T>(path, {
    redirect: "error",
    headers: { Accept: "application/json", ...(refresh && apiToken ? { Authorization: "Bearer " + apiToken } : {}) },
  });
}

export function apiPost<T>(path: string, payload?: unknown, signal?: AbortSignal): Promise<T> {
  if (!path.startsWith("/api/") || path.includes("\\") || path.includes("..")) {
    return Promise.reject(new Error("API writes require a local /api/ path"));
  }
  return request<T>(path, {
    method: "POST",
    signal,
    headers: { "Content-Type": "application/json", Accept: "application/json", ...(apiToken ? { Authorization: `Bearer ${apiToken}` } : {}) },
    redirect: "error",
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
}

// ---------------------------------------------------------------------------
// Response models
// ---------------------------------------------------------------------------

export interface DeploymentInfo {
  id: string;
  kind: string;
  status: string;
  contract_id: string | null;
  generated_at: string | null;
  label: string;
  label_ko: string;
  rpc_url?: string;
  explorer_base?: string;
}

export interface RecordedQuorum {
  registry_id: string;
  recorded_at: string | null;
  quorum: number;
  steps: Array<Pick<RegistryStep, "tx_hash" | "ledger" | "outcome">>;
}

export interface StateResponse {
  quorum_timeline: RecordedQuorum | null;
  recovery_timeline: RecordedQuorum | null;
  decisions: DecisionEvent[];
  mode: string;
  title: string;
  title_ko: string;
  deployments: DeploymentInfo[];
  default_live_contract: string | null;
  x402: { source: string; contract_id: string; resources: number } | null;
  parity: { total: number; passed: number; ready: boolean; expected: number };
  evidence: {
    status: string;
    contract_id: string | null;
    tx_count?: number;
    generated_at?: string | null;
    parity?: { total: number; passed: number } | null;
  };
  rehearsal: { status: string; contract_id?: string | null; tx_count?: number };
}

export interface PolicyView {
  active: boolean;
  per_tx_limit: string;
  daily_limit: string;
  allowed_merchants: string[];
  expires_at: number;
}

export interface MerchantLabel {
  address?: string;
  id: string;
  label: string;
  label_ko: string;
}

export interface LiveAgent {
  id: string;
  role?: string;
  label: string;
  label_ko: string;
  address: string;
  status: string;
  policy: PolicyView | null;
  merchant_labels?: MerchantLabel[];
  spent_today: string;
  daily_remaining: string;
  day: number;
}

export interface LiveStatus {
  ok: boolean;
  source: string;
  degraded?: boolean;
  rpc_url?: string;
  contract_id?: string;
  fetched_at?: number;
  latest_ledger?: { sequence: number; close_time: number; protocol_version?: number };
  now?: number;
  day?: number;
  owner?: string;
  token?: string;
  paused?: boolean;
  vault_balance?: string;
  stats?: Record<string, string>;
  agents?: LiveAgent[];
  explorer_url?: string;
  error?: string;
  fallback?: string | null;
  snapshot?: {
    paused: boolean;
    vault_balance: string;
    stats: Record<string, string>;
    agents: Array<Record<string, unknown>>;
  } | null;
  recorded_at?: string | null;
}

export interface DecisionEvent {
  sim_tx?: string | null;
  event: "SpendApproved" | "SpendDenied" | string;
  approved: boolean;
  reason: string;
  agent?: string | null;
  agent_id: string;
  agent_label: string;
  agent_label_ko: string;
  merchant?: string | null;
  merchant_id: string;
  merchant_label: string;
  merchant_label_ko: string;
  amount: string | null;
  amount_xlm: string | null;
  spent_today: string | null;
  daily_remaining: string | null;
  ledger: number | null;
  timestamp: number | null;
  tx_hash: string | null;
  explorer_url: string | null;
}

export interface LiveEventsResponse {
  ok: boolean;
  source: string;
  degraded?: boolean;
  contract_id?: string;
  fetched_at?: number;
  events: DecisionEvent[];
  count?: number;
  error?: string;
  recorded_at?: string | null;
}

export interface LiveAgentResponse {
  ok: boolean;
  degraded?: boolean;
  events_source?: string;
  events_recorded_at?: string | null;
  events_error?: string | null;
  error?: string;
  contract_id?: string;
  agent?: LiveAgent;
  events?: DecisionEvent[];
}

export interface LivePreviewResponse {
  ok: boolean;
  error?: string;
  receipt?: {
    approved: boolean; reason: string; spent_today: number; daily_remaining: number; day: number;
    spent_today_stroops?: string; daily_remaining_stroops?: string;
  };
  amount_xlm?: string;
  authority?: string;
}

export interface CatalogResource {
  id: string;
  path: string;
  title: string;
  title_ko: string;
  description: string;
  description_ko: string;
  merchant_id: string;
  merchant_address: string;
  amount: string;
  amount_xlm: string;
  agent_id: string;
  approved: boolean;
  reason: string;
  scenario: "normal" | "rogue";
  rogue_case: string | null;
  expected_http: number;
  proof_tx: string | null;
  proof_ledger: number | null;
  proof_label: string | null;
  explorer_url: string | null;
}

export interface RegistryStats {
  issued_total: number;
  open_challenges: number;
  redeemed_count: number;
  used_nonces: number;
  recent_redemptions: Array<{
    nonce: string;
    tx_hash: string;
    resource_id: string;
    payer: string | null;
    amount: string | null;
    redeemed_at: number;
  }>;
  ttl_seconds: number;
  persistent: boolean;
}

export interface ScenarioMeta {
  id: string;
  resource: string;
  include_replay?: boolean;
}

export type CatalogResponse = {
  available: false;
  resources: [];
  scenarios: ScenarioMeta[];
  contract_id?: never;
  registry?: never;
  session?: never;
} | {
  available: true;
  source: string;
  contract_id: string;
  rpc_url: string;
  explorer_base: string;
  accounts: Record<string, string>;
  token: string;
  resources: CatalogResource[];
  scenarios: ScenarioMeta[];
  registry: RegistryStats;
  session?: { settled: number; denied: number; replays: number; total: number } | null;
};

export interface ScenarioStep {
  id: string;
  title: string;
  status: string;
  ok: boolean;
  summary: string;
  http_status: number | null;
  data: Record<string, unknown>;
}

export interface ScenarioResult {
  passed: boolean;
  scenario: string;
  resource_id: string;
  title: string;
  title_ko: string;
  agent_id: string;
  expected_http: number;
  outcome: string;
  http_status: number;
  code: string;
  steps: ScenarioStep[];
  receipt: Record<string, unknown> | null;
  checks: Array<{ id: string; ok: boolean; detail: string }>;
  tx: { hash?: string; ledger?: number; created_at?: number; explorer_url?: string } | null;
}

export interface DemoRunResponse {
  result: ScenarioResult;
  registry: RegistryStats;
}

export interface ScanFinding {
  rule_id: string;
  severity: string;
  title: string;
  message: string;
  file: string;
  line: number;
  column: number;
  snippet: string;
  remediation: string;
  reference?: string;
  function?: string | null;
}

export interface ScanResponse {
  scan_path: string;
  file_count: number;
  target: string;
  file: string;
  rule_count: number;
  summary: { critical: number; high: number; medium: number; low: number; total?: number };
  risk: { score: number; grade: string };
  findings: ScanFinding[];
  rule_catalog: Array<{ id: string; title: string; severity: string; description: string }>;
}

export interface OwnerPrepareResponse {
  hash: string;
  ok: boolean;
  contract_id: string;
  owner: string;
  action: string;
  method: string;
  summary: Record<string, unknown>;
  network_passphrase: string;
  xdr: string;
}

export interface OwnerSubmitResponse {
  ok: boolean;
  status: string;
  hash?: string;
  ledger?: number;
  explorer_url?: string;
  error?: string;
}

// Red-team matrix -------------------------------------------------------------

export interface RedteamProbe {
  probe: string;
  kind?: "detect" | "clean";
  technique: string;
  expected_detected: boolean;
  detected: boolean;
  rules: string[];
  grade: string;
  finding_count: number;
  note?: string;
}

export interface RedteamScenario {
  id: string;
  title: string;
  category: string;
  attack: string;
  defense_layer: string;
  expected: string;
  outcome: "blocked" | "partial" | "bypassed" | "record_verified";
  blocked: boolean;
  observed: string;
  payload: Record<string, unknown>;
  evidence: Record<string, unknown>;
  residual_limits: string[];
}

export interface RedteamReport {
  available: boolean;
  source?: string;
  detail?: string;
  schema?: string;
  generated_at?: string;
  harness?: string;
  target?: { contract_id: string; fixture: string; code_paths: string[] };
  summary?: {
    total: number;
    blocked: number;
    partial: number;
    record_verified?: number;
    bypassed: number;
    block_rate: number;
    fully_defended_or_partial_rate: number;
    regression: boolean;
  };
  scenarios?: RedteamScenario[];
  live_testnet?: RedteamLiveReport | null;
}

export interface RedteamLiveScenario {
  id: string;
  title: string;
  attack: string;
  expected: string;
  outcome: "blocked" | "bypassed";
  blocked: boolean;
  observed: string;
  contract_id: string;
  tx_hash: string | null;
  ledger: number | null;
  created_at: number | null;
  explorer_url: string | null;
  contract_explorer_url: string;
  evidence: Record<string, unknown>;
}

export interface RedteamLiveReplayStep {
  phase: string;
  step: string;
  http_status: number;
  code: string;
  error: string | null;
}

export interface RedteamLiveReport {
  available: boolean;
  source?: string;
  detail?: string;
  schema?: string;
  generated_at?: string;
  network?: string;
  rpc_url?: string;
  explorer_base?: string;
  contract_id?: string;
  contract_explorer_url?: string;
  wasm?: { file: string; sha256: string; size: number };
  scenarios?: RedteamLiveScenario[];
  normal_settlement?: {
    approved: boolean;
    tx_hash: string | null;
    ledger: number | null;
    created_at: number | null;
    explorer_url: string | null;
    spend?: Record<string, unknown>;
  };
  x402_replay?: RedteamLiveReplayStep[];
  final_state?: Record<string, unknown>;
  summary?: {
    total: number;
    blocked: number;
    bypassed: number;
    block_rate: number;
    normal_settlement_approved: boolean;
    sqlite_wal_mode: string;
    sqlite_replay_survived_restart: boolean;
    note: string;
  };
}

// Escalations (owner approval queue) ------------------------------------------

export interface EscalationChange {
  field: string;
  before: unknown;
  after: unknown;
  display: string;
}

export interface PolicyDiffField {
  field: string;
  kind: "amount" | "timestamp" | "boolean" | string;
  before: number | boolean;
  after: number | boolean;
  before_xlm?: string;
  after_xlm?: string;
  delta?: number;
  delta_xlm?: string;
  delta_pct?: string | null;
  before_iso?: string | null;
  after_iso?: string | null;
  delta_days?: number | null;
  delta_seconds?: number | null;
  direction: string;
  changed: boolean;
  display: string;
}

export interface PolicyDiffWarning {
  code: string;
  field: string;
  address?: string;
  message: string;
}

export interface PolicyDiff {
  changed: boolean;
  changed_fields: string[];
  fields: PolicyDiffField[];
  added_merchants: string[];
  removed_merchants: string[];
  added_merchant_count: number;
  removed_merchant_count: number;
  new_external_counterparty: boolean;
  active: { before: boolean; after: boolean; changed: boolean };
  summary: string[];
  warnings: PolicyDiffWarning[];
}

export interface BlastRadius {
  worst_case_daily_exposure_xlm: string;
  worst_case_daily_before_xlm: string;
  worst_case_daily_delta_xlm: string;
  worst_case_daily_delta_pct: string | null;
  worst_case_per_tx_xlm: string;
  worst_case_30d_exposure_xlm: string;
  worst_case_30d_before_xlm: string;
  worst_case_30d_delta_xlm: string;
  horizon_days: number;
  horizon_days_before: number;
  horizon_capped_by_expiry: boolean;
  calendar_basis: "utc_dates_inclusive";
  remaining_days: number | null;
  remaining_days_before: number | null;
  expires_at: number;
  expires_at_before: number;
  expires_at_iso: string | null;
  new_merchant_daily_exposure_xlm: string;
  added_merchants: string[];
  note: string;
  computed_at: number;
}

export interface EscalationItem {
  analysis_error?: string;
  id: string;
  contract_id: string | null;
  created_at: number;
  status: "open" | "prepared" | "resolved" | "dismissed";
  source: string;
  resource_id: string | null;
  agent_id: string;
  agent_address: string;
  merchant_id: string;
  merchant_address: string;
  merchant_label: string;
  amount: string;
  amount_xlm: string;
  reason: string;
  reason_label: string;
  denial_tx_hash: string | null;
  policy_source: string | null;
  policy_before: { active: boolean; per_tx_limit: string; daily_limit: string; allowed_merchants: string[]; expires_at: number };
  proposal: {
    action: string;
    params: { agent: string; policy: { active: boolean; per_tx_limit: string; daily_limit: string; allowed_merchants: string[]; expires_at: number } };
    changes: EscalationChange[];
    projected_decision: { approved: boolean; reason: string; spent_today: string; daily_remaining: string; day: number };
  };
  prepared: {
    owner?: string;
    contract_id?: string;
    method?: string;
    summary?: Record<string, unknown>;
    xdr?: string;
    prepared_at?: number;
    policy_diff?: PolicyDiff;
    blast_radius?: BlastRadius;
  } | null;
  policy_diff?: PolicyDiff;
  blast_radius?: BlastRadius;
  resolution: { status: string; tx_hash: string | null; note: string; at: number } | null;
}

export interface EscalationListResponse {
  items: EscalationItem[];
  counts: Record<string, number>;
  total: number;
  escalatable_reasons: string[];
  non_escalatable_reasons: string[];
}

export interface EscalationSubmitResponse {
  outcome: string;
  item: EscalationItem | null;
  detail: string;
  decision?: { approved: boolean; reason: string; spent_today: string; daily_remaining: string; day: number };
  agent_id?: string;
  merchant_id?: string;
  amount?: string;
  deduplicated?: boolean;
}

export interface EscalationPrepareResponse {
  prepare: OwnerPrepareResponse;
  item: EscalationItem;
  policy_diff?: PolicyDiff;
  blast_radius?: BlastRadius;
}

// Audit receipts ---------------------------------------------------------------

export interface AuditReceipt {
  tx_hash: string;
  ledger: number | null;
  created_at: number | null;
  outcome: "settled" | "denied" | string;
  http_status: number;
  verified: boolean;
  resource_id: string;
  path: string | null;
  agent_id: string;
  merchant_id: string;
  merchant: string | null;
  payer: string | null;
  amount: string;
  amount_xlm: string;
  nonce: string | null;
  reason: string | null;
  checks_passed: number;
  checks_total: number;
  replays_blocked: number;
  contract_id: string | null;
  explorer_url: string | null;
  policy_event: string;
}

export type AuditFilter = "all" | "settled" | "denied" | "verified";

export interface AuditReceiptsResponse {
  matched: number;
  offset: number;
  available: boolean;
  source: string | null;
  contract_id: string | null;
  generated_at: string | null;
  counts: { total: number; settled: number; denied: number; verified: number };
  receipts: AuditReceipt[];
  csv_columns: string[];
}

// MCP server catalog -----------------------------------------------------------

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: {
    type: string;
    properties?: Record<string, { type: string; description?: string; enum?: string[]; minimum?: number; maximum?: number }>;
    required?: string[];
  };
}

export interface McpInfoResponse {
  server: { name: string; title: string; version: string; transport: string; protocol: string; entry_point: string; command: string; package: string; module_path: string };
  safety_scope: string;
  safety: { signs_transactions: boolean; submits_transactions: boolean; moves_funds: boolean; holds_keys: boolean };
  tools: McpToolDefinition[];
  configs: { claude_desktop: Record<string, unknown>; cursor: Record<string, unknown> };
}


// Capabilities -------------------------------------------------------------

export interface CapabilityNullifier {
  cap_id: string;
  consumed_ledger: number;
  consumed_at: number;
}

export interface CapabilityDelegation {
  parent_cap_id: string | null;
  depth: number;
  max_depth: number;
  delegated_amount: string;
  delegated_amount_xlm: string;
}

export interface CircuitBreakerStatus {
  max_consecutive_denials: number;
  consecutive_denials: number;
  total_denials: number;
  quarantined: boolean;
  quarantined_at: number;
  last_deny_reason: string;
}

export interface CapabilityStep {
  id: string;
  label: string;
  method: string;
  tx_hash: string;
  ledger: number;
  status: string;
  explorer_url: string;
  outcome: string;
  fee_charged_stroops: number | null;
  min_resource_fee_stroops: number | null;
  cpu_insns: number | null;
  mem_bytes: number | null;
}

export interface CapabilityBenchmark {
  available: boolean;
  detail?: string;
  contract_id?: string;
  explorer_url?: string;
  generated_at?: string;
  wasm?: { size: number; sha256: string };
  steps?: CapabilityStep[];
  summary?: { total_txs: number; all_success: boolean; v6_invariants_proven: number };
}

export interface CanaryMeta {
  agent: string;
  triggered: boolean;
  triggered_at: number;
  triggered_ledger: number;
}

export interface AuditChainHead {
  seq: number;
  head: string;
  last_ledger: number;
  last_timestamp: number;
}

export interface AuditChainVerification {
  ok: boolean;
  verified_entries?: number;
  seq?: number;
  computed_head?: string;
  error?: string;
  detail?: string;
}

export interface AuditChainState {
  head: AuditChainHead;
  entries: Array<Record<string, unknown>>;
  verification: AuditChainVerification;
}

export interface AuditChainTamperReport {
  ok: boolean;
  head: AuditChainHead;
  entries_count: number;
  authentic: AuditChainVerification;
  tamper_omit_first: AuditChainVerification;
}

export interface CanaryProof {
  available: boolean;
  detail?: string;
  generated_at?: string;
  policy_v7?: {
    contract_id: string;
    explorer_url: string;
    wasm: { size: number; sha256: string };
    audit_chain_verified?: boolean;
    audit_head_seq?: number;
    audit_head_hex?: string;
    steps: CapabilityStep[];
  };
  smart_account?: {
    contract_id: string;
    explorer_url: string;
    wasm: { size: number; sha256: string };
    steps: CapabilityStep[];
  };
  summary?: { total_txs: number; all_success: boolean };
}

export interface CapabilityRecord {
  cap_id: string;
  label: string;
  status:
    | "active"
    | "consumed"
    | "expired"
    | "revoked"
    | "parent_revoked"
    | "canary_armed"
    | "canary_triggered"
    | "missing"
    | string;
  agent_id: string;
  agent: string;
  merchant_id: string;
  merchant: string;
  token: string;
  max_amount: string;
  max_amount_xlm: string;
  expiry_ledger: number;
  active: boolean;
  intent_hash: string;
  intent: Record<string, unknown> | null;
  canonical_intent_json: string | null;
  nullifier: CapabilityNullifier | null;
  nullifier_consumed: boolean;
  delegation?: CapabilityDelegation | null;
  canary?: CanaryMeta | null;
  proof_count: number;
}

export interface IntentDiffField {
  field: string;
  expected: string | number;
  actual: string | number;
}

export interface IntentDiff {
  matches: boolean;
  expected_hash: string;
  actual_hash: string;
  fields: IntentDiffField[];
}

export interface CapabilityProof {
  seq: number;
  cap_id: string;
  label: string;
  agent_id: string;
  agent: string;
  merchant_id: string;
  merchant: string;
  amount: string;
  amount_xlm: string;
  authorized_intent_hash: string;
  attempted_intent_hash: string;
  intent_matches: boolean;
  intent_diff: IntentDiff | null;
  attempted_intent: Record<string, unknown> | null;
  approved: boolean;
  reason: string;
  spent_today: string;
  daily_remaining: string;
  day: number;
  ledger: number;
  timestamp: number;
  nullifier_after: boolean;
  status_after: string;
}

export interface CapabilityStats {
  total: number;
  active: number;
  consumed: number;
  expired: number;
  revoked: number;
  blocked_attempts: number;
  approved_spends: number;
}

export interface CapabilityState {
  available: boolean;
  model: string;
  token: string;
  ledger: number;
  now: number;
  day: number;
  vault_balance: string;
  vault_balance_xlm: string;
  paid_out: Record<string, { amount: string; amount_xlm: string }>;
  accounts: Record<string, string>;
  stats: CapabilityStats;
  capabilities: CapabilityRecord[];
  circuit_breakers?: Record<string, CircuitBreakerStatus>;
  allowed_merchants?: Record<string, string[]>;
  audit_chain?: AuditChainState;
  proofs: CapabilityProof[];
  deny_trail: Array<Record<string, unknown>>;
  spend_trail: Array<Record<string, unknown>>;
  delegation_trail?: Array<Record<string, unknown>>;
  quarantine_trail?: Array<Record<string, unknown>>;
}

export interface CapabilityActionResponse {
  ok: boolean;
  result: CapabilityProof & { capability: CapabilityRecord };
  state: CapabilityState;
}

export interface CapabilityMintPayload {
  agent_id?: string;
  merchant_id?: string;
  resource?: string;
  task_id?: string;
  max_amount_xlm?: string;
  expiry_offset_ledgers?: number;
  label?: string;
}

export interface PasskeyStep {
  id: string;
  label: string;
  method: string;
  signer_mode?: string;
  tx_hash: string;
  ledger: number;
  status: string;
  explorer_url: string;
  outcome: string;
  fee_charged_stroops: number | null;
  cpu_insns: number | null;
  read_bytes: number | null;
  write_bytes: number | null;
}

export interface PasskeyAuditEntry {
  tx_hash: string;
  seq: number;
  prev_head: string;
  new_head: string;
  event_kind: number;
  reason: string;
  amount: string;
  cap_id: string;
  agent: string;
  merchant: string;
  ledger: number;
  timestamp: number;
}

export interface PasskeyProof {
  available: boolean;
  detail?: string;
  schema?: string;
  generated_at?: string;
  network?: string;
  policy_v8?: {
    contract_id: string;
    explorer_url: string;
    plaintext_allowed_merchants_count: number;
    merkle_tree_merchants_count: number;
    merkle_root_hex: string;
    cosign_digest_hex: string;
    cosign_digest_onchain_matched: boolean;
    audit_head_seq: number;
    audit_head_hex: string;
    wasm: { size: number; sha256: string };
    steps: PasskeyStep[];
    audit_chain_entries?: PasskeyAuditEntry[];
    audit_chain_verification?: { ok: boolean; verified_entries: number; seq?: number; computed_head: string };
    audit_chain_tamper_omit_proof?: { ok: boolean; error?: string; detail?: string };
  };
  smart_account_v2?: {
    contract_id: string;
    explorer_url: string;
    owner_passkey_secp256r1_sec1_hex: string;
    wasm: { size: number; sha256: string };
    steps: PasskeyStep[];
    rejected_simulations: Array<{ id: string; expected: string; error: string }>;
  };
  summary?: {
    total_txs: number;
    policy_v8_txs: number;
    smart_account_v2_txs: number;
    rejected_simulations: number;
    all_success: boolean;
  };
}

export interface BudgetStep {
  id: string;
  label: string;
  method: string;
  tx_hash: string;
  ledger: number;
  status: string;
  explorer_url: string;
  outcome: string;
  fee_charged_stroops: number | null;
  cpu_insns: number | null;
  prover_ms?: number;
}

export interface PrivateBudgetProof {
  available: boolean;
  release?: string;
  network?: string;
  status?: string;
  cryptography?: {
    curve: string;
    commitment_scheme: string;
    range_proof: string;
    bit_width: number;
    max_hidden_units: number;
    plaintext_budget_bytes_onchain: number;
  };
  contract?: {
    name: string;
    contract_id: string;
    wasm_bytes: number;
    wasm_sha256: string;
    explorer_url: string;
  };
  demo_scenario?: {
    hidden_daily_limit_xlm: string;
    unit_stroops: string;
    limit_commitment_hex: string;
    onchain_policy_fields: string[];
    has_plaintext_daily_limit_field: boolean;
  };
  final_state?: {
    approved: number;
    denied: number;
    zk_proofs_verified: number;
    total_spent_stroops: string;
    vault_balance_stroops: string;
  };
  steps?: BudgetStep[];
}

export interface BudgetProofResponse {
  ok: boolean;
  approved: boolean;
  reason: string;
  limit_commitment_hex: string;
  intent_hash_hex?: string;
  bit_width: number;
  bit0_commit_hex?: string;
  new_spent_units: number;
  remaining_units: number;
  prover_ms?: number;
  verifier_ms?: number;
  plaintext_budget_onchain_bytes: number;
}

export interface RegistryStep {
  id: string;
  org: string;
  contract_id: string;
  method: string;
  label: string;
  tx_hash: string;
  ledger: number;
  status: string;
  explorer_url: string;
  outcome: string;
  fee_charged_stroops: number | null;
  cpu_insns: number | null;
}

export interface RegistryProof {
  authorization_simulation?: { observed_error: string } | null;
  available: boolean;
  release?: string;
  status?: string;
  headline?: string;
  contracts?: Record<
    string,
    { name: string; contract_id: string; wasm_bytes: number; wasm_sha256: string; explorer_url: string }
  >;
  cross_contract_assertions?: {
    blocked_before_canary: boolean;
    blocked_after_canary: boolean;
    org_b_zk_auto_blocked_before_bn254: boolean;
    org_c_smart_account_rejected: { id: string; expected: string; error: string };
    org_d_policy_auto_blocked: boolean;
    governance_clear_restored_normal_spend: boolean;
  };
  steps?: RegistryStep[];
}

export interface CapabilityRedeemPayload {
  amount_xlm?: string;
  agent_id?: string;
  merchant_id?: string;
  attempt_resource?: string;
  attempt_max_unit_price_xlm?: string;
  intent_hash?: string;
}

// Endpoint helpers ----------------------------------------------------------

// Reject incomplete startup responses before rendering. The caller can show
// its existing unavailable state and retry these reads on reconnect.
async function checkedGet<T>(path: string, valid: (body: T) => boolean): Promise<T> {
  const body = await apiGet<T>(path);
  if (!valid(body)) throw new ApiError(200, "Incomplete response from " + path.split("?")[0]);
  return body;
}

async function submitOwnerAction(signedXdr: string, hash: string): Promise<OwnerSubmitResponse> {
  if (!/^[a-f0-9]{64}$/.test(hash)) throw new Error("Missing prepared transaction hash");
  const explorer_url = "https://stellar.expert/explorer/testnet/tx/" + hash;
  try {
    const result = await apiPost<OwnerSubmitResponse>("/api/owner/submit", {
      signed_xdr: signedXdr, expected_hash: hash,
    }, AbortSignal.timeout(90_000));
    if (result.hash === hash) {
      const final = result.status === "SUCCESS" || result.status === "FAILED";
      if ((final && Number.isSafeInteger(result.ledger) && Number(result.ledger) > 0 &&
           result.ok === (result.status === "SUCCESS")) || (result.status === "ERROR" && result.ok === false)) {
        return { ...result, explorer_url };
      }
    }
  } catch (error) {
    if (error instanceof ApiError && [400, 401, 403, 422].includes(error.status)) throw error;
  }
  // Delivery may have succeeded even when the console response was lost.
  return { ok: false, status: "UNCONFIRMED", hash, explorer_url };
}

export const endpoints = {
  state: () => checkedGet<StateResponse>("/api/state", (body) =>
    typeof body.mode === "string" && typeof body.evidence?.status === "string" &&
    typeof body.parity?.ready === "boolean" && Array.isArray(body.decisions) &&
    Array.isArray(body.deployments) && [body.quorum_timeline, body.recovery_timeline].every(
      (trial, index) => trial == null || (
        trial.quorum === (index === 0 ? 2 : 1) &&
        Array.isArray(trial.steps) && trial.steps.length === (index === 0 ? 4 : 5) &&
        trial.steps.every((step) => Number.isSafeInteger(step?.ledger) &&
          typeof step.tx_hash === "string" && typeof step.outcome === "string")
      ),
    ),
  ),
  health: () => apiGet<{ status: string; mode: string; auth_required: boolean }>("/api/health"),
  liveStatus: (refresh = false) => checkedGet<LiveStatus>(
    `/api/live/status${refresh ? "?refresh=1" : ""}`,
    (body) => body.ok === true
      ? Boolean(body.contract_id) && Array.isArray(body.agents)
      : body.ok === false && (body.snapshot == null || Array.isArray(body.snapshot.agents)),
  ),
  liveEvents: (limit = 25, refresh = false) =>
    checkedGet<LiveEventsResponse>(
      `/api/live/events?limit=${limit}${refresh ? "&refresh=1" : ""}`,
      (body) => typeof body.ok === "boolean" && Array.isArray(body.events),
    ),
  liveAgent: (agent: string, refresh = false) =>
    apiGet<LiveAgentResponse>(`/api/live/agent?agent=${encodeURIComponent(agent)}${refresh ? "&refresh=1" : ""}`),
  livePreview: (agent: string, merchant: string, amountXlm: string) =>
    apiGet<LivePreviewResponse>(
      `/api/live/preview?agent=${encodeURIComponent(agent)}&merchant=${encodeURIComponent(merchant)}&amount_xlm=${encodeURIComponent(amountXlm)}`,
    ),
  catalog: () => checkedGet<CatalogResponse>("/api/x402/catalog", (body) =>
    Array.isArray(body.resources) && Array.isArray(body.scenarios) &&
    (body.available === false || (body.available === true && Boolean(body.registry && body.contract_id))),
  ),
  runScenario: (scenario: string, reset = true) =>
    apiPost<DemoRunResponse>("/api/x402/demo/run", { scenario, reset }),
  resetX402: () => apiPost<{ ok: boolean; registry: RegistryStats }>("/api/x402/reset"),
  scan: (target: string) => apiGet<ScanResponse>(`/api/scan?target=${encodeURIComponent(target)}`),
  parity: () => apiGet<{ total: number; passed: number; failed: unknown[] }>("/api/parity"),
  ownerPrepare: (payload: { owner: string; action: string; params: Record<string, unknown> }) =>
    apiPost<OwnerPrepareResponse>("/api/owner/prepare", payload),
  ownerSubmit: submitOwnerAction,
  redteam: () => apiGet<RedteamReport>("/api/redteam"),
  runRedteam: () => apiPost<RedteamReport>("/api/redteam/run"),
  escalations: () => apiGet<EscalationListResponse>("/api/escalations"),
  submitEscalation: (payload: { agent_id: string; merchant_id: string; amount_xlm: string }) =>
    apiPost<EscalationSubmitResponse>("/api/escalations", payload),
  prepareEscalation: (id: string, payload: { owner: string; contract_id?: string }) =>
    apiPost<EscalationPrepareResponse>(`/api/escalations/${encodeURIComponent(id)}/prepare`, payload),
  resolveEscalation: (id: string, payload: { tx_hash?: string; note?: string }) =>
    apiPost<{ item: EscalationItem }>(`/api/escalations/${encodeURIComponent(id)}/resolve`, payload),
  dismissEscalation: (id: string, payload: { note?: string } = {}) =>
    apiPost<{ item: EscalationItem }>(`/api/escalations/${encodeURIComponent(id)}/dismiss`, payload),
  resetEscalations: () => apiPost<{ ok: boolean } & EscalationListResponse>("/api/escalations/reset"),
  auditReceipts: (status: AuditFilter = "all", limit = 100, offset = 0) =>
    apiGet<AuditReceiptsResponse>(`/api/audit/receipts?status=${encodeURIComponent(status)}&limit=${limit}&offset=${offset}`),
  mcpInfo: () => apiGet<McpInfoResponse>("/api/mcp/info"),
  capabilities: () => apiGet<CapabilityState>("/api/capabilities"),
  resetCapabilities: () => apiPost<{ ok: boolean; state: CapabilityState }>("/api/capabilities/reset"),
  mintCapability: (payload: CapabilityMintPayload) =>
    apiPost<{ ok: boolean; result: CapabilityRecord; state: CapabilityState }>("/api/capabilities/mint", payload),
  revokeCapability: (capId: string) =>
    apiPost<{ ok: boolean; result: CapabilityRecord; state: CapabilityState }>(
      `/api/capabilities/${encodeURIComponent(capId)}/revoke`,
    ),
  redeemCapability: (capId: string, payload: CapabilityRedeemPayload) =>
    apiPost<CapabilityActionResponse>(`/api/capabilities/${encodeURIComponent(capId)}/redeem`, payload),
  enableDelegation: (capId: string, maxDepth = 2) =>
    apiPost<{ ok: boolean; result: Record<string, unknown>; state: CapabilityState }>(
      `/api/capabilities/${encodeURIComponent(capId)}/enable-delegation`,
      { max_depth: maxDepth },
    ),
  delegateCapability: (
    capId: string,
    payload: { sub_agent_id: string; child_max_amount_xlm: string; resource: string; task_id?: string },
  ) =>
    apiPost<{ ok: boolean; result: { child: CapabilityRecord; parent: CapabilityRecord }; state: CapabilityState }>(
      `/api/capabilities/${encodeURIComponent(capId)}/delegate`,
      payload,
    ),
  configureCircuitBreaker: (agentId: string, maxConsecutiveDenials: number) =>
    apiPost<{ ok: boolean; result: CircuitBreakerStatus & { agent_id: string }; state: CapabilityState }>(
      "/api/circuit-breaker/configure",
      { agent_id: agentId, max_consecutive_denials: maxConsecutiveDenials },
    ),
  clearQuarantine: (agentId: string) =>
    apiPost<{ ok: boolean; result: CircuitBreakerStatus & { agent_id: string }; state: CapabilityState }>(
      "/api/circuit-breaker/clear",
      { agent_id: agentId },
    ),
  registerCanary: (payload: CapabilityMintPayload) =>
    apiPost<{ ok: boolean; result: CapabilityRecord; state: CapabilityState }>("/api/capabilities/canary", payload),
  verifyAuditChain: () => apiGet<AuditChainTamperReport>("/api/audit-chain/verify"),
  capabilityBenchmark: () => apiGet<CapabilityBenchmark>("/api/evidence/capability"),
  canaryProof: () => apiGet<CanaryProof>("/api/evidence/canary"),
  passkeyProof: () => apiGet<PasskeyProof>("/api/evidence/passkey"),
  privateBudgetProof: () => apiGet<PrivateBudgetProof>("/api/evidence/private-budget"),
  provePrivateBudget: (payload: { limit_units: number; spent_before_units: number; spend_amount_units: number }) =>
    apiPost<BudgetProofResponse>("/api/private-budget/prove", payload),
  registryProof: () => apiGet<RegistryProof>("/api/evidence/registry"),
};
