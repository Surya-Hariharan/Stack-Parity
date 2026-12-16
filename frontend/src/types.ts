export interface ScanListItem {
  scan_id: string;
  repo_url: string;
  repo_name: string | null;
  ref: string | null;
  commit_sha: string;
  scan_timestamp: string;
  status: string;
  summary?: Record<string, unknown>;
}

export interface Vulnerability {
  finding_id: string;
  component_ref?: string;
  component_refs?: string[];
  primary_id: string;
  package_name: string;
  installed_version: string;
  ecosystem: string;
  severity: string | null;
  cvss_score: number | null;
  epss: number | null;
  kev?: boolean;
  fixed_versions: string[];
  dependency_type: string;
  source_packages: string[];
  affected_status: string;
  verdict?: string;
  summary?: string;
}

export interface SbomComponent {
  name: string;
  version: string;
  ecosystem?: string;
  purl_type?: string;
  service_dir?: string;
  purl?: string;
  license?: string;
  licenses?: string[];
  scope?: string;
  integrity?: { status?: string };
  install_script?: boolean;
  supplier?: string;
  type?: string;
}

export interface RemediationItem {
  validation?: {matrix?: Record<string, {name: string; details?: string; passed?: boolean | null}>};
  id: string;
  fingerprint?: string;
  priority: string;
  action: string;
  title: string;
  rationale?: string;
  automation_tier?: string;
  confidence?: string;
  finding_ids?: string[];
  what_if?: {
    fixed?: string[];
    remaining?: string[];
    newly_introduced?: string[];
  };
  patch?: {
    diff?: string;
  };
}

export interface PipelineFinding {
  rule_id?: string;
  title?: string;
  severity?: string;
  ecosystem?: string;
  file?: string;
  line?: number;
  why?: string;
  remediation?: string;
}

export interface GraphNode {
  id: string;
  label?: string;
  kind?: string;
  ecosystem?: string;
  version?: string;
}

export interface GraphEdge {
  source: string;
  target: string;
}

export interface ApprovalRecord {
  state: "approved" | "rejected" | "needs_review";
  actor: string;
  reason: string;
  decided_at?: string;
}

export type AssessmentState = "assessed" | "partial" | "not_assessed";

export interface Coverage {
  vulnerability: { state: AssessmentState; source_state: string; reason: string; unscanned_components: number };
  inventory: { state: AssessmentState; source: string; unresolved: number };
  complete: boolean;
  gaps: string[];
}

export interface NonCveFinding {
  uid: string;
  category: string;
  category_label: string;
  engine: string;
  rule_id: string;
  title: string;
  description: string;
  classification: string;
  confidence: string;
  severity: string;
  file: string | null;
  line: number | null;
  package: string | null;
  snippet: string | null;
  recommendation: string | null;
}

export interface TopFinding {
  finding_id: string;
  primary_id: string;
  package_name: string;
  installed_version: string;
  ecosystem: string;
  severity: string;
  cvss_score: number | null;
  fixed_version: string | null;
  priority: string | null;
}

/** Derived figures computed by the backend (reporting/view.py). The dashboard only displays them. */
export interface ScanView {
  coverage: Coverage;
  counts: {
    components: number;
    vulnerabilities: number;
    non_cve: number;
    remediations: number;
    graph_nodes: number;
    graph_edges: number;
    pipeline: number;
  };
  severity: Array<{ severity: string; count: number; percent: number }>;
  exposure: { direct: number; transitive: number; fixable: number; kev: number };
  ecosystems: Array<{ name: string; count: number; percent: number }>;
  top_findings: TopFinding[];
  non_cve: { findings: NonCveFinding[]; by_category: Array<{ category: string; label: string; count: number }> };
  graph: { tiers: Record<string, "root" | "direct" | "other">; vulnerable: Record<string, number>; direct: number; other: number };
  pipeline: { files_analysed: number; critical_high: number; container_assets: number };
  remediation: { total: number; high_priority: number; approved: number; with_patch: number };
}

export interface Diagnostics {
  version: string;
  python: string;
  platform: string;
  builtin: { scanners: Array<{ name: string; category: string }> };
  tools: Array<{ key: string; label: string; available: boolean; purpose: string; fallback: string }>;
  extras: Array<{ extra: string; installed: boolean }>;
  plugins: Array<{ name: string; status: string; error?: string }>;
  ecosystems: Array<Record<string, string | boolean>>;
  configuration_problems: string[];
}

export interface ScanResult {
  view: ScanView;
  errors?: Array<{ stage: string; error: string }>;
  source_status?: Record<string, { state?: string }>;
  sbom_tool?: { attempts?: Array<{ scanner: string; ok: boolean; error?: string | null }> };
  scanner_status?: Record<string, { status?: string; findings?: number; error?: string; reason?: string }>;
  agents?: Array<{ agent: string; steps: Array<{ id: string; label: string; status: string; seconds: number | null }> }>;
  policy_result?: {
    policy: string;
    passed: boolean;
    blocking: number;
    warnings: number;
    violations: Array<{ rule_id: string; action: string; subject: string }>;
  };
  limitations?: string[];
  inspection?: {
    technologies?: Array<{ name: string; type: string; support: string }>;
    ecosystems?: string[];
    frameworks?: { name: string }[];
  };
  quality?: {inventory_status?: string};
  sbom?: {fused_validation?: {valid?: boolean}; validation?: {valid?: boolean}};
  status: string;
  from_cache?: boolean;
  repo: {
    scan_id: string;
    name: string;
    url: string;
    commit_sha: string;
    branch?: string;
    source?: string;
    scan_timestamp?: string;
  };
  summary: {
    components?: number;
    vulnerabilities_confirmed?: number;
    vulnerabilities_unknown?: number;
    pipeline_critical_high?: number;
    vuln_direct?: number;
    vuln_transitive?: number;
    with_fix?: number;
    kev?: number;
    by_cvss_severity?: Record<string, number>;
    by_risk?: Record<string, number>;
  };
  components?: SbomComponent[];
  vulnerabilities?: Vulnerability[];
  risk_assessments?: Array<{
    finding_id: string;
    score?: number;
    priority?: string;
    label?: string;
  }>;
  remediation?: {
    items?: RemediationItem[];
  };
  remediation_runs?: Record<string, {status: string; tests: string; pr_url?: string; error?: string}>;
  approvals?: Record<string, ApprovalRecord>;
  remediation_lifecycle?: RemediationCandidate[];
  /** Execution/network policy the scan ran under; remediation of an offline scan stays offline unless network is allowed. */
  execution_policy?: { mode: "online" | "offline"; origin: string; authorized?: string[] };
  pipeline?: {
    summary?: Record<string, unknown>;
    findings?: PipelineFinding[];
    container_assets?: Array<Record<string, unknown>>;
  };
  graph?: {
    nodes?: GraphNode[];
    edges?: GraphEdge[];
    relationships?: Record<string, Record<string, string>>;
  };
}

export type RemediationAction = "validate" | "publish" | "apply" | "auto_publish";

/** One row of an automatic remediation run: what happened to each planned change and why. */
export interface AutoPrRow {
  id: string;
  title?: string;
  change?: string;
  status: "opened" | "reused" | "failed" | "needs_review" | "skipped" | "deferred" | "approved" | "validated";
  reason?: string;
  pr_url?: string | null;
}

export interface RemediationOptions {
  run_tests?: boolean;
  lockfiles?: boolean;
  allow_network?: boolean;
  include_lockfiles?: boolean;
  allow_stale_lockfile?: boolean;
  expected_diff_sha256?: string;
}

export interface LockfileResult {
  lockfile: string;
  adapter: string;
  status: string;
  detail: string;
  command: string;
  consistent: boolean;
}

export interface RemediationCandidate {
  id: string;
  kind: "dependency" | "code";
  title: string;
  severity: string;
  confidence: string;
  finding_ids: string[];
  evidence: Array<Record<string, unknown>>;
  targets: Array<{ path: string; line: number | null }>;
  rationale: string;
  compatibility: string;
  recommendation: string;
  alternatives: Array<{ key: string; title: string; risk: string; patch: boolean }>;
  choice: string | null;
  diff: string;
  manual: boolean;
  stale_reason: string;
  lock_note: string;
  applicability?: string;
  validation_requirements?: string;
  changes: Array<{ package: string; from?: string; to: string; kind?: string }>;
  status: {
    state: string;
    stale: boolean;
    reason: string;
    actor: string | null;
    updated_at: string | null;
    detail: { validation?: { status: string; tests: string; tests_detail?: string; error?: string | null; pr_url?: string | null }; pr_url?: string };
  };
}
