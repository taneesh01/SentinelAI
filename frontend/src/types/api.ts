export type InvestigationStatus =
  | 'pending_approval'
  | 'completed'
  | 'rejected'
  | 'failed'
  | 'indeterminate'
  | 'inconclusive';

export type InvestigationRiskLevel = 'low' | 'medium' | 'high' | 'critical' | 'unassessed';
export type RiskLevel = InvestigationRiskLevel;

export type UserRole =
  | 'administrator'
  | 'security_analyst'
  | 'security_approver'
  | 'auditor';

export interface CurrentUserProfile {
  user_id: string;
  username: string;
  role: UserRole;
  permissions: string[];
  is_active: boolean;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: {
    user_id: string;
    username: string;
    role: UserRole;
    is_active: boolean;
    created_at: string;
  };
}

export interface InvestigationSummary {
  investigation_id: string;
  event_type: string;
  status: InvestigationStatus;
  risk_level: InvestigationRiskLevel | null;
  risk_score: number | null;
  plan_id: string | null;
  content_hash: string | null;
  has_pending_approval: boolean;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  outcome_summary: string | null;
  observable_count?: number;
  is_test?: boolean;
}

export interface PaginatedInvestigationsResponse {
  total: number;
  limit: number;
  offset: number;
  items: InvestigationSummary[];
}

export interface ActionSummary {
  action_index?: number;
  action_type?: string;
  action_class?: string;
  action?: string;
  target_namespace?: string;
  targets?: string[];
  target?: string;
  entity?: string;
  rationale?: string;
  priority?: number;
  validation_decision?: string;
  risk_score?: number;
  reversible?: boolean;
}

export interface PendingApprovalItem {
  investigation_id: string;
  plan_id: string;
  content_hash: string;
  risk_score: number;
  risk_level: string;
  actions_summary: ActionSummary[];
  valid_until: string;
  created_at: string;
  escalated_at?: string;
  proposed_actions?: ActionSummary[];
}

export interface PaginatedPendingApprovalsResponse {
  total: number;
  limit: number;
  offset: number;
  items: PendingApprovalItem[];
}

export interface SummaryStatsResponse {
  total_investigations: number;
  pending_approvals: number;
  active_executing?: number;
  total_test_investigations?: number;
  by_status: {
    pending_approval: number;
    completed: number;
    rejected: number;
    failed: number;
    indeterminate: number;
    [key: string]: number;
  };
  by_risk_level: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    unassigned: number;
    [key: string]: number;
  };
}

export interface ApprovalDecisionRequest {
  decision: 'APPROVED' | 'REJECTED';
  plan_id: string;
  content_hash: string;
  reviewer_comment?: string;
}

export interface AuditEvent {
  sequence_number?: number;
  event_id: string;
  idempotency_key?: string;
  event_type: string;
  action?: string;
  timestamp: string;
  investigation_id?: string | null;
  component?: string;
  plan_id?: string | null;
  approval_id?: string | null;
  authorization_id?: string | null;
  execution_id?: string | null;
  actor: string;
  actor_type?: string;
  outcome: string;
  outcome_detail?: string;
  payload: Record<string, any>;
  previous_event_hash?: string;
  event_hash?: string;
  previous_hash?: string;
  current_hash?: string;
}

export type AuditMismatch = AuditEvent;

export interface InvestigationAuditTrail {
  investigation_id: string;
  events: AuditEvent[];
  verified_global_head: string;
  event_count: number;
}

export interface ChainVerificationResult {
  verified: boolean;
  chain_valid?: boolean;
  total_events: number;
  head_hash: string;
  violations: string[];
}

export type AuditVerifyResponse = ChainVerificationResult;

export interface InvestigationDetail {
  investigation_id: string;
  status: string;
  outcome_summary?: string | null;
  next: string[];
  next_nodes: string[];
  values: {
    event_type?: string;
    raw_payload?: Record<string, any>;
    risk_assessment?: {
      risk_score?: number;
      risk_level?: string;
      conflict_flag?: boolean;
      degraded?: boolean;
      recommendations?: string[];
      [key: string]: any;
    };
    response_plan?: {
      plan_id?: string;
      content_hash?: string;
      risk_level?: string;
      risk_score?: number;
      valid_until?: string;
      actions?: ActionSummary[];
      validation_verdict?: string;
      blocking_rules?: string[];
      [key: string]: any;
    };
    approval_decision?: {
      decision?: string;
      approval_id?: string;
      reviewer_id?: string;
      reviewer_comment?: string;
      timestamp?: string;
      [key: string]: any;
    };
    execution_result?: {
      execution_id?: string;
      authorization_id?: string;
      decision?: string;
      verified_count?: number;
      total_actions?: number;
      action_results?: any[];
      execution_hash?: string;
      [key: string]: any;
    };
    findings?: any[];
    [key: string]: any;
  };
}

// ── Evidence Ingestion & Parsing Types ───────────────────────────────

export type IncidentCategory = 'phishing' | 'ransomware' | 'brute_force' | 'port_scan';

export interface ExtractedHeader {
  name: string;
  value: string;
}

export interface AttachmentMetadata {
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  md5?: string | null;
  is_suspicious: boolean;
  notes?: string | null;
}

export interface StaticAnalysisSummary {
  file_type: string;
  entropy: number;
  magic_bytes: string;
  is_executable: boolean;
  is_packed_or_encrypted: boolean;
  extracted_strings_sample: string[];
  limitation_notice: string;
}

export interface ExtractedObservables {
  urls: string[];
  domains: string[];
  ipv4_addresses: string[];
  ipv6_addresses: string[];
  email_senders: string[];
  email_recipients: string[];
  email_subjects: string[];
  file_hashes: string[];
  targeted_accounts: string[];
  affected_hosts: string[];
  targeted_ports: number[];
  services: string[];
  crypto_addresses: string[];
  onion_addresses: string[];
  headers: ExtractedHeader[];
  attachments: AttachmentMetadata[];
  timestamps: string[];
  indicators: string[];
}

export type EvidenceSourceType =
  | 'pasted_text'
  | 'file_upload'
  | 'log_export'
  | 'manual_telemetry'
  | 'combined';

export interface EvidenceParsingResult {
  status: 'success' | 'partial' | 'warning' | 'error';
  category: IncidentCategory;
  evidence_source: EvidenceSourceType;
  parser_version: string;
  summary: string;
  observables: ExtractedObservables;
  counts: Record<string, number>;
  guidance: string[];
  warnings: string[];
  limitations: string[];
  static_analysis?: StaticAnalysisSummary | null;
  normalized_payload: Record<string, any>;
}

export interface EvidenceSubmissionRecord {
  submission_id: string;
  investigation_id: string;
  submitted_by: string;
  submitted_at: string;
  category: IncidentCategory;
  evidence_source: EvidenceSourceType;
  file_name?: string | null;
  file_sha256?: string | null;
  file_size_bytes?: number | null;
  quarantine_path?: string | null;
  parsing_status: string;
  parser_version: string;
  evidence_hash?: string | null;
  observable_summary: Record<string, any>;
  context_metadata: Record<string, any>;
  created_at: string;
}
