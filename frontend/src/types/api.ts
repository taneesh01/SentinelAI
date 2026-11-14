export type InvestigationStatus =
  | 'pending_approval'
  | 'completed'
  | 'rejected'
  | 'failed'
  | 'indeterminate';

export type InvestigationRiskLevel = 'low' | 'medium' | 'high' | 'critical';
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
