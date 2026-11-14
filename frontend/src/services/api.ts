import {
  CurrentUserProfile,
  InvestigationDetail,
  PaginatedInvestigationsResponse,
  PaginatedPendingApprovalsResponse,
  SummaryStatsResponse,
  TokenResponse,
  InvestigationAuditTrail,
  AuditEvent,
  ChainVerificationResult,
  AuditMismatch,
} from '../types/api';

class ApiClient {
  private token: string | null = null;
  private onUnauthorizedCallback: (() => void) | null = null;

  constructor() {
    // SessionStorage fallback for page refreshes (no localStorage, per Part 8)
    try {
      this.token = sessionStorage.getItem('sentinelai_token');
    } catch {
      this.token = null;
    }
  }

  public setToken(token: string | null) {
    this.token = token;
    try {
      if (token) {
        sessionStorage.setItem('sentinelai_token', token);
      } else {
        sessionStorage.removeItem('sentinelai_token');
      }
    } catch {
      // Ignore storage errors in restricted contexts
    }
  }

  public getToken(): string | null {
    return this.token;
  }

  public setOnUnauthorized(callback: () => void) {
    this.onUnauthorizedCallback = callback;
  }

  private async request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...((options.headers as Record<string, string>) || {}),
    };

    if (this.token) {
      headers['Authorization'] = `Bearer ${this.token}`;
    }

    const response = await fetch(endpoint, {
      ...options,
      headers,
    });

    if (response.status === 401) {
      this.setToken(null);
      if (this.onUnauthorizedCallback) {
        this.onUnauthorizedCallback();
      }
      throw new Error('Authentication required or session expired.');
    }

    if (!response.ok) {
      let errorMsg = `HTTP Error ${response.status}: ${response.statusText}`;
      try {
        const errorJson = await response.json();
        if (errorJson.detail) {
          errorMsg = typeof errorJson.detail === 'string' ? errorJson.detail : JSON.stringify(errorJson.detail);
        }
      } catch {
        // Fallback to generic message
      }
      throw new Error(errorMsg);
    }

    return response.json() as Promise<T>;
  }

  // --- Auth APIs ---
  public async login(username: string, password: string): Promise<TokenResponse> {
    const data = await this.request<TokenResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    this.setToken(data.access_token);
    return data;
  }

  public async logout(): Promise<void> {
    try {
      await this.request('/auth/logout', { method: 'POST' });
    } finally {
      this.setToken(null);
    }
  }

  public async getMe(): Promise<CurrentUserProfile> {
    return this.request<CurrentUserProfile>('/auth/me');
  }

  // --- Statistics ---
  public async getSummaryStats(): Promise<SummaryStatsResponse> {
    return this.request<SummaryStatsResponse>('/stats/summary');
  }

  public async getStatsSummary(): Promise<SummaryStatsResponse> {
    return this.getSummaryStats();
  }

  // --- Investigations ---
  public async getInvestigations(params: {
    limit?: number;
    offset?: number;
    status?: string;
    risk_level?: string;
    created_after?: string;
    created_before?: string;
  } = {}): Promise<PaginatedInvestigationsResponse> {
    const query = new URLSearchParams();
    if (params.limit !== undefined) query.set('limit', String(params.limit));
    if (params.offset !== undefined) query.set('offset', String(params.offset));
    if (params.status && params.status !== 'all') query.set('status', params.status);
    if (params.risk_level && params.risk_level !== 'all') query.set('risk_level', params.risk_level);
    if (params.created_after) query.set('created_after', params.created_after);
    if (params.created_before) query.set('created_before', params.created_before);

    const queryString = query.toString();
    const url = queryString ? `/investigations?${queryString}` : '/investigations';
    return this.request<PaginatedInvestigationsResponse>(url);
  }

  public async getInvestigation(investigationId: string): Promise<InvestigationDetail> {
    return this.request<InvestigationDetail>(`/investigations/${encodeURIComponent(investigationId)}`);
  }

  public async triggerInvestigation(payload: {
    event_type: string;
    raw_payload: Record<string, any>;
    investigation_id?: string;
  }): Promise<any> {
    return this.request<any>('/investigations', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  // --- Approvals ---
  public async getPendingApprovals(
    limitOrParams?: number | { limit?: number; offset?: number },
    offsetParam?: number
  ): Promise<PaginatedPendingApprovalsResponse> {
    let limit: number | undefined;
    let offset: number | undefined;

    if (typeof limitOrParams === 'number') {
      limit = limitOrParams;
      offset = offsetParam;
    } else if (limitOrParams) {
      limit = limitOrParams.limit;
      offset = limitOrParams.offset;
    }

    const query = new URLSearchParams();
    if (limit !== undefined) query.set('limit', String(limit));
    if (offset !== undefined) query.set('offset', String(offset));

    const queryString = query.toString();
    const url = queryString ? `/approvals/pending?${queryString}` : '/approvals/pending';
    return this.request<PaginatedPendingApprovalsResponse>(url);
  }

  public async decideApproval(
    investigationId: string,
    payload: {
      decision: 'APPROVED' | 'REJECTED';
      plan_id: string;
      content_hash: string;
      reviewer_comment?: string;
    }
  ): Promise<any> {
    return this.request<any>(`/investigations/${encodeURIComponent(investigationId)}/approve`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  public async approveInvestigation(
    investigationId: string,
    req: { plan_id: string; content_hash: string; reviewer_comment?: string }
  ): Promise<any> {
    return this.decideApproval(investigationId, {
      decision: 'APPROVED',
      plan_id: req.plan_id,
      content_hash: req.content_hash,
      reviewer_comment: req.reviewer_comment,
    });
  }

  public async rejectInvestigation(
    investigationId: string,
    req: { plan_id: string; content_hash: string; reviewer_comment?: string }
  ): Promise<any> {
    return this.decideApproval(investigationId, {
      decision: 'REJECTED',
      plan_id: req.plan_id,
      content_hash: req.content_hash,
      reviewer_comment: req.reviewer_comment,
    });
  }

  // --- Audit ---
  public async getAuditTrail(investigationId: string): Promise<InvestigationAuditTrail> {
    return this.request<InvestigationAuditTrail>(`/audit/trail/${encodeURIComponent(investigationId)}`);
  }

  public async getRecentAuditEvents(limit: number = 20): Promise<AuditEvent[]> {
    const rawEvents = await this.request<any[]>(`/audit/events?limit=${limit}`);
    return rawEvents.map((e) => ({
      ...e,
      action: e.action || e.event_type,
      current_hash: e.event_hash || e.current_hash,
      previous_hash: e.previous_event_hash || e.previous_hash,
    }));
  }

  public async getAuditEvents(limit: number = 20): Promise<AuditEvent[]> {
    return this.getRecentAuditEvents(limit);
  }

  public async getAuditMismatches(): Promise<AuditMismatch[]> {
    const raw = await this.request<any[]>('/audit/mismatches');
    return raw.map((e) => ({
      ...e,
      action: e.action || e.event_type,
      current_hash: e.event_hash || e.current_hash,
      previous_hash: e.previous_event_hash || e.previous_hash,
    }));
  }

  public async verifyAuditChain(): Promise<ChainVerificationResult> {
    const res = await this.request<ChainVerificationResult>('/audit/verify');
    return {
      ...res,
      chain_valid: res.verified,
    };
  }
}

export const api = new ApiClient();
