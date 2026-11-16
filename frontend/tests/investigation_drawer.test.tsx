import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import InvestigationDrawer from '../src/components/InvestigationDrawer';
import { api } from '../src/services/api';

vi.mock('../src/context/ToastContext', () => ({
  useToast: () => ({
    toast: {
      success: vi.fn(),
      error: vi.fn(),
      info: vi.fn(),
      warning: vi.fn(),
    },
  }),
}));

vi.mock('../src/services/api', () => ({
  api: {
    getInvestigation: vi.fn(),
    getAuditTrail: vi.fn(),
    getInvestigationEvidence: vi.fn(),
  },
}));

describe('InvestigationDrawer Lifecycle Timeline View', () => {
  it('renders all 7 differentiated lifecycle stages in timeline tab', async () => {
    const mockInvestigation = {
      investigation_id: 'inv-lifecycle-test-1',
      status: 'completed',
      next: [],
      next_nodes: [],
      values: {
        event_type: 'phishing',
        raw_payload: {
          url: 'http://malicious-login.invalid',
          sender: 'attacker@evil.invalid',
        },
        findings: [
          {
            specialist: 'phishing_analyst',
            severity: 'high',
            confidence: 0.95,
            summary: 'Deceptive credential phishing page detected.',
            indicators: ['http://malicious-login.invalid'],
          },
        ],
        risk_assessment: {
          risk_score: 85.0,
          risk_level: 'high',
          base_score: 75.0,
          corroboration_boost: 10.0,
          conflict_flag: false,
          degraded: false,
        },
        response_plan: {
          plan_id: 'plan-101',
          content_hash: 'sha256:plancontenthash123',
          overall_decision: 'VALIDATED',
          actions: [
            {
              action_type: 'recommend_indicator_block',
              target: 'http://malicious-login.invalid',
              reversible: true,
            },
          ],
        },
        approval_decision: {
          decision: 'APPROVED',
          approver_username: 'secops_lead',
          reviewer_comment: 'Authorized containment action after verification',
          approval_id: 'appr-999',
        },
        execution_result: {
          execution_id: 'exec-888',
          decision: 'EXECUTED',
          action_results: [
            {
              action_type: 'recommend_indicator_block',
              status: 'SUCCESS',
              verification_status: 'VERIFIED',
            },
          ],
        },
      },
    };

    const mockEvidence = [
      {
        submission_id: 'sub-001',
        investigation_id: 'inv-lifecycle-test-1',
        submitted_by: 'soc_analyst',
        submitted_at: '2026-11-15T10:00:00Z',
        category: 'phishing',
        evidence_source: 'pasted_text',
        parsing_status: 'success',
        parser_version: 'ingestion_v1.0',
        file_name: null,
        file_sha256: null,
        file_size_bytes: null,
        quarantine_path: null,
        observable_summary: { urls: 1 },
        context_metadata: {},
        created_at: '2026-11-15T10:00:00Z',
        evidence_hash: 'sha256:evidencecanonicalhash123',
      },
    ];

    vi.mocked(api.getInvestigation).mockResolvedValueOnce(mockInvestigation as any);
    vi.mocked(api.getAuditTrail).mockResolvedValueOnce({
      investigation_id: 'inv-lifecycle-test-1',
      events: [],
      verified_global_head: 'sha256:globalhead123',
      event_count: 5,
    } as any);
    vi.mocked(api.getInvestigationEvidence).mockResolvedValueOnce(mockEvidence as any);

    render(
      <InvestigationDrawer
        isOpen={true}
        investigationId="inv-lifecycle-test-1"
        onClose={vi.fn()}
      />
    );

    // Wait for drawer hydration
    expect(await screen.findByText('inv-lifecycle-test-1')).toBeInTheDocument();

    // Click "Investigation Lifecycle" tab
    const lifecycleTab = screen.getByRole('button', { name: /Investigation Lifecycle/i });
    fireEvent.click(lifecycleTab);

    // Verify all 7 stages appear with their category badges
    expect(await screen.findByText('1. Deterministic Forensic Extraction')).toBeInTheDocument();
    expect(screen.getByText('DETERMINISTIC CODE')).toBeInTheDocument();

    expect(screen.getByText('2. Autonomous Specialist Analysis')).toBeInTheDocument();
    expect(screen.getByText('AI AGENT REASONING')).toBeInTheDocument();

    expect(screen.getByText('3. Deterministic Risk Assessment')).toBeInTheDocument();
    expect(screen.getByText('DETERMINISTIC RISK ENGINE')).toBeInTheDocument();

    expect(screen.getByText('4. Policy & Plan Evaluation')).toBeInTheDocument();
    expect(screen.getByText('DETERMINISTIC POLICY ENFORCEMENT')).toBeInTheDocument();

    expect(screen.getByText('5. Human Authorization')).toBeInTheDocument();
    expect(screen.getByText('HUMAN-IN-THE-LOOP')).toBeInTheDocument();

    expect(screen.getByText('6. Authorized Action Execution')).toBeInTheDocument();
    expect(screen.getByText('TARGET DISPATCH ENGINE')).toBeInTheDocument();

    expect(screen.getByText('7. Independent State Verification')).toBeInTheDocument();
    expect(screen.getByText('STATE OBSERVATION ADAPTER')).toBeInTheDocument();

    // Verify key facts are rendered within the stages
    expect(screen.getByText(/Deceptive credential phishing page detected/i)).toBeInTheDocument();
    expect(screen.getByText(/Authorized containment action after verification/i)).toBeInTheDocument();
  });
});
