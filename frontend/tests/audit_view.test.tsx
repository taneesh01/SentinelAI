import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { AuditView } from '../src/views/AuditView';
import { api } from '../src/services/api';

vi.mock('../src/context/ToastContext', () => ({
  useToast: () => ({
    toast: {
      success: vi.fn(),
      error: vi.fn(),
      info: vi.fn(),
    },
  }),
}));

vi.mock('../src/services/api', () => ({
  api: {
    getAuditEvents: vi.fn(),
    verifyAuditChain: vi.fn(),
    getAuditMismatches: vi.fn(),
  },
}));

describe('AuditView Cryptographic Ledger vs Action Findings Semantics', () => {
  it('correctly reports CHAIN VERIFIED (VALID) and isolates Action Verification Discrepancies without false alarm', async () => {
    vi.mocked(api.getAuditEvents).mockResolvedValue([
      {
        event_id: 'ev-1',
        sequence_number: 1,
        timestamp: '2026-11-14T08:07:50Z',
        action: 'INVESTIGATION_STARTED',
        event_type: 'INVESTIGATION_STARTED',
        actor: 'supervisor',
        investigation_id: 'inv-1',
        outcome: 'SUCCESS',
        payload: {},
        current_hash: 'sha256:event1hash',
        previous_hash: 'sha256:genesis',
      },
    ]);

    vi.mocked(api.verifyAuditChain).mockResolvedValue({
      verified: true,
      chain_valid: true,
      total_events: 4894,
      head_hash: 'sha256:05801577294f5ae7be7dc1e3dd0122fc45c6d1da2d4360e2745a9073956bb658',
      violations: [],
    });

    vi.mocked(api.getAuditMismatches).mockResolvedValue([
      {
        event_id: 'ev-mismatch-1',
        sequence_number: 60,
        timestamp: '2026-11-14T08:07:50Z',
        action: 'ACTION_VERIFICATION_MISMATCH',
        event_type: 'ACTION_VERIFICATION_MISMATCH',
        actor: 'execution_engine',
        investigation_id: 'inv-1',
        outcome: 'MISMATCH',
        current_hash: 'sha256:mismatch1hash',
        previous_hash: 'sha256:prevhash',
        payload: {
          action_type: 'firewall_block_ip',
          target_identifier: '198.51.100.1',
          executor_claimed: true,
          observer_found: false,
        },
      },
    ]);

    render(<AuditView onSelectInvestigation={vi.fn()} />);

    // 1. Verify cryptographic ledger status is verified and valid
    await waitFor(() => {
      expect(screen.getByText('CHAIN VERIFIED (VALID)')).toBeInTheDocument();
      expect(screen.getByText('4894')).toBeInTheDocument();
    });

    // 2. Critical cryptographic compromise alert MUST NOT be displayed
    expect(screen.queryByText(/CRITICAL: Cryptographic/i)).not.toBeInTheDocument();

    // 3. Action Execution Verification Discrepancies MUST be displayed in their own section
    expect(screen.getByText('Action Verification Discrepancies')).toBeInTheDocument();
    expect(screen.getByText('1 RECORDED FINDINGS')).toBeInTheDocument();
    expect(screen.getByText(/Ledger Cryptographic Status: VALID/i)).toBeInTheDocument();
    expect(screen.getByText('firewall_block_ip')).toBeInTheDocument();
    expect(screen.getByText('198.51.100.1')).toBeInTheDocument();
  });

  it('displays critical red banner when cryptographic chain compromise is genuinely detected', async () => {
    vi.mocked(api.getAuditEvents).mockResolvedValue([]);
    vi.mocked(api.verifyAuditChain).mockResolvedValue({
      verified: false,
      chain_valid: false,
      total_events: 10,
      head_hash: 'sha256:broken',
      violations: ['Hash-chain link broken at sequence 4: expected sha256:valid, found sha256:corrupt'],
    });
    vi.mocked(api.getAuditMismatches).mockResolvedValue([]);

    render(<AuditView onSelectInvestigation={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText('COMPROMISE DETECTED')).toBeInTheDocument();
      expect(screen.getByText('CRITICAL: Cryptographic Hash Chain Compromise Detected!')).toBeInTheDocument();
      expect(screen.getByText(/Hash-chain link broken at sequence 4/i)).toBeInTheDocument();
    });
  });
});
