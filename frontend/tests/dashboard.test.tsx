import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import StatusBadge from '../src/components/StatusBadge';
import RiskBadge from '../src/components/RiskBadge';
import MetricCard from '../src/components/MetricCard';
import Navbar from '../src/components/Navbar';
import CommandPalette from '../src/components/CommandPalette';
import { JsonViewer } from '../src/components/JsonViewer';
import { ApprovalModal } from '../src/components/ApprovalModal';
import { InvestigationDrawer } from '../src/components/InvestigationDrawer';
import { LoginView } from '../src/views/LoginView';

// Mock AuthContext
vi.mock('../src/context/AuthContext', () => ({
  useAuth: () => ({
    user: {
      user_id: 'test-admin',
      username: 'admin',
      role: 'administrator',
      permissions: ['investigations:create', 'investigations:read', 'approvals:read', 'approvals:write', 'audit:read'],
      is_active: true,
    },
    token: 'test-token',
    isAuthenticated: true,
    isLoading: false,
    login: vi.fn(),
    logout: vi.fn(),
    hasPermission: () => true,
    hasRole: () => true,
    refreshUser: vi.fn(),
  }),
}));

// Mock API service
vi.mock('../src/services/api', () => ({
  api: {
    getInvestigation: vi.fn().mockResolvedValue({
      investigation_id: 'inv-drawer-456',
      event_type: 'malware',
      status: 'pending_approval',
      risk_level: 'high',
      risk_score: 85.0,
      next_nodes: ['approval_gate'],
      created_at: '2026-11-14T10:00:00Z',
      updated_at: '2026-11-14T10:05:00Z',
      plan: {
        plan_id: 'plan-drawer-123',
        content_hash: 'sha256:drawerhash',
        actions: [],
      },
    }),
    getAuditTrail: vi.fn().mockResolvedValue({
      investigation_id: 'inv-drawer-456',
      total_events: 1,
      verified_global_head: 'sha256:head123',
      events: [],
    }),
    decideApproval: vi.fn().mockResolvedValue({ status: 'COMPLETED' }),
  },
}));

describe('Truthful StatusBadge Rendering', () => {
  it('renders "Pending Human Approval" when status is pending_approval and hasPendingApproval is true', () => {
    render(<StatusBadge status="pending_approval" hasPendingApproval={true} />);
    expect(screen.getByText('Pending Human Approval')).toBeInTheDocument();
  });

  it('renders "Approved / Execution in Progress" when status is pending_approval and hasPendingApproval is false', () => {
    render(<StatusBadge status="pending_approval" hasPendingApproval={false} />);
    expect(screen.getByText('Approved / Execution in Progress')).toBeInTheDocument();
    // Must NOT say completed
    expect(screen.queryByText('Completed')).not.toBeInTheDocument();
  });

  it('renders "Completed" when status is completed', () => {
    render(<StatusBadge status="completed" />);
    expect(screen.getByText('Completed')).toBeInTheDocument();
  });

  it('renders "Indeterminate" when status is indeterminate', () => {
    render(<StatusBadge status="indeterminate" />);
    expect(screen.getByText('Indeterminate')).toBeInTheDocument();
  });

  it('renders "Rejected" when status is rejected', () => {
    render(<StatusBadge status="rejected" />);
    expect(screen.getByText('Rejected')).toBeInTheDocument();
  });
});

describe('RiskBadge Rendering', () => {
  it('renders critical risk level with score', () => {
    render(<RiskBadge level="critical" score={92.5} />);
    expect(screen.getByText('critical')).toBeInTheDocument();
    expect(screen.getByText('92.5')).toBeInTheDocument();
  });

  it('renders high risk level', () => {
    render(<RiskBadge level="high" score={75.0} />);
    expect(screen.getByText('high')).toBeInTheDocument();
    expect(screen.getByText('75.0')).toBeInTheDocument();
  });
});

describe('MetricCard Rendering', () => {
  it('displays title, value, and subtitle', () => {
    render(
      <MetricCard
        title="Pending Approval"
        value={5}
        subtitle="Halted at policy gate"
        variant="warning"
      />
    );
    expect(screen.getByText('Pending Approval')).toBeInTheDocument();
    expect(screen.getByText('5')).toBeInTheDocument();
    expect(screen.getByText('Halted at policy gate')).toBeInTheDocument();
  });
});

describe('Navbar Rendering & Navigation', () => {
  it('renders navigation tabs and pending count badge', () => {
    const handleSelectTab = vi.fn();
    render(
      <Navbar
        currentTab="dashboard"
        onSelectTab={handleSelectTab}
        pendingApprovalsCount={3}
        onOpenCommandPalette={vi.fn()}
        onOpenTrigger={vi.fn()}
      />
    );

    expect(screen.getByText('Overview')).toBeInTheDocument();
    expect(screen.getByText('Pipeline')).toBeInTheDocument();
    expect(screen.getByText('Approvals')).toBeInTheDocument();
    expect(screen.getByText('Audit Log')).toBeInTheDocument();
    expect(screen.getByText('3')).toBeInTheDocument();

    fireEvent.click(screen.getByText('Pipeline'));
    expect(handleSelectTab).toHaveBeenCalledWith('pipeline');
  });
});

describe('CommandPalette Keyboard & Interaction', () => {
  it('renders when open and responds to navigation actions', () => {
    const handleNavigate = vi.fn();
    const handleClose = vi.fn();

    render(
      <CommandPalette
        isOpen={true}
        onClose={handleClose}
        onNavigate={handleNavigate}
        onSelectInvestigation={vi.fn()}
        onOpenTrigger={vi.fn()}
      />
    );

    expect(screen.getByPlaceholderText(/Type a command or search/i)).toBeInTheDocument();
    expect(screen.getByText('Go to SOC Dashboard Overview')).toBeInTheDocument();
    expect(screen.getByText('Go to Investigation Pipeline')).toBeInTheDocument();
    expect(screen.getByText('Go to Pending Human Approvals Queue')).toBeInTheDocument();

    fireEvent.click(screen.getByText('Go to Investigation Pipeline'));
    expect(handleNavigate).toHaveBeenCalledWith('pipeline');
    expect(handleClose).toHaveBeenCalled();
  });
});

describe('JsonViewer Safe Rendering & Interaction', () => {
  it('renders untrusted JSON strings safely without injection', () => {
    const maliciousPayload = {
      malicious_code: 'eval("exploit")',
      command_injection: '; rm -rf / ;',
      nested: { target: '10.0.0.1' },
    };

    render(<JsonViewer data={maliciousPayload} title="Untrusted Raw Payload" />);

    expect(screen.getByText('Untrusted Raw Payload')).toBeInTheDocument();
    expect(screen.getByText(/command_injection/)).toBeInTheDocument();
    expect(screen.getByText(/rm -rf/)).toBeInTheDocument();
  });

  it('toggles collapse and expand', () => {
    const payload = { key: 'value' };
    render(<JsonViewer data={payload} title="Toggle Payload" initialExpanded={true} />);

    expect(screen.getByText(/"key": "value"/)).toBeInTheDocument();
    fireEvent.click(screen.getByText('Toggle Payload'));
    expect(screen.queryByText(/"key": "value"/)).not.toBeInTheDocument();
  });
});

describe('ApprovalModal Decision Flow & Dismissal', () => {
  it('renders approval modal with plan ID and content hash', () => {
    const handleClose = vi.fn();
    const handleConfirm = vi.fn().mockResolvedValue(undefined);

    render(
      <ApprovalModal
        isOpen={true}
        investigationId="inv-test-123"
        mode="approve"
        plan={{
          plan_id: 'plan-xyz-789',
          content_hash: 'sha256:abc123456789',
          actions: [{ action_type: 'isolate_host' }],
        }}
        onClose={handleClose}
        onConfirm={handleConfirm}
      />
    );

    expect(screen.getByText(/Human Approval Gate/i)).toBeInTheDocument();
    expect(screen.getByText('inv-test-123')).toBeInTheDocument();
    expect(screen.getByText('plan-xyz-789')).toBeInTheDocument();
  });

  it('submits decision when form is submitted', async () => {
    const handleConfirm = vi.fn().mockResolvedValue(undefined);

    render(
      <ApprovalModal
        isOpen={true}
        investigationId="inv-test-123"
        mode="approve"
        plan={{
          plan_id: 'plan-xyz-789',
          content_hash: 'sha256:abc123456789',
          actions: [],
        }}
        onClose={vi.fn()}
        onConfirm={handleConfirm}
      />
    );

    const commentInput = screen.getByPlaceholderText(/Approved based on IOC validation/i);
    fireEvent.change(commentInput, { target: { value: 'Approved for containment' } });

    fireEvent.click(screen.getByRole('button', { name: /Confirm Approval/i }));

    expect(handleConfirm).toHaveBeenCalledWith({
      decision: 'APPROVED',
      plan_id: 'plan-xyz-789',
      content_hash: 'sha256:abc123456789',
      reviewer_comment: 'Approved for containment',
    });
  });

  it('calls onClose when cancel or dismiss is clicked', () => {
    const handleClose = vi.fn();

    render(
      <ApprovalModal
        isOpen={true}
        investigationId="inv-test-123"
        mode="reject"
        plan={{
          plan_id: 'plan-xyz-789',
          content_hash: 'sha256:abc123456789',
        }}
        onClose={handleClose}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Cancel/i }));
    expect(handleClose).toHaveBeenCalled();
  });
});

describe('InvestigationDrawer Tab Navigation', () => {
  it('renders drawer with tab triggers and responds to dismissal', async () => {
    const handleClose = vi.fn();

    render(
      <InvestigationDrawer
        isOpen={true}
        investigationId="inv-drawer-456"
        onClose={handleClose}
      />
    );

    expect(await screen.findByText(/Overview & Evidence/i)).toBeInTheDocument();
    expect(screen.getByText(/Response Plan/i)).toBeInTheDocument();
    expect(screen.getByText(/Audit Chain/i)).toBeInTheDocument();
    expect(screen.getByText(/Raw State/i)).toBeInTheDocument();

    fireEvent.click(screen.getByText(/Response Plan/i));
    fireEvent.click(screen.getByText(/Raw State/i));

    const closeBtn = screen.getByLabelText('Close details');
    fireEvent.click(closeBtn);
    expect(handleClose).toHaveBeenCalled();
  });
});

describe('LoginView Authentication Form', () => {
  it('renders login view and quick-credential buttons', () => {
    render(<LoginView />);

    expect(screen.getByText('SentinelAI')).toBeInTheDocument();
    expect(screen.getByText('SOC 1.0')).toBeInTheDocument();
    expect(screen.getByLabelText(/Username/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Password/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Authenticate to SecOps Console/i })).toBeInTheDocument();

    // Preset operator shortcuts
    expect(screen.getByText('admin')).toBeInTheDocument();
    expect(screen.getByText('analyst')).toBeInTheDocument();
    expect(screen.getByText('approver')).toBeInTheDocument();
  });
});
