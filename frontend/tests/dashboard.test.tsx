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
import TriggerModal from '../src/components/TriggerModal';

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
    getInvestigationEvidence: vi.fn().mockResolvedValue([
      {
        submission_id: 'sub-test-1',
        investigation_id: 'inv-drawer-456',
        submitted_by: 'admin',
        submitted_at: '2026-11-15T10:00:00Z',
        category: 'phishing',
        evidence_source: 'file:phish_sample.eml',
        file_name: 'phish_sample.eml',
        file_sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        file_size_bytes: 4096,
        quarantine_path: '/tmp/quarantine/sub-test-1_phish_sample.eml',
        parsing_status: 'success',
        parser_version: 'ingestion_v1.0',
        observable_summary: { urls_count: 1, domains_count: 1 },
        context_metadata: {},
        created_at: '2026-11-15T10:00:00Z',
      },
    ]),
    parseEvidence: vi.fn().mockResolvedValue({
      status: 'success',
      category: 'phishing',
      evidence_source: 'manual_intake',
      parser_version: 'ingestion_v1.0',
      summary: 'Phishing email parsed',
      observables: {
        urls: ['hxxps://evil[.]com/login'],
        domains: ['evil.com'],
        ipv4_addresses: ['198.51.100.88'],
        ipv6_addresses: [],
        email_senders: ['bad@evil.com'],
        email_recipients: ['user@company.local'],
        email_subjects: ['Phish Subject'],
        file_hashes: [],
        targeted_accounts: [],
        affected_hosts: [],
        targeted_ports: [],
        services: [],
        crypto_addresses: [],
        onion_addresses: [],
        headers: [],
        attachments: [],
        timestamps: [],
        indicators: ['hxxps://evil[.]com/login', 'evil.com'],
      },
      counts: { urls: 1, domains: 1, ips: 1 },
      guidance: ['Extracted 1 suspicious URL.'],
      warnings: [],
      limitations: [],
      normalized_payload: {},
    }),
    uploadEvidence: vi.fn().mockResolvedValue({
      status: 'success',
      category: 'ransomware',
      evidence_source: 'file:malware.exe',
      parser_version: 'ingestion_v1.0',
      summary: 'Ransomware evidence parsed',
      observables: {
        urls: [],
        domains: [],
        ipv4_addresses: [],
        ipv6_addresses: [],
        email_senders: [],
        email_recipients: [],
        email_subjects: [],
        file_hashes: ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
        targeted_accounts: [],
        affected_hosts: ['workstation-fin-04'],
        targeted_ports: [],
        services: [],
        crypto_addresses: ['bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh'],
        onion_addresses: ['medusa28347923847293847.onion'],
        headers: [],
        attachments: [],
        timestamps: [],
        indicators: ['workstation-fin-04'],
      },
      counts: { hashes: 1, hosts: 1, crypto: 1 },
      guidance: [],
      warnings: [],
      limitations: ['Static analysis only. Dynamic execution unavailable.'],
      static_analysis: {
        file_type: 'PE32 Executable',
        entropy: 7.85,
        magic_bytes: '4d5a',
        is_executable: true,
        is_packed_or_encrypted: true,
        extracted_strings_sample: ['VirtualAlloc'],
        limitation_notice: 'Zero host execution guarantee active.',
      },
      normalized_payload: {},
    }),
    dispatchEvidence: vi.fn().mockResolvedValue({
      investigation_id: 'inv-dispatch-test-101',
      status: 'dispatched',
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

    expect(await screen.findByRole('button', { name: /^Overview$/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Evidence Intake/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Response Plan/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Audit Chain/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Raw State/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Evidence Intake/i }));
    expect(await screen.findByText(/sub-test-1_phish_sample.eml/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Response Plan/i }));
    fireEvent.click(screen.getByRole('button', { name: /Raw State/i }));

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

describe('Evidence-Based TriggerModal Ingestion Flow', () => {
  it('renders category options and handles evidence analysis and dispatch', async () => {
    const handleSuccess = vi.fn();
    const handleClose = vi.fn();

    render(
      <TriggerModal
        isOpen={true}
        onClose={handleClose}
        onSuccess={handleSuccess}
      />
    );

    // Verify Title & Categories
    expect(screen.getByText('Evidence-Based Incident Ingestion')).toBeInTheDocument();
    expect(screen.getByText('Phishing')).toBeInTheDocument();
    expect(screen.getByText('Ransomware')).toBeInTheDocument();
    expect(screen.getByText('Brute Force')).toBeInTheDocument();
    expect(screen.getByText('Port Scan')).toBeInTheDocument();

    // Switch to Ransomware
    fireEvent.click(screen.getByText('Ransomware'));
    expect(screen.getByText(/Ransom Note Text/i)).toBeInTheDocument();
    expect(screen.getByText(/Zero host execution guarantee/i)).toBeInTheDocument();

    // Switch to Port Scan
    fireEvent.click(screen.getByText('Port Scan'));
    expect(screen.getByText(/Defensive boundary/i)).toBeInTheDocument();

    // Switch back to Phishing
    fireEvent.click(screen.getByText('Phishing'));
    const emailInput = screen.getByPlaceholderText(/From: alert@external-security-check.invalid/i);
    fireEvent.change(emailInput, { target: { value: 'Suspicious email with link https://evil.com/login' } });

    // Click Analyze & Review Observables
    const analyzeBtn = screen.getByRole('button', { name: /Analyze & Review Observables/i });
    fireEvent.click(analyzeBtn);

    // Should transition to preview step and render extracted observables
    expect(await screen.findByText(/Evidence Parsed Successfully/i)).toBeInTheDocument();
    expect(screen.getByText(/hxxps:\/\/evil\[\.\]com\/login/i)).toBeInTheDocument();
    expect(screen.getByText(/evil\.com/i)).toBeInTheDocument();

    // Test simulation toggle
    const testCheckbox = screen.getByRole('checkbox');
    expect(testCheckbox).not.toBeChecked();
    fireEvent.click(testCheckbox);
    expect(testCheckbox).toBeChecked();

    // Dispatch investigation
    const dispatchBtn = screen.getByRole('button', { name: /Dispatch Investigation/i });
    fireEvent.click(dispatchBtn);

    expect(await screen.findByRole('button', { name: /Dispatch Investigation/i })).toBeInTheDocument();
  });
});
