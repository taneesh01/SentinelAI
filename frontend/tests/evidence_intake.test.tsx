import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import TriggerModal, {
  determineEvidenceSource,
  getObservableCount,
} from '../src/components/TriggerModal';
import { api } from '../src/services/api';
import { ExtractedObservables } from '../src/types/api';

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
    parseEvidence: vi.fn(),
    uploadEvidence: vi.fn(),
    dispatchEvidence: vi.fn(),
  },
}));

describe('determineEvidenceSource canonical mapping helper', () => {
  it('maps pasted message to pasted_text', () => {
    // Phishing pasted email text only
    expect(
      determineEvidenceSource({
        category: 'phishing',
        phishEmailText: 'From: alert@security.invalid\nSubject: Urgent verify',
      })
    ).toBe('pasted_text');

    // Ransomware note text only
    expect(
      determineEvidenceSource({
        category: 'ransomware',
        ransomNoteText: 'All your files have been encrypted. Send 1 BTC.',
      })
    ).toBe('pasted_text');
  });

  it('maps uploaded file to file_upload', () => {
    // Phishing standalone file upload
    expect(
      determineEvidenceSource({
        category: 'phishing',
        selectedFile: { name: 'suspicious_invoice.eml' },
      })
    ).toBe('file_upload');

    // Ransomware binary sample
    expect(
      determineEvidenceSource({
        category: 'ransomware',
        selectedFile: { name: 'payload.exe' },
      })
    ).toBe('file_upload');

    // Port scan PCAP packet capture
    expect(
      determineEvidenceSource({
        category: 'port_scan',
        selectedFile: { name: 'traffic_capture.pcap' },
      })
    ).toBe('file_upload');
  });

  it('maps authentication or network log export to log_export', () => {
    // Brute force authentication logs (text)
    expect(
      determineEvidenceSource({
        category: 'brute_force',
        authLogText: 'Nov 15 04:12:01 sshd: Failed password for root from 198.51.100.88',
      })
    ).toBe('log_export');

    // Brute force log export file (.log or .csv)
    expect(
      determineEvidenceSource({
        category: 'brute_force',
        selectedFile: { name: 'auth.log' },
      })
    ).toBe('log_export');
    expect(
      determineEvidenceSource({
        category: 'brute_force',
        selectedFile: { name: 'siem_export.csv' },
      })
    ).toBe('log_export');

    // Port scan firewall / IDS logs (text)
    expect(
      determineEvidenceSource({
        category: 'port_scan',
        networkLogText: 'IPTABLES-DROP IN=eth0 SRC=203.0.113.45 DST=10.0.0.15 PROTO=TCP DPT=22',
      })
    ).toBe('log_export');

    // Port scan firewall log file
    expect(
      determineEvidenceSource({
        category: 'port_scan',
        selectedFile: { name: 'firewall.log' },
      })
    ).toBe('log_export');
    expect(
      determineEvidenceSource({
        category: 'port_scan',
        selectedFile: { name: 'alerts.csv' },
      })
    ).toBe('log_export');
  });

  it('maps manually entered network telemetry to manual_telemetry', () => {
    // Port scan with scanner IP and scanned ports, without raw log text or file
    expect(
      determineEvidenceSource({
        category: 'port_scan',
        sourceIp: '203.0.113.45',
        scannedPorts: '22, 80, 443, 3389',
      })
    ).toBe('manual_telemetry');

    // Port scan with target subnet
    expect(
      determineEvidenceSource({
        category: 'port_scan',
        targetSubnet: '10.0.4.0/24',
      })
    ).toBe('manual_telemetry');
  });

  it('maps mixed evidence to combined (including the phishing demonstration scenario)', () => {
    // Current phishing demonstration: analyst pasted an email and separately supplied suspicious URLs
    expect(
      determineEvidenceSource({
        category: 'phishing',
        phishEmailText: 'From: alert@external.invalid\nSubject: Account Verification Required',
        phishUrls: 'https://login-verify-account.invalid/auth\nhttps://portal-backup.invalid/step',
      })
    ).toBe('combined');

    // Phishing: file upload combined with pasted text
    expect(
      determineEvidenceSource({
        category: 'phishing',
        selectedFile: { name: 'attachment.eml' },
        phishEmailText: 'Supporting notes from victim mailbox',
      })
    ).toBe('combined');

    // Phishing: file upload combined with suspicious URLs
    expect(
      determineEvidenceSource({
        category: 'phishing',
        selectedFile: { name: 'document.pdf' },
        phishUrls: 'https://payload-server.invalid/stage2',
      })
    ).toBe('combined');

    // Ransomware: file upload combined with ransom note text
    expect(
      determineEvidenceSource({
        category: 'ransomware',
        selectedFile: { name: 'encrypted_file.lock' },
        ransomNoteText: 'Contact lockbit@onion with key',
      })
    ).toBe('combined');

    // Port scan: network log text combined with manual telemetry parameters
    expect(
      determineEvidenceSource({
        category: 'port_scan',
        networkLogText: 'IPTABLES-DROP IN=eth0 SRC=203.0.113.45 DST=10.0.0.15',
        sourceIp: '203.0.113.45',
        scannedPorts: '22, 80',
      })
    ).toBe('combined');

    // Brute force: uploaded log file combined with pasted auth log text
    expect(
      determineEvidenceSource({
        category: 'brute_force',
        selectedFile: { name: 'auth.log' },
        authLogText: 'Additional recent attempts pasted manually',
      })
    ).toBe('combined');
  });
});

describe('getObservableCount observable accuracy and header exclusion', () => {
  it('correctly calculates total observables and excludes email headers from observable count', () => {
    // Demonstration case: 1 URL, 1 domain, 1 IP address, 0 attachments, plus 3 email headers
    const mockObservables: ExtractedObservables = {
      urls: ['hxxps://malicious-login[.]example/auth'],
      domains: ['malicious-login.example'],
      ipv4_addresses: ['198.51.100.33'],
      ipv6_addresses: [],
      email_senders: ['phisher@evil.invalid'],
      email_recipients: ['analyst@corp.local'],
      email_subjects: ['Urgent'],
      file_hashes: [],
      targeted_accounts: [],
      affected_hosts: [],
      targeted_ports: [],
      services: [],
      crypto_addresses: [],
      onion_addresses: [],
      headers: [
        { name: 'From', value: 'phisher@evil.invalid' },
        { name: 'To', value: 'analyst@corp.local' },
        { name: 'Subject', value: 'Urgent' },
      ],
      attachments: [],
      timestamps: [],
      indicators: ['malicious-login.example', '198.51.100.33'],
    };

    // The breakdown adds up to 3 (1 URL + 1 domain + 1 IP = 3)
    const count = getObservableCount(mockObservables, 'phishing', {
      urls: 1,
      domains: 1,
      ipv4: 1,
      attachments: 0,
      headers: 3, // Legacy / raw header count must NOT be summed
    });

    // Total must be 3, NOT 6
    expect(count).toBe(3);
  });

  it('accurately counts observables with attachments in phishing', () => {
    const mockObservables: ExtractedObservables = {
      urls: ['hxxps://login[.]example/'],
      domains: ['login.example'],
      ipv4_addresses: ['198.51.100.5'],
      ipv6_addresses: [],
      email_senders: [],
      email_recipients: [],
      email_subjects: [],
      file_hashes: ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
      targeted_accounts: [],
      affected_hosts: [],
      targeted_ports: [],
      services: [],
      crypto_addresses: [],
      onion_addresses: [],
      headers: [{ name: 'From', value: 'test' }],
      attachments: [
        {
          filename: 'invoice.pdf',
          content_type: 'application/pdf',
          size_bytes: 2048,
          sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
          is_suspicious: false,
        },
      ],
      timestamps: [],
      indicators: [],
    };

    // 1 URL + 1 domain + 1 IP + 1 attachment = 4
    expect(getObservableCount(mockObservables, 'phishing')).toBe(4);
  });

  it('accurately counts ransomware, brute force, and port scan observables', () => {
    const ransomwareObs: ExtractedObservables = {
      urls: [],
      domains: [],
      ipv4_addresses: [],
      ipv6_addresses: [],
      email_senders: [],
      email_recipients: [],
      email_subjects: [],
      file_hashes: ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
      targeted_accounts: [],
      affected_hosts: ['corp-srv-01'],
      targeted_ports: [],
      services: [],
      crypto_addresses: ['bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh'],
      onion_addresses: ['lockbit.onion'],
      headers: [],
      attachments: [],
      timestamps: [],
      indicators: [],
    };
    // 1 hash + 1 host + 1 crypto + 1 onion = 4
    expect(getObservableCount(ransomwareObs, 'ransomware')).toBe(4);

    const bruteForceObs: ExtractedObservables = {
      urls: [],
      domains: [],
      ipv4_addresses: ['198.51.100.88'],
      ipv6_addresses: [],
      email_senders: [],
      email_recipients: [],
      email_subjects: [],
      file_hashes: [],
      targeted_accounts: ['root', 'admin'],
      affected_hosts: [],
      targeted_ports: [22],
      services: ['ssh'],
      crypto_addresses: [],
      onion_addresses: [],
      headers: [],
      attachments: [],
      timestamps: ['2026-11-15T00:00:00Z'],
      indicators: [],
    };
    // 1 IP + 2 accounts + 1 port = 4
    expect(getObservableCount(bruteForceObs, 'brute_force')).toBe(4);

    const portScanObs: ExtractedObservables = {
      urls: [],
      domains: [],
      ipv4_addresses: ['203.0.113.45', '10.0.0.15'],
      ipv6_addresses: [],
      email_senders: [],
      email_recipients: [],
      email_subjects: [],
      file_hashes: [],
      targeted_accounts: [],
      affected_hosts: [],
      targeted_ports: [22, 80, 443],
      services: [],
      crypto_addresses: [],
      onion_addresses: [],
      headers: [],
      attachments: [],
      timestamps: [],
      indicators: [],
    };
    // 2 IPs + 3 ports = 5
    expect(getObservableCount(portScanObs, 'port_scan')).toBe(5);
  });
});

describe('Evidence-Based Incident Ingestion & Triage Modal', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('validates empty submissions and shows informative error', async () => {
    render(<TriggerModal isOpen={true} onClose={vi.fn()} onSuccess={vi.fn()} />);

    const analyzeBtn = screen.getByRole('button', { name: /Analyze & Review Observables/i });
    fireEvent.click(analyzeBtn);

    expect(
      await screen.findByText(/Please enter evidence text, paste URLs\/logs, or upload an evidence file/i)
    ).toBeInTheDocument();
  });

  it('parses phishing emails, defangs URLs and displays recommendations', async () => {
    const mockParse = vi.mocked(api.parseEvidence).mockResolvedValueOnce({
      status: 'success',
      category: 'phishing',
      evidence_source: 'pasted_text',
      parser_version: 'ingestion_v1.0',
      summary: '1 email header parsed; 2 URLs extracted (defanged).',
      observables: {
        urls: ['hxxps://secure-banking[.]test/login', 'hxxp://track-click[.]test/redir'],
        domains: ['secure-banking.test', 'track-click.test'],
        ipv4_addresses: ['198.51.100.88'],
        ipv6_addresses: [],
        email_senders: ['spoofer@external-verify.test'],
        email_recipients: ['finance-lead@internal.corp'],
        email_subjects: ['Urgent: Account Suspension Notice'],
        file_hashes: [],
        targeted_accounts: [],
        affected_hosts: [],
        targeted_ports: [],
        services: [],
        crypto_addresses: [],
        onion_addresses: [],
        headers: [
          { name: 'From', value: 'spoofer@external-verify.test' },
          { name: 'To', value: 'finance-lead@internal.corp' },
        ],
        attachments: [],
        timestamps: ['2026-11-15T09:00:00Z'],
        indicators: ['secure-banking.test', '198.51.100.88'],
      },
      counts: { urls: 2, domains: 2, ipv4: 1, attachments: 0 },
      guidance: [
        'Extracted 2 suspicious URLs — verified automatically defanged.',
        'High-priority domain reputation enrichment recommended.',
      ],
      warnings: [],
      limitations: [],
      normalized_payload: {},
    });

    render(<TriggerModal isOpen={true} onClose={vi.fn()} onSuccess={vi.fn()} />);

    // Fill phishing body
    const emailInput = screen.getByPlaceholderText(/From: alert@external-security-check.invalid/i);
    fireEvent.change(emailInput, {
      target: {
        value:
          'From: spoofer@external-verify.test\nSubject: Urgent\nVisit https://secure-banking.test/login',
      },
    });

    fireEvent.click(screen.getByRole('button', { name: /Analyze & Review Observables/i }));

    expect(mockParse).toHaveBeenCalledWith({
      category: 'phishing',
      evidence_text: expect.stringContaining('spoofer@external-verify.test'),
      urls: undefined,
      context: expect.any(Object),
    });

    expect(await screen.findByText('Evidence Parsed Successfully')).toBeInTheDocument();
    expect(screen.getByText('hxxps://secure-banking[.]test/login')).toBeInTheDocument();
    expect(screen.getByText('secure-banking.test')).toBeInTheDocument();
    expect(screen.getByText('198.51.100.88')).toBeInTheDocument();
    expect(screen.getByText(/verified automatically defanged/i)).toBeInTheDocument();
  });

  it('handles phishing demonstration: pasted email and separately supplied URLs dispatches with combined evidence_source and accurate observable count', async () => {
    const handleSuccess = vi.fn();
    const handleClose = vi.fn();

    // In the actual demonstration: 1 URL, 1 domain, 1 IP are extracted, plus 3 headers
    const mockParse = vi.mocked(api.parseEvidence).mockResolvedValueOnce({
      status: 'success',
      category: 'phishing',
      evidence_source: 'combined',
      parser_version: 'phishing_parser_v1.0',
      summary: 'Phishing analysis extracted 1 URL(s), 1 domain(s), 1 IP(s), and 0 attachment(s).',
      observables: {
        urls: ['hxxps://login-verify-account-security[.]invalid'],
        domains: ['login-verify-account-security.invalid'],
        ipv4_addresses: ['198.51.100.25'],
        ipv6_addresses: [],
        email_senders: ['alert@external-security-check.invalid'],
        email_recipients: ['finance-ops@company.local'],
        email_subjects: ['Urgent: Verify Account Security'],
        file_hashes: [],
        targeted_accounts: [],
        affected_hosts: [],
        targeted_ports: [],
        services: [],
        crypto_addresses: [],
        onion_addresses: [],
        headers: [
          { name: 'From', value: 'alert@external-security-check.invalid' },
          { name: 'To', value: 'finance-ops@company.local' },
          { name: 'Subject', value: 'Urgent: Verify Account Security' },
        ],
        attachments: [],
        timestamps: [],
        indicators: ['login-verify-account-security.invalid', '198.51.100.25'],
      },
      counts: { urls: 1, domains: 1, ipv4: 1, attachments: 0 },
      guidance: ['Extracted 1 suspicious URL(s) and 1 unique domain(s).'],
      warnings: [],
      limitations: [],
      normalized_payload: {},
    });

    const mockDispatch = vi.mocked(api.dispatchEvidence).mockResolvedValueOnce({
      investigation_id: 'inv-phish-demo-01',
      status: 'pending_approval',
    });

    render(<TriggerModal isOpen={true} onClose={handleClose} onSuccess={handleSuccess} />);

    // 1. Analyst pastes email message
    const emailInput = screen.getByPlaceholderText(/From: alert@external-security-check.invalid/i);
    fireEvent.change(emailInput, {
      target: {
        value:
          'From: alert@external-security-check.invalid\nTo: finance-ops@company.local\nSubject: Urgent: Verify Account Security\n\nPlease check IP 198.51.100.25',
      },
    });

    // 2. Analyst separately supplies suspicious URLs
    const urlInput = screen.getByPlaceholderText(/https:\/\/malicious-portal.example\/login/i);
    fireEvent.change(urlInput, {
      target: {
        value: 'https://login-verify-account-security.invalid',
      },
    });

    // 3. Analyze & Review
    fireEvent.click(screen.getByRole('button', { name: /Analyze & Review Observables/i }));

    await waitFor(() => {
      expect(mockParse).toHaveBeenCalledWith({
        category: 'phishing',
        evidence_text: expect.stringContaining('From: alert@external-security-check.invalid'),
        urls: ['https://login-verify-account-security.invalid'],
        context: expect.any(Object),
      });
    });

    // 4. Verify observable count reflects the actual extracted observable objects (3), NOT 6
    expect(await screen.findByText('Evidence Parsed Successfully')).toBeInTheDocument();
    expect(screen.getByText('3 Observables Extracted')).toBeInTheDocument();

    // 5. Dispatch
    fireEvent.click(screen.getByRole('button', { name: /Dispatch Investigation/i }));

    await waitFor(() => {
      expect(mockDispatch).toHaveBeenCalledWith(
        expect.objectContaining({
          category: 'phishing',
          evidence_source: 'combined', // Canonical combined source for mixed evidence
        })
      );
      expect(handleSuccess).toHaveBeenCalledWith('inv-phish-demo-01');
      expect(handleClose).toHaveBeenCalled();
    });
  });

  it('handles ransomware triage with static analysis, crypto wallets and onion portals', async () => {
    vi.mocked(api.parseEvidence).mockResolvedValueOnce({
      status: 'warning',
      category: 'ransomware',
      evidence_source: 'pasted_text',
      parser_version: 'ingestion_v1.0',
      summary: 'Ransomware note analyzed: 1 BTC wallet and 1 Tor portal identified.',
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
        affected_hosts: ['fin-srv-01'],
        targeted_ports: [],
        services: [],
        crypto_addresses: ['bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh'],
        onion_addresses: ['lockbitx74839482934892348.onion'],
        headers: [],
        attachments: [],
        timestamps: [],
        indicators: ['fin-srv-01'],
      },
      counts: { file_hashes: 1, affected_hosts: 1, crypto_wallets: 1, onion_urls: 1 },
      guidance: ['Isolated endpoint fin-srv-01 pending response plan.'],
      warnings: ['Host boundary enforced: zero binary execution.'],
      limitations: ['Dynamic malware detonation unavailable on this host.'],
      static_analysis: {
        file_type: 'PE32 Executable (MS Windows)',
        entropy: 7.91,
        magic_bytes: '4d5a',
        is_executable: true,
        is_packed_or_encrypted: true,
        extracted_strings_sample: ['VirtualAlloc', 'CryptoAPI'],
        limitation_notice: 'Zero host execution guarantee active.',
      },
      normalized_payload: {},
    });

    render(<TriggerModal isOpen={true} onClose={vi.fn()} onSuccess={vi.fn()} />);

    // Switch to Ransomware
    fireEvent.click(screen.getByText('Ransomware'));

    const noteInput = screen.getByPlaceholderText(/All your files have been encrypted/i);
    fireEvent.change(noteInput, {
      target: {
        value: 'Send 1 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh or visit lockbitx74839482934892348.onion',
      },
    });

    fireEvent.click(screen.getByRole('button', { name: /Analyze & Review Observables/i }));

    expect(await screen.findByText('lockbitx74839482934892348.onion')).toBeInTheDocument();
    expect(screen.getByText('bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh')).toBeInTheDocument();
    expect(screen.getByText(/7.91 \/ 8.00 \(Packed\/Encrypted\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Zero host execution guarantee active/i)).toBeInTheDocument();
  });

  it('dispatches normalized brute force investigation with log_export evidence_source', async () => {
    const handleSuccess = vi.fn();
    const handleClose = vi.fn();

    vi.mocked(api.parseEvidence).mockResolvedValueOnce({
      status: 'success',
      category: 'brute_force',
      evidence_source: 'log_export',
      parser_version: 'ingestion_v1.0',
      summary: 'Auth logs parsed: 20 failed attempts, 1 attacker IP.',
      observables: {
        urls: [],
        domains: [],
        ipv4_addresses: ['198.51.100.88'],
        ipv6_addresses: [],
        email_senders: [],
        email_recipients: [],
        email_subjects: [],
        file_hashes: [],
        targeted_accounts: ['root'],
        affected_hosts: [],
        targeted_ports: [22],
        services: ['ssh'],
        crypto_addresses: [],
        onion_addresses: [],
        headers: [],
        attachments: [],
        timestamps: [],
        indicators: ['198.51.100.88', 'root'],
      },
      counts: { source_ips: 1, targeted_users: 1, failed_attempts: 20, successful_logins: 0 },
      guidance: [],
      warnings: [],
      limitations: [],
      normalized_payload: {},
    });

    const mockDispatch = vi.mocked(api.dispatchEvidence).mockResolvedValueOnce({
      investigation_id: 'inv-test-sim-999',
      status: 'pending_approval',
    });

    render(<TriggerModal isOpen={true} onClose={handleClose} onSuccess={handleSuccess} />);

    // Switch to Brute Force
    fireEvent.click(screen.getByText('Brute Force'));

    const authInput = screen.getByPlaceholderText(/Failed password for root/i);
    fireEvent.change(authInput, {
      target: { value: 'Nov 15 04:12:01 edge-gateway sshd: Failed password for root from 198.51.100.88' },
    });

    fireEvent.click(screen.getByRole('button', { name: /Analyze & Review Observables/i }));

    expect(await screen.findByText('root')).toBeInTheDocument();
    expect(screen.getByText('Port 22')).toBeInTheDocument();

    // Check "Mark as Test / Simulation Data"
    const checkbox = screen.getByRole('checkbox');
    fireEvent.click(checkbox);
    expect(checkbox).toBeChecked();

    // Custom ID
    const customIdInput = screen.getByPlaceholderText(/inv-20261115-phish-01/i);
    fireEvent.change(customIdInput, { target: { value: 'inv-test-sim-999' } });

    // Dispatch
    fireEvent.click(screen.getByRole('button', { name: /Dispatch Investigation/i }));

    await waitFor(() => {
      expect(mockDispatch).toHaveBeenCalledWith(
        expect.objectContaining({
          category: 'brute_force',
          investigation_id: 'inv-test-sim-999',
          is_test: true,
          evidence_source: 'log_export',
        })
      );
      expect(handleSuccess).toHaveBeenCalledWith('inv-test-sim-999');
      expect(handleClose).toHaveBeenCalled();
    });
  });

  it('dispatches port scan with manual_telemetry evidence_source when entered without log text', async () => {
    const handleSuccess = vi.fn();
    const handleClose = vi.fn();

    vi.mocked(api.parseEvidence).mockResolvedValueOnce({
      status: 'success',
      category: 'port_scan',
      evidence_source: 'manual_telemetry',
      parser_version: 'port_scan_parser_v1.0',
      summary: 'Network scan analysis identified Vertical Port Scan: 3 port(s) probed.',
      observables: {
        urls: [],
        domains: [],
        ipv4_addresses: ['203.0.113.45'],
        ipv6_addresses: [],
        email_senders: [],
        email_recipients: [],
        email_subjects: [],
        file_hashes: [],
        targeted_accounts: [],
        affected_hosts: [],
        targeted_ports: [22, 80, 443],
        services: [],
        crypto_addresses: [],
        onion_addresses: [],
        headers: [],
        attachments: [],
        timestamps: [],
        indicators: ['203.0.113.45'],
      },
      counts: { source_ips: 1, target_ips: 0, scanned_ports: 3, events: 0 },
      guidance: [],
      warnings: [],
      limitations: [],
      normalized_payload: {},
    });

    const mockDispatch = vi.mocked(api.dispatchEvidence).mockResolvedValueOnce({
      investigation_id: 'inv-port-manual-01',
      status: 'pending_approval',
    });

    render(<TriggerModal isOpen={true} onClose={handleClose} onSuccess={handleSuccess} />);

    // Switch to Port Scan
    fireEvent.click(screen.getByText('Port Scan'));

    // Fill manual telemetry fields only
    const sourceIpInput = screen.getByPlaceholderText('203.0.113.45');
    fireEvent.change(sourceIpInput, { target: { value: '203.0.113.45' } });

    const portsInput = screen.getByPlaceholderText('22, 80, 443, 3389, 8080');
    fireEvent.change(portsInput, { target: { value: '22, 80, 443' } });

    fireEvent.click(screen.getByRole('button', { name: /Analyze & Review Observables/i }));

    expect(await screen.findByText('Evidence Parsed Successfully')).toBeInTheDocument();

    // Dispatch
    fireEvent.click(screen.getByRole('button', { name: /Dispatch Investigation/i }));

    await waitFor(() => {
      expect(mockDispatch).toHaveBeenCalledWith(
        expect.objectContaining({
          category: 'port_scan',
          evidence_source: 'manual_telemetry',
        })
      );
    });
  });

  it('dispatches uploaded file with file_upload evidence_source when no accompanying text', async () => {
    const handleSuccess = vi.fn();
    const handleClose = vi.fn();

    vi.mocked(api.uploadEvidence).mockResolvedValueOnce({
      status: 'success',
      category: 'ransomware',
      evidence_source: 'file_upload',
      parser_version: 'ransomware_parser_v1.0',
      summary: 'Static analysis complete: sample.exe',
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
        affected_hosts: ['corp-endpoint'],
        targeted_ports: [],
        services: [],
        crypto_addresses: [],
        onion_addresses: [],
        headers: [],
        attachments: [],
        timestamps: [],
        indicators: ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
      },
      counts: { file_hashes: 1, crypto_wallets: 0, onion_urls: 0, affected_hosts: 1 },
      guidance: [],
      warnings: [],
      limitations: [],
      static_analysis: null,
      normalized_payload: {},
    });

    const mockDispatch = vi.mocked(api.dispatchEvidence).mockResolvedValueOnce({
      investigation_id: 'inv-upload-01',
      status: 'pending_approval',
    });

    render(<TriggerModal isOpen={true} onClose={handleClose} onSuccess={handleSuccess} />);

    // Switch to Ransomware
    fireEvent.click(screen.getByText('Ransomware'));

    // Upload file
    const file = new File(['binary content'], 'sample.exe', { type: 'application/octet-stream' });
    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    fireEvent.change(fileInput, { target: { files: [file] } });

    // Wait for file reading
    await screen.findByText('sample.exe');

    fireEvent.click(screen.getByRole('button', { name: /Analyze & Review Observables/i }));

    expect(await screen.findByText('Evidence Parsed Successfully')).toBeInTheDocument();

    // Dispatch
    fireEvent.click(screen.getByRole('button', { name: /Dispatch Investigation/i }));

    await waitFor(() => {
      expect(mockDispatch).toHaveBeenCalledWith(
        expect.objectContaining({
          category: 'ransomware',
          evidence_source: 'file_upload',
        })
      );
    });
  });
});
