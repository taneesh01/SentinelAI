import React, { useState, useRef } from 'react';
import {
  X,
  Play,
  Terminal,
  AlertCircle,
  Mail,
  ShieldAlert,
  KeyRound,
  Network,
  Upload,
  CheckCircle,
  Info,
  Lock,
  ChevronRight,
  Copy,
  Check,
  Cpu,
  Layers,
  ArrowLeft,
  FileCode,
} from 'lucide-react';
import { api } from '../services/api';
import { useToast } from '../context/ToastContext';
import {
  IncidentCategory,
  EvidenceParsingResult,
  EvidenceSourceType,
  ExtractedObservables,
} from '../types/api';

export interface EvidenceSourceParams {
  category: IncidentCategory;
  selectedFile?: { name: string } | null;
  phishEmailText?: string;
  phishUrls?: string;
  ransomNoteText?: string;
  authLogText?: string;
  networkLogText?: string;
  sourceIp?: string;
  targetSubnet?: string;
  scannedPorts?: string;
  parsingResultSource?: EvidenceSourceType | string;
}

export function determineEvidenceSource(params: EvidenceSourceParams): EvidenceSourceType {
  const {
    category,
    selectedFile,
    phishEmailText,
    phishUrls,
    ransomNoteText,
    authLogText,
    networkLogText,
    sourceIp,
    targetSubnet,
    scannedPorts,
  } = params;

  const hasFile = Boolean(selectedFile);
  const fileName = selectedFile?.name?.toLowerCase() || '';
  const isLogFile = Boolean(
    hasFile &&
      (fileName.endsWith('.log') ||
        fileName.endsWith('.csv') ||
        fileName.endsWith('.json') ||
        fileName.endsWith('.syslog') ||
        fileName.endsWith('.txt'))
  );

  if (category === 'phishing') {
    const hasEmail = Boolean(phishEmailText?.trim());
    const hasUrls = Boolean(phishUrls?.trim());

    // Mixed evidence: pasted email AND separately supplied URLs, or file AND (email or URLs)
    if ((hasEmail && hasUrls) || (hasFile && (hasEmail || hasUrls))) {
      return 'combined';
    }
    // Uploaded file
    if (hasFile) {
      return 'file_upload';
    }
    // Pasted message (or standalone URLs)
    if (hasEmail || hasUrls) {
      return 'pasted_text';
    }
    return 'pasted_text';
  }

  if (category === 'ransomware') {
    const hasNote = Boolean(ransomNoteText?.trim());

    // Mixed evidence: uploaded sample AND ransom note text
    if (hasFile && hasNote) {
      return 'combined';
    }
    // Uploaded file
    if (hasFile) {
      return 'file_upload';
    }
    // Pasted message
    if (hasNote) {
      return 'pasted_text';
    }
    return 'pasted_text';
  }

  if (category === 'brute_force') {
    const hasAuthLog = Boolean(authLogText?.trim());

    // Mixed evidence: uploaded file AND auth logs
    if (hasFile && hasAuthLog) {
      return 'combined';
    }
    // Authentication log export via text
    if (hasAuthLog) {
      return 'log_export';
    }
    // Authentication log export via file
    if (hasFile && isLogFile) {
      return 'log_export';
    }
    // Uploaded file (non-log, e.g. binary/evidence)
    if (hasFile) {
      return 'file_upload';
    }
    return 'log_export';
  }

  if (category === 'port_scan') {
    const hasNetworkLog = Boolean(networkLogText?.trim());
    const hasManualTelemetry = Boolean(
      sourceIp?.trim() || targetSubnet?.trim() || scannedPorts?.trim()
    );

    // Mixed evidence: multiple sources
    if (
      (hasFile && (hasNetworkLog || hasManualTelemetry)) ||
      (hasNetworkLog && hasManualTelemetry)
    ) {
      return 'combined';
    }
    // Manually entered network telemetry without raw logs or file
    if (hasManualTelemetry && !hasNetworkLog && !hasFile) {
      return 'manual_telemetry';
    }
    // Network log export (firewall/IDS alerts text)
    if (hasNetworkLog) {
      return 'log_export';
    }
    // Network log export (file)
    if (hasFile && isLogFile) {
      return 'log_export';
    }
    // Uploaded file (e.g. PCAP)
    if (hasFile) {
      return 'file_upload';
    }
    return 'manual_telemetry';
  }

  return 'pasted_text';
}

export function getObservableCount(
  observables?: ExtractedObservables | null,
  category?: IncidentCategory,
  counts?: Record<string, number>
): number {
  if (observables) {
    const urlsCount = observables.urls?.length || 0;
    const domainsCount = observables.domains?.length || 0;
    const ipsCount =
      (observables.ipv4_addresses?.length || 0) + (observables.ipv6_addresses?.length || 0);
    const attachmentsCount = Math.max(
      observables.attachments?.length || 0,
      observables.file_hashes?.length || 0
    );
    const accountsCount = observables.targeted_accounts?.length || 0;
    const hostsCount = observables.affected_hosts?.length || 0;
    const portsCount = observables.targeted_ports?.length || 0;
    const walletsCount = observables.crypto_addresses?.length || 0;
    const onionCount = observables.onion_addresses?.length || 0;

    if (category === 'phishing') {
      return urlsCount + domainsCount + ipsCount + attachmentsCount;
    }
    if (category === 'ransomware') {
      return (observables.file_hashes?.length || 0) + walletsCount + onionCount + hostsCount;
    }
    if (category === 'brute_force') {
      return ipsCount + accountsCount + portsCount;
    }
    if (category === 'port_scan') {
      return ipsCount + portsCount;
    }

    return (
      urlsCount +
      domainsCount +
      ipsCount +
      attachmentsCount +
      accountsCount +
      hostsCount +
      portsCount +
      walletsCount +
      onionCount
    );
  }

  if (counts) {
    const nonObservableKeys = new Set(['headers', 'events', 'failed_attempts', 'successful_logins']);
    return Object.entries(counts)
      .filter(([k]) => !nonObservableKeys.has(k))
      .reduce((sum, [, v]) => sum + (typeof v === 'number' ? v : 0), 0);
  }

  return 0;
}

interface TriggerModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (investigationId: string) => void;
}

const CATEGORIES: {
  id: IncidentCategory;
  title: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  {
    id: 'phishing',
    title: 'Phishing',
    subtitle: 'Suspicious email, defanged URLs & headers',
    icon: Mail,
  },
  {
    id: 'ransomware',
    title: 'Ransomware',
    subtitle: 'Isolated files, ransom notes & endpoints',
    icon: ShieldAlert,
  },
  {
    id: 'brute_force',
    title: 'Brute Force',
    subtitle: 'Auth logs, SSH/PAM events & accounts',
    icon: KeyRound,
  },
  {
    id: 'port_scan',
    title: 'Port Scan',
    subtitle: 'Firewall telemetry, PCAP & ingress recon',
    icon: Network,
  },
];

export const TriggerModal: React.FC<TriggerModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
}) => {
  const { toast } = useToast();
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Workflow step
  const [step, setStep] = useState<'input' | 'preview'>('input');
  const [category, setCategory] = useState<IncidentCategory>('phishing');

  // Evidence Inputs — Phishing
  const [phishEmailText, setPhishEmailText] = useState('');
  const [phishUrls, setPhishUrls] = useState('');
  const [phishSender, setPhishSender] = useState('');
  const [phishRecipient, setPhishRecipient] = useState('');
  const [phishSubject, setPhishSubject] = useState('');

  // Evidence Inputs — Ransomware
  const [ransomNoteText, setRansomNoteText] = useState('');
  const [affectedHost, setAffectedHost] = useState('');
  const [affectedUser, setAffectedUser] = useState('');
  const [encryptedExtension, setEncryptedExtension] = useState('');
  const [suspiciousProcess, setSuspiciousProcess] = useState('');

  // Evidence Inputs — Brute Force
  const [authLogText, setAuthLogText] = useState('');
  const [targetService, setTargetService] = useState('ssh');
  const [targetIp, setTargetIp] = useState('');
  const [timeRange, setTimeRange] = useState('');
  const [targetedAccount, setTargetedAccount] = useState('');

  // Evidence Inputs — Port Scan
  const [networkLogText, setNetworkLogText] = useState('');
  const [sourceIp, setSourceIp] = useState('');
  const [targetSubnet, setTargetSubnet] = useState('');
  const [scannedPorts, setScannedPorts] = useState('');
  const [protocol, setProtocol] = useState<'TCP' | 'UDP'>('TCP');

  // File Upload State
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileBase64, setFileBase64] = useState<string | null>(null);
  const [fileText, setFileText] = useState<string | null>(null);

  // Preview & Parsing State
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [parsingResult, setParsingResult] = useState<EvidenceParsingResult | null>(null);
  const [parsingError, setParsingError] = useState<string | null>(null);

  // Dispatch Settings
  const [customId, setCustomId] = useState('');
  const [isTest, setIsTest] = useState(false);
  const [isDispatching, setIsDispatching] = useState(false);
  const [dispatchError, setDispatchError] = useState<string | null>(null);
  const [copiedIndicator, setCopiedIndicator] = useState<string | null>(null);

  if (!isOpen) return null;

  // Handle category switch
  const handleCategoryChange = (newCat: IncidentCategory) => {
    setCategory(newCat);
    setParsingResult(null);
    setParsingError(null);
    setDispatchError(null);
    setStep('input');
    setSelectedFile(null);
    setFileBase64(null);
    setFileText(null);
  };

  // Handle file selection
  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    if (file.size > 10 * 1024 * 1024) {
      setParsingError(`File "${file.name}" exceeds the 10 MB maximum safety limit.`);
      return;
    }

    setParsingError(null);
    setSelectedFile(file);

    // Read file as Base64 and Text
    const readerBase64 = new FileReader();
    readerBase64.onload = () => {
      const res = readerBase64.result as string;
      const base64Data = res.includes(',') ? res.split(',')[1] : res;
      setFileBase64(base64Data);
    };
    readerBase64.readAsDataURL(file);

    // If text-like file, also read as text
    if (
      file.type.startsWith('text/') ||
      file.name.endsWith('.txt') ||
      file.name.endsWith('.eml') ||
      file.name.endsWith('.log') ||
      file.name.endsWith('.csv') ||
      file.name.endsWith('.json')
    ) {
      const readerText = new FileReader();
      readerText.onload = () => {
        setFileText(readerText.result as string);
      };
      readerText.readAsText(file);
    } else {
      setFileText(null);
    }
  };

  const handleRemoveFile = () => {
    setSelectedFile(null);
    setFileBase64(null);
    setFileText(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  // Build context object based on category
  const buildContext = (): Record<string, any> => {
    switch (category) {
      case 'phishing':
        return {
          sender: phishSender.trim() || undefined,
          recipient: phishRecipient.trim() || undefined,
          subject: phishSubject.trim() || undefined,
          urls: phishUrls
            .split('\n')
            .map((u) => u.trim())
            .filter(Boolean),
          filename: selectedFile?.name,
        };
      case 'ransomware':
        return {
          host: affectedHost.trim() || undefined,
          user: affectedUser.trim() || undefined,
          encrypted_extension: encryptedExtension.trim() || undefined,
          process: suspiciousProcess.trim() || undefined,
          filename: selectedFile?.name,
        };
      case 'brute_force':
        return {
          target_service: targetService,
          target_ip: targetIp.trim() || undefined,
          time_range: timeRange.trim() || undefined,
          target_username: targetedAccount.trim() || undefined,
          filename: selectedFile?.name,
        };
      case 'port_scan':
        return {
          source_ip: sourceIp.trim() || undefined,
          target_subnet: targetSubnet.trim() || undefined,
          scanned_ports: scannedPorts
            .split(',')
            .map((p) => parseInt(p.trim(), 10))
            .filter((p) => !isNaN(p)),
          protocol: protocol,
          filename: selectedFile?.name,
        };
    }
  };

  // Gather primary evidence text
  const getEvidenceText = (): string => {
    switch (category) {
      case 'phishing':
        return phishEmailText.trim() || phishUrls.trim();
      case 'ransomware':
        return ransomNoteText.trim();
      case 'brute_force':
        return authLogText.trim();
      case 'port_scan':
        return networkLogText.trim();
    }
  };

  // Step 1 -> Step 2: Parse and Preview
  const handleAnalyze = async () => {
    setParsingError(null);
    setDispatchError(null);

    const text = getEvidenceText();
    const context = buildContext();
    const hasManualTelemetry =
      category === 'port_scan' &&
      Boolean(sourceIp.trim() || targetSubnet.trim() || scannedPorts.trim());

    if (!selectedFile && !text && !hasManualTelemetry) {
      setParsingError(
        'Please enter evidence text, paste URLs/logs, or upload an evidence file before analysis.'
      );
      return;
    }

    setIsAnalyzing(true);
    try {
      let result: EvidenceParsingResult;

      if (selectedFile) {
        let b64 = fileBase64;
        if (!b64) {
          b64 = await new Promise<string>((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = () => {
              const res = reader.result as string;
              resolve(res.includes(',') ? res.split(',')[1] : res);
            };
            reader.onerror = () => reject(reader.error);
            reader.readAsDataURL(selectedFile);
          });
        }
        result = await api.uploadEvidence({
          category,
          filename: selectedFile.name,
          file_content_base64: b64,
          file_text: fileText || undefined,
          evidence_text: text || undefined,
          context,
        });
      } else {
        const urlsList =
          category === 'phishing' && phishUrls.trim()
            ? phishUrls
                .split('\n')
                .map((u) => u.trim())
                .filter(Boolean)
            : undefined;

        result = await api.parseEvidence({
          category,
          evidence_text: text,
          urls: urlsList,
          context,
        });
      }

      setParsingResult(result);
      setStep('preview');
    } catch (err: any) {
      console.error('Evidence parsing failed:', err);
      setParsingError(err?.message || 'Failed to parse and extract evidence observables.');
    } finally {
      setIsAnalyzing(false);
    }
  };

  // Step 2 -> Dispatch
  const handleDispatch = async () => {
    if (!parsingResult) return;
    setDispatchError(null);
    setIsDispatching(true);

    try {
      const evidenceSource = determineEvidenceSource({
        category,
        selectedFile,
        phishEmailText,
        phishUrls,
        ransomNoteText,
        authLogText,
        networkLogText,
        sourceIp,
        targetSubnet,
        scannedPorts,
        parsingResultSource: parsingResult?.evidence_source,
      });

      const resp = await api.dispatchEvidence({
        category,
        investigation_id: customId.trim() || undefined,
        observables: parsingResult.observables,
        context: buildContext(),
        is_test: isTest,
        evidence_source: evidenceSource,
      });

      const invId = resp.investigation_id;
      toast.success(
        'Autonomous Investigation Dispatched',
        `Incident ${invId} successfully enqueued into SecOps pipeline.`
      );
      onSuccess(invId);
      onClose();
    } catch (err: any) {
      console.error('Dispatch failed:', err);
      setDispatchError(err?.message || 'Failed to dispatch normalized investigation.');
    } finally {
      setIsDispatching(false);
    }
  };

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedIndicator(text);
    setTimeout(() => setCopiedIndicator(null), 1500);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#111512]/80 backdrop-blur-sm animate-fade-in">
      <div className="w-full max-w-3xl bg-[#191F1A] border border-[#394339] rounded-[4px] shadow-tac-modal overflow-hidden text-[#E9EFE3] flex flex-col max-h-[90vh] animate-slide-up">
        {/* Modal Header */}
        <div className="px-5 py-3.5 border-b border-[#394339] bg-[#111512] flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2.5">
            <div className="p-1 rounded-[2px] bg-[#263027] text-[#C4E36C] border border-[#394339]">
              <Terminal className="w-4 h-4 text-[#C4E36C]" />
            </div>
            <div>
              <h3 className="font-semibold text-[#E9EFE3] text-sm tracking-tight font-sans">
                Evidence-Based Incident Ingestion
              </h3>
              <span className="text-[10px] font-mono text-[#A0AA9F]">
                Normalized forensic intake, automated observable extraction, and engine dispatch
              </span>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded-[2px] text-[#A0AA9F] hover:text-[#E9EFE3] hover:bg-[#263027] transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Step Indicator & Category Picker */}
        <div className="border-b border-[#394339] bg-[#151B16] px-5 py-2.5 flex flex-wrap items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-1.5 text-xs font-mono">
            <span
              className={`px-2 py-0.5 rounded-[2px] ${
                step === 'input'
                  ? 'bg-[#263027] text-[#C4E36C] border border-[#C4E36C]/40 font-bold'
                  : 'text-[#A0AA9F]'
              }`}
            >
              1. Evidence Intake
            </span>
            <ChevronRight className="w-3.5 h-3.5 text-[#6C776B]" />
            <span
              className={`px-2 py-0.5 rounded-[2px] ${
                step === 'preview'
                  ? 'bg-[#263027] text-[#C4E36C] border border-[#C4E36C]/40 font-bold'
                  : 'text-[#A0AA9F]'
              }`}
            >
              2. Observable Review & Dispatch
            </span>
          </div>

          {step === 'input' && (
            <span className="text-[10px] font-mono text-[#68B99A] flex items-center gap-1">
              <Lock className="w-3 h-3" /> Safe quarantine & zero host execution
            </span>
          )}
        </div>

        {/* Category Selector Tabs */}
        {step === 'input' && (
          <div className="p-4 border-b border-[#394339] bg-[#111512] shrink-0">
            <label className="block text-[11px] font-mono text-[#A0AA9F] uppercase mb-2">
              Select Threat Incident Category
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {CATEGORIES.map((cat) => {
                const Icon = cat.icon;
                const isActive = category === cat.id;
                return (
                  <button
                    key={cat.id}
                    type="button"
                    onClick={() => handleCategoryChange(cat.id)}
                    className={`p-2.5 rounded-[3px] text-left border transition-all flex flex-col justify-between ${
                      isActive
                        ? 'bg-[#263027] text-[#C4E36C] border-[#C4E36C]'
                        : 'bg-[#191F1A] text-[#A0AA9F] border-[#394339] hover:bg-[#222B23] hover:text-[#E9EFE3]'
                    }`}
                  >
                    <div className="flex items-center gap-2 mb-1">
                      <Icon className={`w-4 h-4 ${isActive ? 'text-[#C4E36C]' : 'text-[#A0AA9F]'}`} />
                      <span className="font-semibold text-xs font-sans text-[#E9EFE3]">
                        {cat.title}
                      </span>
                    </div>
                    <span className="text-[10px] font-mono text-[#A0AA9F] leading-tight">
                      {cat.subtitle}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Scrollable Form Content */}
        <div className="p-5 overflow-y-auto space-y-4 flex-1">
          {/* Error notifications */}
          {(parsingError || dispatchError) && (
            <div className="p-3 rounded-[3px] bg-[#F06464]/10 border border-[#F06464]/40 text-[#F06464] text-xs font-mono flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{parsingError || dispatchError}</span>
            </div>
          )}

          {/* STEP 1: EVIDENCE INTAKE */}
          {step === 'input' && (
            <div className="space-y-4">
              {/* PHISHING INTAKE */}
              {category === 'phishing' && (
                <div className="space-y-4">
                  <div className="p-3 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#A0AA9F] flex items-start gap-2.5">
                    <Info className="w-4 h-4 text-[#8CB8D8] shrink-0 mt-0.5" />
                    <div>
                      <strong className="text-[#E9EFE3]">Phishing Forensic Ingestion:</strong> Paste email
                      headers, full body message text, or suspicious URLs. All extracted links will be defanged
                      automatically. Supported file uploads include <code className="text-[#C4E36C]">.eml</code>,{' '}
                      <code className="text-[#C4E36C]">.msg</code>, and email attachments.
                    </div>
                  </div>

                  {/* Email text & headers */}
                  <div>
                    <label className="block text-xs font-medium text-[#A0AA9F] font-sans mb-1">
                      Suspicious Email Body / RFC-822 Headers <span className="text-[#6C776B] font-mono">(Plain text or raw email)</span>
                    </label>
                    <textarea
                      rows={5}
                      placeholder={`From: alert@external-security-check.invalid\nTo: finance-ops@company.local\nSubject: Urgent: Verify Account Security\n\nPlease verify your login immediately at https://login-verify-account-security.invalid`}
                      value={phishEmailText}
                      onChange={(e) => setPhishEmailText(e.target.value)}
                      className="w-full p-2.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] placeholder-[#6C776B] focus:outline-none focus:border-[#C4E36C] leading-relaxed resize-y"
                    />
                  </div>

                  {/* Suspicious URLs */}
                  <div>
                    <label className="block text-xs font-medium text-[#A0AA9F] font-sans mb-1">
                      Suspicious URLs <span className="text-[#6C776B] font-mono">(One per line)</span>
                    </label>
                    <textarea
                      rows={2}
                      placeholder="https://malicious-portal.example/login&#10;http://verify-credentials.org/session"
                      value={phishUrls}
                      onChange={(e) => setPhishUrls(e.target.value)}
                      className="w-full p-2.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] placeholder-[#6C776B] focus:outline-none focus:border-[#C4E36C] resize-y"
                    />
                  </div>

                  {/* Contextual Fields */}
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Target Recipient Mailbox
                      </label>
                      <input
                        type="text"
                        placeholder="victim@company.local"
                        value={phishRecipient}
                        onChange={(e) => setPhishRecipient(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Reported Sender Address
                      </label>
                      <input
                        type="text"
                        placeholder="spoofed@partner.invalid"
                        value={phishSender}
                        onChange={(e) => setPhishSender(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Reported Email Subject
                      </label>
                      <input
                        type="text"
                        placeholder="Urgent Security Alert"
                        value={phishSubject}
                        onChange={(e) => setPhishSubject(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* RANSOMWARE INTAKE */}
              {category === 'ransomware' && (
                <div className="space-y-4">
                  <div className="p-3 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#A0AA9F] flex items-start gap-2.5">
                    <ShieldAlert className="w-4 h-4 text-[#F06464] shrink-0 mt-0.5" />
                    <div>
                      <strong className="text-[#E9EFE3]">Ransomware Evidence & Static Triage:</strong> Upload suspected
                      malicious payloads or encrypted sample files. All files are isolated with <code className="text-[#C4E36C]">0o600</code> permissions,
                      hashed (SHA-256), and analyzed for Shannon entropy. <strong className="text-[#F06464]">Zero host execution guarantee:</strong> No samples are executed on the host. Dynamic detonation sandboxes are currently offline.
                    </div>
                  </div>

                  {/* Ransom Note Text */}
                  <div>
                    <label className="block text-xs font-medium text-[#A0AA9F] font-sans mb-1">
                      Ransom Note Text <span className="text-[#6C776B] font-mono">(Paste README / DECRYPT instructions)</span>
                    </label>
                    <textarea
                      rows={4}
                      placeholder={`All your files have been encrypted with military-grade encryption.\nTo recover your files, contact us via Tor at: medusa28347923847293847.onion\nSend 0.75 BTC to wallet: bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh`}
                      value={ransomNoteText}
                      onChange={(e) => setRansomNoteText(e.target.value)}
                      className="w-full p-2.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] placeholder-[#6C776B] focus:outline-none focus:border-[#C4E36C] leading-relaxed resize-y"
                    />
                  </div>

                  {/* Endpoint Context */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3">
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Affected Hostname
                      </label>
                      <input
                        type="text"
                        placeholder="workstation-fin-04"
                        value={affectedHost}
                        onChange={(e) => setAffectedHost(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Affected Username
                      </label>
                      <input
                        type="text"
                        placeholder="alice.finance"
                        value={affectedUser}
                        onChange={(e) => setAffectedUser(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Encrypted Extension
                      </label>
                      <input
                        type="text"
                        placeholder=".locked / .enc"
                        value={encryptedExtension}
                        onChange={(e) => setEncryptedExtension(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Suspicious Process
                      </label>
                      <input
                        type="text"
                        placeholder="enc_payload.exe"
                        value={suspiciousProcess}
                        onChange={(e) => setSuspiciousProcess(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* BRUTE FORCE INTAKE */}
              {category === 'brute_force' && (
                <div className="space-y-4">
                  <div className="p-3 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#A0AA9F] flex items-start gap-2.5">
                    <KeyRound className="w-4 h-4 text-[#E9A34A] shrink-0 mt-0.5" />
                    <div>
                      <strong className="text-[#E9EFE3]">Authentication Abuse Ingestion:</strong> Paste SSH, PAM,
                      syslog, or web auth logs. The parser detects source attacking IPs, targeted usernames, failure
                      counts, and flags successful logins following high-frequency failures as potential compromises.
                    </div>
                  </div>

                  {/* Auth logs text */}
                  <div>
                    <label className="block text-xs font-medium text-[#A0AA9F] font-sans mb-1">
                      Authentication Logs <span className="text-[#6C776B] font-mono">(sshd, pam, syslog, or CSV)</span>
                    </label>
                    <textarea
                      rows={5}
                      placeholder={`Nov 15 04:12:01 edge-gateway sshd[1420]: Failed password for root from 198.51.100.88 port 48292 ssh2\nNov 15 04:12:03 edge-gateway sshd[1422]: Failed password for admin from 198.51.100.88 port 48294 ssh2\nNov 15 04:12:05 edge-gateway sshd[1425]: Accepted password for admin from 198.51.100.88 port 48296 ssh2`}
                      value={authLogText}
                      onChange={(e) => setAuthLogText(e.target.value)}
                      className="w-full p-2.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] placeholder-[#6C776B] focus:outline-none focus:border-[#C4E36C] leading-relaxed resize-y"
                    />
                  </div>

                  {/* Brute Force Context */}
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Target Service
                      </label>
                      <select
                        value={targetService}
                        onChange={(e) => setTargetService(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      >
                        <option value="ssh">SSH (Port 22)</option>
                        <option value="rdp">RDP (Port 3389)</option>
                        <option value="web_auth">Web Application Login</option>
                        <option value="vpn">VPN / RADIUS</option>
                        <option value="kerberos">Active Directory / Kerberos</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Target Host or IP
                      </label>
                      <input
                        type="text"
                        placeholder="10.0.4.15"
                        value={targetIp}
                        onChange={(e) => setTargetIp(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Primary Targeted Account
                      </label>
                      <input
                        type="text"
                        placeholder="root / admin"
                        value={targetedAccount}
                        onChange={(e) => setTargetedAccount(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Observed Time Range
                      </label>
                      <input
                        type="text"
                        placeholder="Past 2 hours"
                        value={timeRange}
                        onChange={(e) => setTimeRange(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* PORT SCAN INTAKE */}
              {category === 'port_scan' && (
                <div className="space-y-4">
                  <div className="p-3 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#A0AA9F] flex items-start gap-2.5">
                    <Network className="w-4 h-4 text-[#8CB8D8] shrink-0 mt-0.5" />
                    <div>
                      <strong className="text-[#E9EFE3]">Passive Scan Telemetry Ingestion:</strong> Paste firewall
                      drops, IDS/IPS alerts, or upload <code className="text-[#C4E36C]">.pcap</code> header captures.
                      <strong className="text-[#E9A34A]"> Defensive boundary:</strong> SentinelAI will only analyze
                      observed ingress alerts. SentinelAI will NOT launch offensive active network scans against targets.
                    </div>
                  </div>

                  {/* Firewall / IDS logs */}
                  <div>
                    <label className="block text-xs font-medium text-[#A0AA9F] font-sans mb-1">
                      Firewall / IDS Alert Logs <span className="text-[#6C776B] font-mono">(iptables, Suricata, Zeek)</span>
                    </label>
                    <textarea
                      rows={5}
                      placeholder={`Nov 15 08:31:02 perimeter-fw kernel: [IPTABLES-DROP] IN=eth0 SRC=203.0.113.45 DST=10.0.0.15 PROTO=TCP SPT=54210 DPT=22 SYN\nNov 15 08:31:03 perimeter-fw kernel: [IPTABLES-DROP] IN=eth0 SRC=203.0.113.45 DST=10.0.0.15 PROTO=TCP SPT=54211 DPT=80 SYN\nNov 15 08:31:04 perimeter-fw kernel: [IPTABLES-DROP] IN=eth0 SRC=203.0.113.45 DST=10.0.0.15 PROTO=TCP SPT=54212 DPT=443 SYN`}
                      value={networkLogText}
                      onChange={(e) => setNetworkLogText(e.target.value)}
                      className="w-full p-2.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] placeholder-[#6C776B] focus:outline-none focus:border-[#C4E36C] leading-relaxed resize-y"
                    />
                  </div>

                  {/* Port Scan Manual Parameters */}
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Scanner Source IP
                      </label>
                      <input
                        type="text"
                        placeholder="203.0.113.45"
                        value={sourceIp}
                        onChange={(e) => setSourceIp(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Target Subnet / Host
                      </label>
                      <input
                        type="text"
                        placeholder="10.0.0.0/24"
                        value={targetSubnet}
                        onChange={(e) => setTargetSubnet(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Scanned Ports <span className="text-[#6C776B]">(comma-sep)</span>
                      </label>
                      <input
                        type="text"
                        placeholder="22, 80, 443, 3389, 8080"
                        value={scannedPorts}
                        onChange={(e) => setScannedPorts(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#A0AA9F] font-sans mb-1">
                        Protocol
                      </label>
                      <select
                        value={protocol}
                        onChange={(e) => setProtocol(e.target.value as any)}
                        className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
                      >
                        <option value="TCP">TCP</option>
                        <option value="UDP">UDP</option>
                      </select>
                    </div>
                  </div>
                </div>
              )}

              {/* UNIVERSAL FILE EVIDENCE ATTACHMENT */}
              <div className="pt-2 border-t border-[#394339]">
                <label className="block text-xs font-medium text-[#A0AA9F] font-sans mb-1.5">
                  Supporting Evidence File <span className="text-[#6C776B] font-mono">(Optional, max 10 MB)</span>
                </label>

                {selectedFile ? (
                  <div className="p-3 rounded-[3px] bg-[#111512] border border-[#C4E36C]/50 flex items-center justify-between">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <FileCode className="w-4 h-4 text-[#C4E36C] shrink-0" />
                      <div className="min-w-0">
                        <p className="text-xs font-mono font-semibold text-[#E9EFE3] truncate">
                          {selectedFile.name}
                        </p>
                        <p className="text-[10px] font-mono text-[#A0AA9F]">
                          {(selectedFile.size / 1024).toFixed(1)} KB — Stored securely with 0o600 permissions
                        </p>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={handleRemoveFile}
                      className="px-2 py-1 rounded-[2px] bg-[#263027] hover:bg-[#394339] text-[#A0AA9F] hover:text-[#E9EFE3] text-xs font-mono"
                    >
                      Remove
                    </button>
                  </div>
                ) : (
                  <div
                    onClick={() => fileInputRef.current?.click()}
                    className="p-4 rounded-[3px] border border-dashed border-[#394339] hover:border-[#C4E36C] bg-[#111512] hover:bg-[#151B16] transition-colors cursor-pointer text-center"
                  >
                    <Upload className="w-5 h-5 text-[#A0AA9F] mx-auto mb-1.5" />
                    <p className="text-xs font-sans text-[#E9EFE3]">
                      Click to upload forensic file or drag and drop
                    </p>
                    <p className="text-[10px] font-mono text-[#6C776B] mt-0.5">
                      Accepts .eml, .msg, .pcap, .log, .csv, ransom notes, or suspicious binaries
                    </p>
                    <input
                      ref={fileInputRef}
                      type="file"
                      onChange={handleFileChange}
                      className="hidden"
                    />
                  </div>
                )}
              </div>
            </div>
          )}

          {/* STEP 2: OBSERVABLE REVIEW & DISPATCH */}
          {step === 'preview' && parsingResult && (
            <div className="space-y-4">
              {/* Extraction Status Ribbon */}
              <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <CheckCircle className="w-5 h-5 text-[#68B99A] shrink-0" />
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-bold text-[#E9EFE3] font-sans">
                        Evidence Parsed Successfully
                      </span>
                      <span className="text-[10px] font-mono px-1.5 py-0.2 rounded-[2px] bg-[#263027] text-[#C4E36C] border border-[#394339]">
                        {parsingResult.parser_version}
                      </span>
                    </div>
                    <p className="text-[11px] font-mono text-[#A0AA9F]">
                      {parsingResult.summary}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded-[2px] bg-[#263027] text-[#E9EFE3] border border-[#394339]">
                    {getObservableCount(parsingResult.observables, category, parsingResult.counts)} Observables Extracted
                  </span>
                </div>
              </div>

              {/* Extracted Observables Grid */}
              <div className="rounded-[3px] bg-[#111512] border border-[#394339] p-4 space-y-3">
                <h4 className="text-xs font-semibold text-[#E9EFE3] uppercase font-mono tracking-wider flex items-center gap-1.5">
                  <Layers className="w-3.5 h-3.5 text-[#C4E36C]" />
                  Extracted Security Observables
                </h4>

                <div className="space-y-2.5">
                  {/* URLs (defanged) */}
                  {parsingResult.observables.urls.length > 0 && (
                    <div>
                      <span className="text-[10px] font-mono text-[#A0AA9F] uppercase block mb-1">
                        Defanged URLs ({parsingResult.observables.urls.length})
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        {parsingResult.observables.urls.map((u, i) => (
                          <span
                            key={i}
                            onClick={() => handleCopy(u)}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded-[2px] bg-[#263027] border border-[#394339] text-[#E9EFE3] font-mono text-xs cursor-pointer hover:border-[#C4E36C]"
                            title="Click to copy defanged URL"
                          >
                            <span className="truncate max-w-xs">{u}</span>
                            {copiedIndicator === u ? (
                              <Check className="w-3 h-3 text-[#68B99A]" />
                            ) : (
                              <Copy className="w-3 h-3 text-[#A0AA9F]" />
                            )}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Domains */}
                  {parsingResult.observables.domains.length > 0 && (
                    <div>
                      <span className="text-[10px] font-mono text-[#A0AA9F] uppercase block mb-1">
                        Domains ({parsingResult.observables.domains.length})
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        {parsingResult.observables.domains.map((d, i) => (
                          <span
                            key={i}
                            className="px-2 py-0.5 rounded-[2px] bg-[#191F1A] border border-[#394339] text-[#C4E36C] font-mono text-xs"
                          >
                            {d}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* IPv4 / IPv6 */}
                  {(parsingResult.observables.ipv4_addresses.length > 0 ||
                    parsingResult.observables.ipv6_addresses.length > 0) && (
                    <div>
                      <span className="text-[10px] font-mono text-[#A0AA9F] uppercase block mb-1">
                        IP Addresses (
                        {parsingResult.observables.ipv4_addresses.length +
                          parsingResult.observables.ipv6_addresses.length}
                        )
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        {[
                          ...parsingResult.observables.ipv4_addresses,
                          ...parsingResult.observables.ipv6_addresses,
                        ].map((ip, i) => (
                          <span
                            key={i}
                            className="px-2 py-0.5 rounded-[2px] bg-[#191F1A] border border-[#394339] text-[#8CB8D8] font-mono text-xs"
                          >
                            {ip}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* File Hashes */}
                  {parsingResult.observables.file_hashes.length > 0 && (
                    <div>
                      <span className="text-[10px] font-mono text-[#A0AA9F] uppercase block mb-1">
                        File Hashes / SHA-256 ({parsingResult.observables.file_hashes.length})
                      </span>
                      <div className="space-y-1">
                        {parsingResult.observables.file_hashes.map((h, i) => (
                          <div
                            key={i}
                            onClick={() => handleCopy(h)}
                            className="flex items-center justify-between p-1.5 rounded-[2px] bg-[#191F1A] border border-[#394339] font-mono text-xs text-[#E9EFE3] cursor-pointer hover:border-[#C4E36C]"
                          >
                            <span className="truncate">{h}</span>
                            {copiedIndicator === h ? (
                              <Check className="w-3 h-3 text-[#68B99A] shrink-0" />
                            ) : (
                              <Copy className="w-3 h-3 text-[#A0AA9F] shrink-0" />
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Attachments */}
                  {parsingResult.observables.attachments && parsingResult.observables.attachments.length > 0 && (
                    <div>
                      <span className="text-[10px] font-mono text-[#A0AA9F] uppercase block mb-1">
                        Email Attachments ({parsingResult.observables.attachments.length})
                      </span>
                      <div className="space-y-1">
                        {parsingResult.observables.attachments.map((att, i) => (
                          <div
                            key={i}
                            className="flex items-center justify-between p-1.5 rounded-[2px] bg-[#191F1A] border border-[#394339] font-mono text-xs text-[#E9EFE3]"
                          >
                            <span className="truncate">
                              {att.filename} ({(att.size_bytes / 1024).toFixed(1)} KB)
                            </span>
                            <span className="text-[10px] text-[#A0AA9F] truncate max-w-xs">{att.sha256}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Accounts / Users */}
                  {parsingResult.observables.targeted_accounts.length > 0 && (
                    <div>
                      <span className="text-[10px] font-mono text-[#A0AA9F] uppercase block mb-1">
                        Targeted User Accounts ({parsingResult.observables.targeted_accounts.length})
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        {parsingResult.observables.targeted_accounts.map((acc, i) => (
                          <span
                            key={i}
                            className="px-2 py-0.5 rounded-[2px] bg-[#191F1A] border border-[#394339] text-[#F06464] font-mono text-xs font-semibold"
                          >
                            {acc}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Scanned Ports */}
                  {parsingResult.observables.targeted_ports.length > 0 && (
                    <div>
                      <span className="text-[10px] font-mono text-[#A0AA9F] uppercase block mb-1">
                        Scanned Ports ({parsingResult.observables.targeted_ports.length})
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        {parsingResult.observables.targeted_ports.map((p, i) => (
                          <span
                            key={i}
                            className="px-2 py-0.5 rounded-[2px] bg-[#191F1A] border border-[#394339] text-[#E9A34A] font-mono text-xs"
                          >
                            Port {p}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Crypto / Tor Onion */}
                  {(parsingResult.observables.crypto_addresses.length > 0 ||
                    parsingResult.observables.onion_addresses.length > 0) && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {parsingResult.observables.crypto_addresses.length > 0 && (
                        <div>
                          <span className="text-[10px] font-mono text-[#A0AA9F] uppercase block mb-1">
                            Extortion Wallets ({parsingResult.observables.crypto_addresses.length})
                          </span>
                          {parsingResult.observables.crypto_addresses.map((w, i) => (
                            <div
                              key={i}
                              className="p-1 rounded-[2px] bg-[#191F1A] border border-[#394339] font-mono text-xs text-[#E9A34A] truncate"
                            >
                              {w}
                            </div>
                          ))}
                        </div>
                      )}
                      {parsingResult.observables.onion_addresses.length > 0 && (
                        <div>
                          <span className="text-[10px] font-mono text-[#A0AA9F] uppercase block mb-1">
                            Tor Payment Portals ({parsingResult.observables.onion_addresses.length})
                          </span>
                          {parsingResult.observables.onion_addresses.map((on, i) => (
                            <div
                              key={i}
                              className="p-1 rounded-[2px] bg-[#191F1A] border border-[#394339] font-mono text-xs text-[#F06464] truncate"
                            >
                              {on}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>

              {/* Static Analysis Results (if file uploaded) */}
              {parsingResult.static_analysis && (
                <div className="rounded-[3px] bg-[#111512] border border-[#394339] p-4 space-y-2.5">
                  <h4 className="text-xs font-semibold text-[#E9EFE3] uppercase font-mono tracking-wider flex items-center gap-1.5">
                    <Cpu className="w-3.5 h-3.5 text-[#8CB8D8]" />
                    Safe Static File Analysis
                  </h4>

                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-xs font-mono">
                    <div className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339]">
                      <span className="text-[10px] text-[#A0AA9F] block">Detected Type</span>
                      <span className="text-[#E9EFE3] font-bold">
                        {parsingResult.static_analysis.file_type}
                      </span>
                    </div>
                    <div className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339]">
                      <span className="text-[10px] text-[#A0AA9F] block">Shannon Entropy</span>
                      <span
                        className={`font-bold ${
                          parsingResult.static_analysis.is_packed_or_encrypted
                            ? 'text-[#F06464]'
                            : 'text-[#68B99A]'
                        }`}
                      >
                        {parsingResult.static_analysis.entropy.toFixed(2)} / 8.00{' '}
                        {parsingResult.static_analysis.is_packed_or_encrypted && '(Packed/Encrypted)'}
                      </span>
                    </div>
                    <div className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339]">
                      <span className="text-[10px] text-[#A0AA9F] block">Executable Bits</span>
                      <span className="text-[#E9EFE3] font-bold">
                        {parsingResult.static_analysis.is_executable ? 'YES (Binary)' : 'No (Data/Text)'}
                      </span>
                    </div>
                  </div>

                  <p className="text-[10px] font-mono text-[#E9A34A] flex items-center gap-1">
                    <AlertCircle className="w-3 h-3 shrink-0" />
                    {parsingResult.static_analysis.limitation_notice}
                  </p>
                </div>
              )}

              {/* Guidance & Suggestions */}
              {parsingResult.guidance.length > 0 && (
                <div className="p-3 rounded-[3px] bg-[#263027] border border-[#394339] space-y-1">
                  <span className="text-[10px] font-mono text-[#C4E36C] uppercase font-bold block">
                    Forensic Guidance & Investigation Recommendations
                  </span>
                  <ul className="text-xs text-[#E9EFE3] font-sans space-y-0.5 list-disc list-inside">
                    {parsingResult.guidance.map((g, i) => (
                      <li key={i}>{g}</li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Dispatch Controls: Custom ID and Test Flag */}
              <div className="pt-2 border-t border-[#394339] space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-[#A0AA9F] font-sans mb-1">
                      Custom Investigation Identifier <span className="text-[#6C776B] font-mono">(Optional)</span>
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. inv-20261115-phish-01"
                      value={customId}
                      onChange={(e) => setCustomId(e.target.value)}
                      className="w-full px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] placeholder-[#6C776B] focus:outline-none focus:border-[#C4E36C]"
                    />
                  </div>

                  <div className="flex items-center gap-2 pt-5">
                    <label className="flex items-center gap-2 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={isTest}
                        onChange={(e) => setIsTest(e.target.checked)}
                        className="rounded-[2px] bg-[#111512] border-[#394339] text-[#C4E36C] focus:ring-0 w-4 h-4 cursor-pointer"
                      />
                      <span className="text-xs font-mono text-[#E9EFE3]">
                        Mark as Test / Simulation Data (<code className="text-[#C4E36C]">is_test = true</code>)
                      </span>
                    </label>
                  </div>
                </div>

                <p className="text-[10px] font-mono text-[#6C776B]">
                  Test investigations are quarantined from operational SOC queues and do not contaminate production metrics.
                </p>
              </div>
            </div>
          )}
        </div>

        {/* Modal Action Footer */}
        <div className="px-5 py-3 border-t border-[#394339] bg-[#111512] flex items-center justify-between shrink-0">
          {step === 'input' ? (
            <>
              <button
                type="button"
                onClick={onClose}
                className="px-3.5 py-1.5 rounded-[3px] bg-[#263027] border border-[#394339] text-xs text-[#E9EFE3] hover:bg-[#222B23] transition-colors"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleAnalyze}
                disabled={isAnalyzing}
                className="px-4 py-1.5 rounded-[3px] bg-[#C4E36C] hover:bg-[#D4EE85] text-[#111512] font-semibold text-xs flex items-center gap-1.5 transition-colors disabled:opacity-50"
              >
                {isAnalyzing ? (
                  <>
                    <div className="w-3 h-3 border-2 border-[#111512] border-t-transparent rounded-full animate-spin" />
                    <span>Extracting Observables...</span>
                  </>
                ) : (
                  <>
                    <span>Analyze & Review Observables</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </>
                )}
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={() => setStep('input')}
                disabled={isDispatching}
                className="px-3 py-1.5 rounded-[3px] bg-[#263027] border border-[#394339] text-xs text-[#E9EFE3] hover:bg-[#222B23] flex items-center gap-1 transition-colors"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Modify Evidence</span>
              </button>
              <button
                type="button"
                onClick={handleDispatch}
                disabled={isDispatching}
                className="px-4 py-1.5 rounded-[3px] bg-[#C4E36C] hover:bg-[#D4EE85] text-[#111512] font-semibold text-xs flex items-center gap-1.5 transition-colors disabled:opacity-50"
              >
                <Play className="w-3 h-3 fill-current" />
                <span>{isDispatching ? 'Dispatching to Pipeline...' : 'Dispatch Investigation'}</span>
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
};

export default TriggerModal;
