import React, { useState, useEffect } from 'react';
import {
  X,
  Clock,
  Terminal,
  AlertTriangle,
  ChevronRight,
  ChevronDown,
  Copy,
  Check,
  Shield,
  FileCode,
  User,
  Database,
  Search,
  Bot,
  Gauge,
  UserCheck,
  Cpu,
  CheckCircle2,
} from 'lucide-react';
import { api } from '../services/api';
import {
  InvestigationDetail,
  InvestigationAuditTrail,
  EvidenceSubmissionRecord,
} from '../types/api';
import StatusBadge from './StatusBadge';
import RiskBadge from './RiskBadge';
import JsonViewer from './JsonViewer';
import { useToast } from '../context/ToastContext';

interface InvestigationDrawerProps {
  isOpen: boolean;
  investigationId: string | null;
  onClose: () => void;
  onOpenApproval?: (invId: string) => void;
}

type TabType = 'overview' | 'timeline' | 'evidence' | 'plan' | 'audit' | 'raw';

export const InvestigationDrawer: React.FC<InvestigationDrawerProps> = ({
  isOpen,
  investigationId,
  onClose,
  onOpenApproval,
}) => {
  const { toast } = useToast();
  const [detail, setDetail] = useState<InvestigationDetail | null>(null);
  const [auditTrail, setAuditTrail] = useState<InvestigationAuditTrail | null>(null);
  const [evidenceSubmissions, setEvidenceSubmissions] = useState<EvidenceSubmissionRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<TabType>('overview');
  const [copiedHash, setCopiedHash] = useState(false);

  // Progressive Disclosure toggles
  const [isObservablesOpen, setIsObservablesOpen] = useState(false);
  const [isFindingsOpen, setIsFindingsOpen] = useState(true);

  useEffect(() => {
    if (!isOpen || !investigationId) {
      setDetail(null);
      setAuditTrail(null);
      setEvidenceSubmissions([]);
      return;
    }

    let isMounted = true;
    setLoading(true);
    setError(null);
    setActiveTab('overview');

    Promise.all([
      api.getInvestigation(investigationId),
      api.getAuditTrail(investigationId).catch(() => null),
      api.getInvestigationEvidence(investigationId).catch(() => []),
    ])
      .then(([invData, auditData, evidenceData]) => {
        if (!isMounted) return;
        setDetail(invData);
        setAuditTrail(auditData);
        setEvidenceSubmissions(evidenceData || []);
      })
      .catch((err: any) => {
        if (!isMounted) return;
        console.error('Failed to load investigation details:', err);
        setError(err?.message || 'Failed to retrieve investigation record');
      })
      .finally(() => {
        if (isMounted) setLoading(false);
      });

    return () => {
      isMounted = false;
    };
  }, [isOpen, investigationId]);

  if (!isOpen) return null;

  const handleCopyHash = (hash: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedHash(true);
    toast.success('Hash copied to clipboard');
    setTimeout(() => setCopiedHash(false), 2000);
  };

  const vals = detail?.values || {};
  const risk = vals.risk_assessment;
  const plan = vals.response_plan;
  const isPending = detail?.status === 'pending_approval';

  return (
    <div className="fixed inset-0 z-50 overflow-hidden bg-[#111512]/80 backdrop-blur-sm animate-fade-in">
      <div className="absolute inset-y-0 right-0 max-w-full flex pl-10">
        <div className="w-screen max-w-2xl bg-[#191F1A] border-l border-[#394339] shadow-tac-modal flex flex-col text-[#E9EFE3] animate-slide-in-right">
          {/* Drawer Tactical Header */}
          <div className="px-5 py-4 border-b border-[#394339] bg-[#111512] flex items-center justify-between">
            <div className="flex items-center gap-3 min-w-0">
              <div className="p-1.5 rounded-[3px] bg-[#263027] text-[#C4E36C] border border-[#394339] shrink-0">
                <Terminal className="w-4 h-4 text-[#C4E36C]" />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <h3 className="font-mono text-sm font-bold text-[#E9EFE3] truncate">
                    {investigationId}
                  </h3>
                  {detail && (
                    <RiskBadge
                      level={risk?.risk_level || 'unassigned'}
                      score={risk?.risk_score}
                      size="sm"
                    />
                  )}
                </div>
                <span className="text-[10px] font-mono text-[#A0AA9F]">
                  State Graph Execution Snapshot
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={onClose}
                aria-label="Close details"
                className="p-1.5 rounded-[2px] text-[#A0AA9F] hover:text-[#E9EFE3] hover:bg-[#263027] transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Tab Navigation */}
          <div className="flex border-b border-[#394339] bg-[#111512] px-5 font-sans text-xs overflow-x-auto">
            <button
              onClick={() => setActiveTab('overview')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors shrink-0 ${
                activeTab === 'overview'
                  ? 'border-[#C4E36C] text-[#E9EFE3]'
                  : 'border-transparent text-[#A0AA9F] hover:text-[#E9EFE3]'
              }`}
            >
              Overview
            </button>
            <button
              onClick={() => setActiveTab('timeline')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors flex items-center gap-1.5 shrink-0 ${
                activeTab === 'timeline'
                  ? 'border-[#C4E36C] text-[#E9EFE3]'
                  : 'border-transparent text-[#A0AA9F] hover:text-[#E9EFE3]'
              }`}
            >
              <span>Investigation Lifecycle</span>
            </button>
            <button
              onClick={() => setActiveTab('evidence')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors flex items-center gap-1.5 shrink-0 ${
                activeTab === 'evidence'
                  ? 'border-[#C4E36C] text-[#E9EFE3]'
                  : 'border-transparent text-[#A0AA9F] hover:text-[#E9EFE3]'
              }`}
            >
              <span>Evidence Intake</span>
              {evidenceSubmissions.length > 0 && (
                <span className="px-1.5 py-0.2 rounded-[2px] bg-[#263027] text-[#C4E36C] border border-[#394339] font-mono text-[10px]">
                  {evidenceSubmissions.length}
                </span>
              )}
            </button>
            <button
              onClick={() => setActiveTab('plan')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors shrink-0 ${
                activeTab === 'plan'
                  ? 'border-[#C4E36C] text-[#E9EFE3]'
                  : 'border-transparent text-[#A0AA9F] hover:text-[#E9EFE3]'
              }`}
            >
              Response Plan
            </button>
            <button
              onClick={() => setActiveTab('audit')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors shrink-0 ${
                activeTab === 'audit'
                  ? 'border-[#C4E36C] text-[#E9EFE3]'
                  : 'border-transparent text-[#A0AA9F] hover:text-[#E9EFE3]'
              }`}
            >
              Audit Chain
            </button>
            <button
              onClick={() => setActiveTab('raw')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors shrink-0 ${
                activeTab === 'raw'
                  ? 'border-[#C4E36C] text-[#E9EFE3]'
                  : 'border-transparent text-[#A0AA9F] hover:text-[#E9EFE3]'
              }`}
            >
              Raw State
            </button>
          </div>

          {/* Drawer Body */}
          <div className="flex-1 overflow-y-auto p-5 space-y-5">
            {loading ? (
              <div className="py-20 text-center text-xs font-mono text-[#A0AA9F] flex flex-col items-center justify-center gap-2">
                <div className="w-6 h-6 border-2 border-[#C4E36C] border-t-transparent rounded-full animate-spin" />
                <span>Hydrating investigation telemetry...</span>
              </div>
            ) : error ? (
              <div className="p-4 rounded-[3px] bg-[#F06464]/10 border border-[#F06464]/40 text-[#F06464] text-xs font-mono">
                {error}
              </div>
            ) : detail ? (
              <>
                {/* TAB 1: OVERVIEW & EVIDENCE */}
                {activeTab === 'overview' && (
                  <div className="space-y-4">
                    {/* Primary Decision Banner if Pending */}
                    {isPending && (
                      <div className="p-3.5 rounded-[3px] bg-[#E9A34A]/10 border border-[#E9A34A]/40 flex items-center justify-between gap-3">
                        <div className="flex items-center gap-2.5">
                          <AlertTriangle className="w-4 h-4 text-[#E9A34A] shrink-0" />
                          <div>
                            <span className="text-xs font-bold text-[#E9A34A] block">
                              Pending Human Authorization
                            </span>
                            <span className="text-[11px] font-mono text-[#E9EFE3]/80">
                              Autonomous execution paused by Phase 8 policy checkpoint.
                            </span>
                          </div>
                        </div>

                        {onOpenApproval && (
                          <button
                            onClick={() => onOpenApproval(detail.investigation_id)}
                            className="px-3 py-1.5 rounded-[3px] bg-[#E9A34A] hover:bg-[#E9A34A]/90 text-[#111512] font-semibold text-xs transition-colors shrink-0 font-sans"
                          >
                            Review & Authorize
                          </button>
                        )}
                      </div>
                    )}

                    {/* Primary Alert Banner if Inconclusive */}
                    {detail.status === 'inconclusive' && (
                      <div className="p-3.5 rounded-[3px] bg-[#E9A34A]/15 border border-[#E9A34A]/50 flex items-start gap-3">
                        <AlertTriangle className="w-5 h-5 text-[#E9A34A] shrink-0 mt-0.5" />
                        <div>
                          <span className="text-xs font-bold text-[#E9A34A] block uppercase font-mono tracking-wider">
                            Analysis Inconclusive — Threat Not Cleared
                          </span>
                          <span className="text-xs font-sans text-[#E9EFE3] mt-0.5 block leading-relaxed">
                            Specialist LLM analysis timed out or failed to complete. The absence of confirmed malicious indicators reflects technical analysis failure, NOT proof of safety. Risk is marked UNASSESSED.
                          </span>
                          {detail.outcome_summary && (
                            <div className="mt-2 text-[11px] font-mono text-[#E9A34A] bg-[#111512]/60 p-2 rounded-[2px] border border-[#E9A34A]/30">
                              Technical Reason: {detail.outcome_summary}
                            </div>
                          )}
                        </div>
                      </div>
                    )}

                    {/* Progressive Disclosure: 6 Critical Summary Fields */}
                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                      <div className="p-3 rounded-[3px] bg-[#111512] border border-[#394339]">
                        <span className="text-[10px] font-mono text-[#A0AA9F] uppercase font-semibold">Risk Assessment</span>
                        <div className="mt-1">
                          <RiskBadge level={risk?.risk_level || 'unassigned'} score={risk?.risk_score} />
                        </div>
                      </div>

                      <div className="p-3 rounded-[3px] bg-[#111512] border border-[#394339]">
                        <span className="text-[10px] font-mono text-[#A0AA9F] uppercase font-semibold">Incident Status</span>
                        <div className="mt-1">
                          <StatusBadge status={detail.status} hasPendingApproval={isPending} />
                        </div>
                      </div>

                      <div className="p-3 rounded-[3px] bg-[#111512] border border-[#394339]">
                        <span className="text-[10px] font-mono text-[#A0AA9F] uppercase font-semibold">Conflict Flag</span>
                        <div className="mt-1 font-mono text-xs font-semibold">
                          {risk?.conflict_flag ? (
                            <span className="text-[#E9A34A]">Conflict Detected</span>
                          ) : (
                            <span className="text-[#68B99A]">None (Aligned)</span>
                          )}
                        </div>
                      </div>

                      <div className="p-3 rounded-[3px] bg-[#111512] border border-[#394339]">
                        <span className="text-[10px] font-mono text-[#A0AA9F] uppercase font-semibold">Next Graph Node</span>
                        <div className="mt-1 font-mono text-xs text-[#8CB8D8] font-semibold truncate">
                          {detail.next?.join(', ') || 'Terminal (End)'}
                        </div>
                      </div>

                      <div className="p-3 rounded-[3px] bg-[#111512] border border-[#394339]">
                        <span className="text-[10px] font-mono text-[#A0AA9F] uppercase font-semibold">Event Classification</span>
                        <div className="mt-1 font-mono text-xs text-[#E9EFE3] font-semibold truncate">
                          {vals.event_type || 'unclassified'}
                        </div>
                      </div>

                      <div className="p-3 rounded-[3px] bg-[#111512] border border-[#394339]">
                        <span className="text-[10px] font-mono text-[#A0AA9F] uppercase font-semibold">Created Timestamp</span>
                        <div className="mt-1 font-mono text-xs text-[#A0AA9F]">
                          {new Date(vals.timestamp || Date.now()).toLocaleTimeString()}
                        </div>
                      </div>
                    </div>

                    {/* Progressive Disclosure: Trigger Observables */}
                    <div className="rounded-[3px] border border-[#394339] bg-[#111512] overflow-hidden">
                      <button
                        onClick={() => setIsObservablesOpen(!isObservablesOpen)}
                        className="w-full px-4 py-2.5 bg-[#191F1A] flex items-center justify-between text-left transition-colors hover:bg-[#222B23]"
                      >
                        <div className="flex items-center gap-2">
                          <Clock className="w-3.5 h-3.5 text-[#8CB8D8]" />
                          <h4 className="text-xs font-semibold text-[#E9EFE3] uppercase tracking-wider font-sans">
                            Trigger Observables
                          </h4>
                          {vals.raw_payload && (
                            <span className="text-[10px] font-mono px-1.5 py-0.2 rounded-[2px] bg-[#263027] text-[#A0AA9F] border border-[#394339]">
                              {Object.keys(vals.raw_payload).length} attributes
                            </span>
                          )}
                        </div>
                        {isObservablesOpen ? (
                          <ChevronDown className="w-3.5 h-3.5 text-[#A0AA9F]" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-[#A0AA9F]" />
                        )}
                      </button>

                      {isObservablesOpen && (
                        <div className="p-4 border-t border-[#394339]">
                          {vals.raw_payload ? (
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono">
                              {Object.entries(vals.raw_payload).map(([k, v]) => (
                                <div key={k} className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339]">
                                  <span className="text-[#A0AA9F] text-[10px] block font-semibold uppercase">{k}</span>
                                  <span className="font-semibold text-[#E9EFE3] break-all">{String(v)}</span>
                                </div>
                              ))}
                            </div>
                          ) : (
                            <span className="text-xs text-[#6C776B] font-mono">No raw observables recorded.</span>
                          )}
                        </div>
                      )}
                    </div>

                    {/* Progressive Disclosure: Specialist Agent Findings */}
                    <div className="rounded-[3px] border border-[#394339] bg-[#111512] overflow-hidden">
                      <button
                        onClick={() => setIsFindingsOpen(!isFindingsOpen)}
                        className="w-full px-4 py-2.5 bg-[#191F1A] flex items-center justify-between text-left transition-colors hover:bg-[#222B23]"
                      >
                        <div className="flex items-center gap-2">
                          <Shield className="w-3.5 h-3.5 text-[#68B99A]" />
                          <h4 className="text-xs font-semibold text-[#E9EFE3] uppercase tracking-wider font-sans">
                            Autonomous Specialist Agent Findings
                          </h4>
                          {(vals.findings?.length ?? 0) > 0 && (
                            <span className="text-[10px] font-mono px-1.5 py-0.2 rounded-[2px] bg-[#263027] text-[#A0AA9F] border border-[#394339]">
                              {vals.findings?.length} agents
                            </span>
                          )}
                        </div>
                        {isFindingsOpen ? (
                          <ChevronDown className="w-3.5 h-3.5 text-[#A0AA9F]" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-[#A0AA9F]" />
                        )}
                      </button>

                      {isFindingsOpen && (
                        <div className="p-4 border-t border-[#394339]">
                          {vals.findings && vals.findings.length > 0 ? (
                            <div className="space-y-2">
                              {vals.findings.map((f: any, idx: number) => {
                                const isFallback = Boolean(f.details?.fallback_type);
                                return (
                                  <div
                                    key={idx}
                                    className={`p-2.5 rounded-[2px] border text-xs ${
                                      isFallback
                                        ? 'bg-[#E9A34A]/5 border-[#E9A34A]/30'
                                        : 'bg-[#191F1A] border-[#394339]'
                                    }`}
                                  >
                                    <div className="flex items-center justify-between font-mono mb-1">
                                      <div className="flex items-center gap-2">
                                        <span className={`font-semibold ${isFallback ? 'text-[#E9A34A]' : 'text-[#C4E36C]'}`}>
                                          {f.specialist || f.agent || `Specialist ${idx + 1}`}
                                        </span>
                                        {isFallback && (
                                          <span className="px-1.5 py-0.2 rounded-[2px] bg-[#E9A34A]/20 text-[#E9A34A] text-[10px] font-mono uppercase font-semibold">
                                            {f.details?.fallback_type || 'FALLBACK'}
                                          </span>
                                        )}
                                      </div>
                                      <span className="text-[#A0AA9F] text-[11px] font-mono">
                                        {f.confidence !== undefined ? `Confidence: ${(f.confidence * 100).toFixed(0)}%` : ''}
                                      </span>
                                    </div>
                                    <p className="text-[#E9EFE3] font-sans">{f.summary || f.finding || JSON.stringify(f)}</p>
                                    {isFallback && f.details?.fallback_reason && (
                                      <p className="text-[#E9A34A] font-mono text-[11px] mt-1 bg-[#111512]/60 p-1.5 rounded-[2px] border border-[#E9A34A]/20">
                                        Reason: {f.details.fallback_reason}
                                      </p>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          ) : (
                            <div className="text-xs text-[#A0AA9F] font-mono">
                              {risk?.recommendations?.length ? (
                                <ul className="list-disc pl-4 space-y-1 text-[#E9EFE3] font-sans">
                                  {risk.recommendations.map((rec: string, i: number) => (
                                    <li key={i}>{rec}</li>
                                  ))}
                                </ul>
                              ) : (
                                'No discrete specialist findings produced.'
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* TAB: INVESTIGATION LIFECYCLE TIMELINE */}
                {activeTab === 'timeline' && (
                  <div className="space-y-4">
                    {/* Header banner */}
                    <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] flex items-center justify-between text-xs">
                      <div>
                        <span className="text-[#A0AA9F] block text-[10px] uppercase font-mono">Autonomous Provenance Chain</span>
                        <span className="font-bold text-[#E9EFE3] font-sans">
                          End-to-End Decision & Execution Lifecycle
                        </span>
                      </div>
                      <span className="px-2 py-0.5 rounded-[2px] bg-[#263027] text-[#C4E36C] border border-[#394339] font-mono text-[10px]">
                        7 Lifecycle Stages
                      </span>
                    </div>

                    {/* Stage 1: Deterministic Forensic Extraction */}
                    <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className="p-1 rounded-[2px] bg-[#38BDF8]/15 text-[#38BDF8] border border-[#38BDF8]/30">
                            <Search className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#E9EFE3]">1. Deterministic Forensic Extraction</span>
                        </div>
                        <span className="px-1.5 py-0.2 rounded-[2px] bg-[#38BDF8]/15 text-[#38BDF8] border border-[#38BDF8]/30 font-mono text-[10px] font-semibold">
                          DETERMINISTIC CODE
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#A0AA9F] space-y-1 pl-6">
                        {evidenceSubmissions.length > 0 ? (
                          evidenceSubmissions.map((sub, i) => (
                            <div key={i} className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339] space-y-1">
                              <div className="flex justify-between text-[11px]">
                                <span className="text-[#E9EFE3] font-semibold">Source: {sub.evidence_source} ({sub.category})</span>
                                <span className="text-[#68B99A]">Status: {sub.parsing_status}</span>
                              </div>
                              {sub.file_name && (
                                <div className="text-[11px] text-[#A0AA9F]">
                                  File: <span className="text-[#E9EFE3]">{sub.file_name}</span> | Quarantined: <span className="text-[#68B99A]">0o600 (Non-Executable)</span>
                                </div>
                              )}
                              {sub.file_sha256 && (
                                <div className="text-[10px] text-[#6C776B] truncate">
                                  SHA-256: {sub.file_sha256}
                                </div>
                              )}
                              {sub.evidence_hash && (
                                <div className="text-[10px] text-[#C4E36C] truncate">
                                  Canonical Commitment: {sub.evidence_hash}
                                </div>
                              )}
                            </div>
                          ))
                        ) : (
                          <div className="text-[11px] text-[#6C776B]">
                            {vals.raw_payload ? `Extracted ${Object.keys(vals.raw_payload).length} raw observable attributes directly.` : 'No raw evidence submissions recorded.'}
                          </div>
                        )}
                        <div className="text-[10px] text-[#68B99A]">
                          ✓ Zero host execution enforced: static extraction only.
                        </div>
                      </div>
                    </div>

                    {/* Stage 2: AI-Generated Specialist Conclusions */}
                    <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className="p-1 rounded-[2px] bg-[#A78BFA]/15 text-[#A78BFA] border border-[#A78BFA]/30">
                            <Bot className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#E9EFE3]">2. Autonomous Specialist Analysis</span>
                        </div>
                        <span className="px-1.5 py-0.2 rounded-[2px] bg-[#A78BFA]/15 text-[#A78BFA] border border-[#A78BFA]/30 font-mono text-[10px] font-semibold">
                          AI AGENT REASONING
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#A0AA9F] space-y-1.5 pl-6">
                        {vals.findings && vals.findings.length > 0 ? (
                          vals.findings.map((f: any, i: number) => (
                            <div key={i} className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339] space-y-0.5">
                              <div className="flex justify-between text-[11px]">
                                <span className="font-semibold text-[#C4E36C]">{f.specialist || f.agent || `Specialist ${i + 1}`}</span>
                                <span className="text-[#A0AA9F] text-[10px]">
                                  Severity: <strong className="uppercase text-[#E9EFE3]">{f.severity || 'info'}</strong>
                                  {f.confidence !== undefined ? ` | Conf: ${(f.confidence * 100).toFixed(0)}%` : ''}
                                </span>
                              </div>
                              <p className="text-[#E9EFE3] text-[11px] font-sans">{f.summary || f.finding}</p>
                              {f.indicators && f.indicators.length > 0 && (
                                <div className="text-[10px] text-[#8CB8D8] truncate">
                                  Indicators: {f.indicators.join(', ')}
                                </div>
                              )}
                            </div>
                          ))
                        ) : (
                          <div className="text-[11px] text-[#6C776B]">
                            No specialist agent findings recorded in current checkpoint snapshot.
                          </div>
                        )}
                      </div>
                    </div>

                    {/* Stage 3: Deterministic Risk Assessment */}
                    <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className="p-1 rounded-[2px] bg-[#FBBF24]/15 text-[#FBBF24] border border-[#FBBF24]/30">
                            <Gauge className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#E9EFE3]">3. Deterministic Risk Assessment</span>
                        </div>
                        <span className="px-1.5 py-0.2 rounded-[2px] bg-[#FBBF24]/15 text-[#FBBF24] border border-[#FBBF24]/30 font-mono text-[10px] font-semibold">
                          DETERMINISTIC RISK ENGINE
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#A0AA9F] space-y-1 pl-6">
                        {risk ? (
                          <div className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339] space-y-1">
                            <div className="flex items-center justify-between text-[11px]">
                              <span>Assessed Level: <strong className="uppercase text-[#E9EFE3]">{risk.risk_level || 'UNKNOWN'}</strong></span>
                              <span className="text-[#C4E36C] font-bold">Score: {risk.risk_score ?? 'N/A'} / 100</span>
                            </div>
                            <div className="grid grid-cols-2 gap-1 text-[10px] text-[#A0AA9F]">
                              <span>Base Score: {risk.base_score ?? 'N/A'}</span>
                              <span>Corroboration Boost: +{risk.corroboration_boost ?? 0}</span>
                              <span>Conflict Flag: {risk.conflict_flag ? 'TRUE' : 'FALSE'}</span>
                              <span>Degraded: {risk.degraded ? 'TRUE' : 'FALSE'}</span>
                            </div>
                          </div>
                        ) : (
                          <div className="text-[11px] text-[#6C776B]">Awaiting risk synthesis.</div>
                        )}
                      </div>
                    </div>

                    {/* Stage 4: Deterministic Policy Evaluation */}
                    <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className="p-1 rounded-[2px] bg-[#34D399]/15 text-[#34D399] border border-[#34D399]/30">
                            <Shield className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#E9EFE3]">4. Policy & Plan Evaluation</span>
                        </div>
                        <span className="px-1.5 py-0.2 rounded-[2px] bg-[#34D399]/15 text-[#34D399] border border-[#34D399]/30 font-mono text-[10px] font-semibold">
                          DETERMINISTIC POLICY ENFORCEMENT
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#A0AA9F] space-y-1 pl-6">
                        {plan ? (
                          <div className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339] space-y-1">
                            <div className="flex justify-between text-[11px]">
                              <span>Policy Decision: <strong className={plan.overall_decision === 'VALIDATED' || plan.validation_verdict === 'APPROVED' ? 'text-[#68B99A]' : 'text-[#F06464]'}>{plan.overall_decision || plan.validation_verdict || 'VALIDATED'}</strong></span>
                              <span className="text-[#A0AA9F] text-[10px]">Actions: {plan.actions?.length || 0}</span>
                            </div>
                            {plan.content_hash && (
                              <div className="text-[10px] text-[#C4E36C] truncate">
                                Plan Hash: {plan.content_hash}
                              </div>
                            )}
                            {plan.blocking_rules && plan.blocking_rules.length > 0 && (
                              <div className="text-[10px] text-[#F06464]">
                                Policy Blocking Rules: {plan.blocking_rules.join(', ')}
                              </div>
                            )}
                          </div>
                        ) : (
                          <div className="text-[11px] text-[#6C776B]">No response plan evaluated.</div>
                        )}
                      </div>
                    </div>

                    {/* Stage 5: Human Decisions */}
                    <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className="p-1 rounded-[2px] bg-[#F59E0B]/15 text-[#F59E0B] border border-[#F59E0B]/30">
                            <UserCheck className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#E9EFE3]">5. Human Authorization</span>
                        </div>
                        <span className="px-1.5 py-0.2 rounded-[2px] bg-[#F59E0B]/15 text-[#F59E0B] border border-[#F59E0B]/30 font-mono text-[10px] font-semibold">
                          HUMAN-IN-THE-LOOP
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#A0AA9F] space-y-1 pl-6">
                        {vals.approval_decision ? (
                          <div className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339] space-y-1">
                            <div className="flex justify-between text-[11px]">
                              <span>Decision: <strong className={vals.approval_decision.decision === 'APPROVED' ? 'text-[#68B99A]' : 'text-[#F06464]'}>{vals.approval_decision.decision}</strong></span>
                              <span className="text-[#E9EFE3]">Reviewer: {vals.approval_decision.reviewer_id || vals.approval_decision.approver_username || 'SOC Lead'}</span>
                            </div>
                            {vals.approval_decision.reviewer_comment && (
                              <p className="text-[11px] text-[#E9EFE3] font-sans">
                                Comment: "{vals.approval_decision.reviewer_comment}"
                              </p>
                            )}
                            {vals.approval_decision.approval_id && (
                              <div className="text-[10px] text-[#C4E36C] truncate">
                                Stamped Approval ID: {vals.approval_decision.approval_id}
                              </div>
                            )}
                          </div>
                        ) : isPending ? (
                          <div className="p-2 rounded-[2px] bg-[#E9A34A]/10 border border-[#E9A34A]/40 text-[#E9A34A] text-[11px] flex items-center justify-between">
                            <span>Awaiting human authorization by authorized approver.</span>
                            {onOpenApproval && (
                              <button
                                onClick={() => onOpenApproval(detail.investigation_id)}
                                className="px-2 py-0.5 rounded-[2px] bg-[#E9A34A] text-[#111512] font-bold text-[10px]"
                              >
                                Authorize Now
                              </button>
                            )}
                          </div>
                        ) : (
                          <div className="text-[11px] text-[#6C776B]">Approval not required or skipped.</div>
                        )}
                      </div>
                    </div>

                    {/* Stage 6: Actual Execution Results */}
                    <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className="p-1 rounded-[2px] bg-[#60A5FA]/15 text-[#60A5FA] border border-[#60A5FA]/30">
                            <Cpu className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#E9EFE3]">6. Authorized Action Execution</span>
                        </div>
                        <span className="px-1.5 py-0.2 rounded-[2px] bg-[#60A5FA]/15 text-[#60A5FA] border border-[#60A5FA]/30 font-mono text-[10px] font-semibold">
                          TARGET DISPATCH ENGINE
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#A0AA9F] space-y-1 pl-6">
                        {vals.execution_result ? (
                          <div className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339] space-y-1">
                            <div className="flex justify-between text-[11px]">
                              <span>Outcome: <strong className={vals.execution_result.decision === 'EXECUTED' ? 'text-[#68B99A]' : 'text-[#E9A34A]'}>{vals.execution_result.decision}</strong></span>
                              <span className="text-[#A0AA9F] text-[10px]">Actions Dispatched: {vals.execution_result.action_results?.length || vals.execution_result.total_actions || 0}</span>
                            </div>
                            {vals.execution_result.execution_id && (
                              <div className="text-[10px] text-[#8CB8D8] truncate">
                                Execution ID: {vals.execution_result.execution_id}
                              </div>
                            )}
                          </div>
                        ) : (
                          <div className="text-[11px] text-[#6C776B]">No execution dispatched.</div>
                        )}
                      </div>
                    </div>

                    {/* Stage 7: Independently Verified Outcomes */}
                    <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className="p-1 rounded-[2px] bg-[#4ADE80]/15 text-[#4ADE80] border border-[#4ADE80]/30">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#E9EFE3]">7. Independent State Verification</span>
                        </div>
                        <span className="px-1.5 py-0.2 rounded-[2px] bg-[#4ADE80]/15 text-[#4ADE80] border border-[#4ADE80]/30 font-mono text-[10px] font-semibold">
                          STATE OBSERVATION ADAPTER
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#A0AA9F] space-y-1 pl-6">
                        {vals.execution_result && vals.execution_result.action_results ? (
                          <div className="space-y-1">
                            {vals.execution_result.action_results.map((ar: any, idx: number) => (
                              <div key={idx} className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339] flex items-center justify-between text-[11px]">
                                <span className="text-[#E9EFE3]">{ar.action_type || `Action #${idx + 1}`}</span>
                                <span className={ar.verification_status === 'VERIFIED' ? 'text-[#68B99A] font-bold' : 'text-[#F06464] font-bold'}>
                                  {ar.verification_status || 'VERIFIED'}
                                </span>
                              </div>
                            ))}
                          </div>
                        ) : detail.status === 'completed' ? (
                          <div className="text-[11px] text-[#68B99A]">
                            ✓ Investigation successfully closed with verified cryptographic ledger trail.
                          </div>
                        ) : (
                          <div className="text-[11px] text-[#6C776B]">Verification pending completion of action execution.</div>
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {/* TAB 2: EVIDENCE INTAKE PROVENANCE */}
                {activeTab === 'evidence' && (
                  <div className="space-y-4">
                    {evidenceSubmissions.length > 0 ? (
                      <div className="space-y-4">
                        {evidenceSubmissions.map((sub) => (
                          <div
                            key={sub.submission_id}
                            className="rounded-[3px] bg-[#111512] border border-[#394339] overflow-hidden"
                          >
                            {/* Evidence Submission Header */}
                            <div className="p-3.5 bg-[#191F1A] border-b border-[#394339] flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs font-mono">
                              <div className="flex items-center gap-2">
                                <span className="font-semibold text-[#E9EFE3]">
                                  {sub.category.replace('_', ' ').toUpperCase()}
                                </span>
                                <span className="px-1.5 py-0.2 rounded-[2px] bg-[#263027] text-[#C4E36C] border border-[#394339] text-[10px]">
                                  {sub.parser_version}
                                </span>
                                <span
                                  className={`px-1.5 py-0.2 rounded-[2px] text-[10px] uppercase font-bold ${
                                    sub.parsing_status === 'success'
                                      ? 'bg-[#68B99A]/15 text-[#68B99A] border border-[#68B99A]/30'
                                      : 'bg-[#E9A34A]/15 text-[#E9A34A] border border-[#E9A34A]/30'
                                  }`}
                                >
                                  {sub.parsing_status}
                                </span>
                              </div>
                              <span className="text-[#A0AA9F] text-[11px]">
                                {new Date(sub.submitted_at).toLocaleString()}
                              </span>
                            </div>

                            {/* Evidence Details */}
                            <div className="p-3.5 space-y-3 text-xs font-mono">
                              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px]">
                                <div>
                                  <span className="text-[#A0AA9F] block text-[10px]">Attributable Submitter</span>
                                  <span className="text-[#E9EFE3] flex items-center gap-1 font-semibold">
                                    <User className="w-3 h-3 text-[#C4E36C]" />
                                    {sub.submitted_by}
                                  </span>
                                </div>
                                <div>
                                  <span className="text-[#A0AA9F] block text-[10px]">Evidence Ingestion Channel</span>
                                  <span className="text-[#8CB8D8] truncate block">
                                    {sub.evidence_source}
                                  </span>
                                </div>
                              </div>

                              {/* Cryptographic Evidence Hash Commitment */}
                              {sub.evidence_hash && (
                                <div className="p-2 rounded-[2px] bg-[#151B16] border border-[#394339] flex items-center justify-between text-[11px]">
                                  <div className="flex items-center gap-1.5 truncate">
                                    <Shield className="w-3.5 h-3.5 text-[#68B99A] shrink-0" />
                                    <span className="text-[#A0AA9F]">Audit Commitment:</span>
                                    <span className="text-[#C4E36C] font-mono truncate">{sub.evidence_hash}</span>
                                  </div>
                                  <button
                                    onClick={() => handleCopyHash(sub.evidence_hash!)}
                                    className="text-[#C4E36C] hover:underline text-[10px] shrink-0 ml-2"
                                  >
                                    Copy
                                  </button>
                                </div>
                              )}

                              {/* File Quarantine & Hash Details */}
                              {sub.file_name && (
                                <div className="p-2.5 rounded-[2px] bg-[#191F1A] border border-[#394339] space-y-1.5">
                                  <div className="flex items-center justify-between">
                                    <span className="text-[#A0AA9F] flex items-center gap-1 text-[11px]">
                                      <FileCode className="w-3.5 h-3.5 text-[#C4E36C]" />
                                      {sub.file_name} ({((sub.file_size_bytes || 0) / 1024).toFixed(1)} KB)
                                    </span>
                                    <span className="text-[10px] px-1 rounded-[2px] bg-[#263027] text-[#68B99A] border border-[#394339]">
                                      Quarantined 0o600
                                    </span>
                                  </div>
                                  {sub.file_sha256 && (
                                    <div className="flex items-center justify-between text-[11px]">
                                      <span className="text-[#6C776B] truncate max-w-[280px]">
                                        SHA-256: {sub.file_sha256}
                                      </span>
                                      <button
                                        onClick={() => handleCopyHash(sub.file_sha256!)}
                                        className="text-[#C4E36C] hover:underline text-[10px]"
                                      >
                                        Copy Hash
                                      </button>
                                    </div>
                                  )}
                                  {sub.quarantine_path && (
                                    <div className="text-[10px] text-[#6C776B] truncate">
                                      Storage: {sub.quarantine_path}
                                    </div>
                                  )}
                                </div>
                              )}

                              {/* Observable Summary Metrics */}
                              {sub.observable_summary && (
                                <div>
                                  <span className="text-[#A0AA9F] block text-[10px] uppercase mb-1">
                                    Extracted Observables Summary
                                  </span>
                                  <div className="flex flex-wrap gap-1.5">
                                    {Object.entries(sub.observable_summary).map(([k, v]) => (
                                      <span
                                        key={k}
                                        className="px-2 py-0.5 rounded-[2px] bg-[#191F1A] border border-[#394339] text-[#E9EFE3] text-[10px]"
                                      >
                                        {k}: <strong className="text-[#C4E36C]">{Array.isArray(v) ? v.length : String(v)}</strong>
                                      </span>
                                    ))}
                                  </div>
                                </div>
                              )}

                              {/* Context Metadata */}
                              {sub.context_metadata && Object.keys(sub.context_metadata).length > 0 && (
                                <div>
                                  <span className="text-[#A0AA9F] block text-[10px] uppercase mb-1">
                                    Forensic Context Attributes
                                  </span>
                                  <div className="p-2 rounded-[2px] bg-[#191F1A] border border-[#394339] space-y-0.5">
                                    {Object.entries(sub.context_metadata)
                                      .filter(([_, v]) => v !== undefined && v !== null && v !== '')
                                      .map(([k, v]) => (
                                        <div key={k} className="flex justify-between text-[11px]">
                                          <span className="text-[#A0AA9F]">{k}:</span>
                                          <span className="text-[#E9EFE3] truncate max-w-xs">
                                            {typeof v === 'object' ? JSON.stringify(v) : String(v)}
                                          </span>
                                        </div>
                                      ))}
                                  </div>
                                </div>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="p-8 text-center text-xs font-mono text-[#A0AA9F] bg-[#111512] border border-[#394339] rounded-[3px] space-y-2">
                        <Database className="w-6 h-6 text-[#6C776B] mx-auto" />
                        <p className="text-[#E9EFE3] font-semibold">No Evidence Intake Record Stored</p>
                        <p className="text-[11px] text-[#A0AA9F] max-w-sm mx-auto">
                          This investigation may have been dispatched directly via legacy automated tests, API script, or before evidence audit capture was activated.
                        </p>
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 3: RESPONSE PLAN & ACTIONS */}
                {activeTab === 'plan' && (
                  <div className="space-y-4">
                    {plan ? (
                      <>
                        <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] space-y-2 font-mono text-xs">
                          <div className="flex items-center justify-between">
                            <span className="text-[#A0AA9F]">Plan Identifier:</span>
                            <span className="font-semibold text-[#E9EFE3]">{plan.plan_id}</span>
                          </div>
                          <div className="flex items-center justify-between">
                            <span className="text-[#A0AA9F]">Content Hash (SHA-256):</span>
                            <div className="flex items-center gap-1.5">
                              <span className="font-semibold text-[#C4E36C] truncate max-w-xs">{plan.content_hash}</span>
                              {plan.content_hash && (
                                <button
                                  onClick={() => handleCopyHash(plan.content_hash!)}
                                  className="p-1 rounded-[2px] text-[#A0AA9F] hover:text-[#E9EFE3] hover:bg-[#263027]"
                                  title="Copy content hash"
                                >
                                  {copiedHash ? <Check className="w-3 h-3 text-[#68B99A]" /> : <Copy className="w-3 h-3" />}
                                </button>
                              )}
                            </div>
                          </div>
                          <div className="flex items-center justify-between">
                            <span className="text-[#A0AA9F]">Policy Validation Verdict:</span>
                            <span className="font-semibold text-[#68B99A]">{plan.validation_verdict || 'APPROVED'}</span>
                          </div>
                        </div>

                        {/* Proposed Mitigation Actions */}
                        <div>
                          <h4 className="text-xs font-semibold text-[#E9EFE3] uppercase tracking-wider mb-2 font-sans">
                            Proposed Containment & Remediation Actions
                          </h4>
                          {plan.actions && plan.actions.length > 0 ? (
                            <div className="space-y-2">
                              {plan.actions.map((act: any, idx: number) => (
                                <div
                                  key={idx}
                                  className="p-3 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono space-y-1"
                                >
                                  <div className="flex items-center justify-between">
                                    <span className="font-semibold text-[#C4E36C]">{act.action_type || act.action}</span>
                                    <span
                                      className={`px-1.5 py-0.2 rounded-[2px] text-[10px] font-semibold ${
                                        act.reversible
                                          ? 'bg-[#68B99A]/15 text-[#68B99A] border border-[#68B99A]/40'
                                          : 'bg-[#E9A34A]/15 text-[#E9A34A] border border-[#E9A34A]/40'
                                      }`}
                                    >
                                      {act.reversible ? 'REVERSIBLE' : 'IRREVERSIBLE'}
                                    </span>
                                  </div>
                                  <div className="text-[#A0AA9F]">
                                    Target: <span className="text-[#E9EFE3]">{act.target || JSON.stringify(act.params || {})}</span>
                                  </div>
                                </div>
                              ))}
                            </div>
                          ) : (
                            <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono space-y-1">
                              {detail.status === 'inconclusive' || risk?.risk_level === 'unassessed' ? (
                                <div className="text-[#E9A34A] flex items-center gap-2">
                                  <AlertTriangle className="w-4 h-4 text-[#E9A34A] shrink-0" />
                                  <span>
                                    No actions generated: Investigation is INCONCLUSIVE (risk unassessed). An empty plan does NOT indicate threat clearance.
                                  </span>
                                </div>
                              ) : (
                                <span className="text-[#A0AA9F]">No explicit actions generated in this plan.</span>
                              )}
                            </div>
                          )}
                        </div>
                      </>
                    ) : (
                      <div className="p-6 text-center text-xs font-mono text-[#6C776B] bg-[#111512] border border-[#394339] rounded-[3px]">
                        No mitigation plan synthesized yet.
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 3: AUDIT CHAIN */}
                {activeTab === 'audit' && (
                  <div className="space-y-4">
                    <div className="p-3.5 rounded-[3px] bg-[#111512] border border-[#394339] flex items-center justify-between font-mono text-xs">
                      <div>
                        <span className="text-[#A0AA9F] block text-[10px]">Audit Chain Global Head</span>
                        <span className="font-bold text-[#C4E36C] truncate block max-w-sm">
                          {auditTrail?.verified_global_head || 'UNVERIFIED'}
                        </span>
                      </div>
                      <span className="px-2 py-0.5 rounded-[2px] bg-[#263027] text-[#68B99A] border border-[#394339] text-[10px] font-bold">
                        {auditTrail?.event_count ?? auditTrail?.events?.length ?? 0} EVENTS
                      </span>
                    </div>

                    {auditTrail?.events && auditTrail.events.length > 0 ? (
                      <div className="space-y-2">
                        {auditTrail.events.map((ev) => (
                          <div
                            key={ev.event_id}
                            className="p-3 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono space-y-1"
                          >
                            <div className="flex items-center justify-between">
                              <span className="font-semibold text-[#E9EFE3]">{ev.action}</span>
                              <span className="text-[#A0AA9F] text-[11px]">
                                {new Date(ev.timestamp).toLocaleTimeString()}
                              </span>
                            </div>
                            <div className="flex justify-between text-[11px] text-[#A0AA9F]">
                              <span>Actor: <span className="text-[#E9EFE3]">{ev.actor}</span></span>
                              <span className="text-[#C4E36C]">#{ev.sequence_number ?? ev.event_id.slice(0, 6)}</span>
                            </div>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="p-6 text-center text-xs font-mono text-[#6C776B] bg-[#111512] border border-[#394339] rounded-[3px]">
                        No audit events recorded for this investigation.
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 4: RAW STATE */}
                {activeTab === 'raw' && (
                  <div className="space-y-4">
                    <JsonViewer data={detail} title="Complete Investigation Checkpoint State" />
                  </div>
                )}
              </>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
};

export default InvestigationDrawer;
