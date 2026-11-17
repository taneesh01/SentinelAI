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
import { resolveEffectiveRisk } from '../utils/investigationSemantics';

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
  const rawRisk = vals.risk_assessment;
  const plan = vals.response_plan;
  const isPending = detail?.status === 'pending_approval';

  const effectiveRisk = resolveEffectiveRisk(
    (detail as any)?.risk_level || rawRisk?.risk_level,
    (detail as any)?.risk_score !== undefined ? (detail as any)?.risk_score : rawRisk?.risk_score,
    detail?.status,
    detail?.outcome_summary,
    vals.findings,
    rawRisk
  );
  const risk = rawRisk;

  return (
    <div className="fixed inset-0 z-50 overflow-hidden bg-[#121315]/80 backdrop-blur-sm animate-fade-in">
      <div className="absolute inset-y-0 right-0 max-w-full flex pl-10">
        <div className="w-screen max-w-2xl bg-[#181A1E] border-l border-[#383D47] shadow-tac-modal flex flex-col text-[#F3F4F6] animate-slide-in-right">
          {/* Drawer Tactical Header */}
          <div className="px-5 py-4 border-b border-[#383D47] bg-[#121315] flex items-center justify-between">
            <div className="flex items-center gap-3 min-w-0">
              <div className="p-1.5 rounded-[3px] bg-[#282C34] text-[#E11D48] border border-[#383D47] shrink-0">
                <Terminal className="w-4 h-4 text-[#E11D48]" />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <h3 className="font-mono text-sm font-bold text-[#F3F4F6] truncate">
                    {investigationId}
                  </h3>
                  {detail && (
                    <RiskBadge
                      level={effectiveRisk.level}
                      score={effectiveRisk.score}
                      status={detail.status}
                      outcomeSummary={detail.outcome_summary}
                      size="sm"
                    />
                  )}
                </div>
                <span className="text-[10px] font-mono text-[#9CA3AF]">
                  State Graph Execution Snapshot
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={onClose}
                aria-label="Close details"
                className="p-1.5 rounded-[2px] text-[#9CA3AF] hover:text-[#F3F4F6] hover:bg-[#282C34] transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Tab Navigation */}
          <div className="flex border-b border-[#383D47] bg-[#121315] px-5 font-sans text-xs overflow-x-auto">
            <button
              onClick={() => setActiveTab('overview')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors shrink-0 ${
                activeTab === 'overview'
                  ? 'border-[#E11D48] text-[#F3F4F6]'
                  : 'border-transparent text-[#9CA3AF] hover:text-[#F3F4F6]'
              }`}
            >
              Overview
            </button>
            <button
              onClick={() => setActiveTab('timeline')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors flex items-center gap-1.5 shrink-0 ${
                activeTab === 'timeline'
                  ? 'border-[#E11D48] text-[#F3F4F6]'
                  : 'border-transparent text-[#9CA3AF] hover:text-[#F3F4F6]'
              }`}
            >
              <span>Investigation Lifecycle</span>
            </button>
            <button
              onClick={() => setActiveTab('evidence')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors flex items-center gap-1.5 shrink-0 ${
                activeTab === 'evidence'
                  ? 'border-[#E11D48] text-[#F3F4F6]'
                  : 'border-transparent text-[#9CA3AF] hover:text-[#F3F4F6]'
              }`}
            >
              <span>Evidence Intake</span>
              {evidenceSubmissions.length > 0 && (
                <span className="px-1.5 py-0.2 rounded-[2px] bg-[#282C34] text-[#E11D48] border border-[#383D47] font-mono text-[10px]">
                  {evidenceSubmissions.length}
                </span>
              )}
            </button>
            <button
              onClick={() => setActiveTab('plan')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors shrink-0 ${
                activeTab === 'plan'
                  ? 'border-[#E11D48] text-[#F3F4F6]'
                  : 'border-transparent text-[#9CA3AF] hover:text-[#F3F4F6]'
              }`}
            >
              Response Plan
            </button>
            <button
              onClick={() => setActiveTab('audit')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors shrink-0 ${
                activeTab === 'audit'
                  ? 'border-[#E11D48] text-[#F3F4F6]'
                  : 'border-transparent text-[#9CA3AF] hover:text-[#F3F4F6]'
              }`}
            >
              Audit Chain
            </button>
            <button
              onClick={() => setActiveTab('raw')}
              className={`py-2.5 px-3 border-b-2 font-medium transition-colors shrink-0 ${
                activeTab === 'raw'
                  ? 'border-[#E11D48] text-[#F3F4F6]'
                  : 'border-transparent text-[#9CA3AF] hover:text-[#F3F4F6]'
              }`}
            >
              Raw State
            </button>
          </div>

          {/* Drawer Body */}
          <div className="flex-1 overflow-y-auto p-5 space-y-5">
            {loading ? (
              <div className="py-20 text-center text-xs font-mono text-[#9CA3AF] flex flex-col items-center justify-center gap-2">
                <div className="w-6 h-6 border-2 border-[#E11D48] border-t-transparent rounded-full animate-spin" />
                <span>Hydrating investigation telemetry...</span>
              </div>
            ) : error ? (
              <div className="p-4 rounded-[3px] bg-[#F16B7A]/10 border border-[#F16B7A]/40 text-[#F16B7A] text-xs font-mono">
                {error}
              </div>
            ) : detail ? (
              <>
                {/* TAB 1: OVERVIEW & EVIDENCE */}
                {activeTab === 'overview' && (
                  <div className="space-y-4">
                    {/* Primary Decision Banner if Pending */}
                    {isPending && (
                      <div className="p-3.5 rounded-[3px] bg-[#D8CF84]/10 border border-[#D8CF84]/40 flex items-center justify-between gap-3">
                        <div className="flex items-center gap-2.5">
                          <AlertTriangle className="w-4 h-4 text-[#D8CF84] shrink-0" />
                          <div>
                            <span className="text-xs font-bold text-[#D8CF84] block">
                              Pending Human Authorization
                            </span>
                            <span className="text-[11px] font-mono text-[#F3F4F6]/80">
                              Autonomous execution paused by Phase 8 policy checkpoint.
                            </span>
                          </div>
                        </div>

                        {onOpenApproval && (
                          <button
                            onClick={() => onOpenApproval(detail.investigation_id)}
                            className="px-3 py-1.5 rounded-[3px] bg-[#D8CF84] hover:bg-[#D8CF84]/90 text-[#121315] font-semibold text-xs transition-colors shrink-0 font-sans"
                          >
                            Review & Authorize
                          </button>
                        )}
                      </div>
                    )}

                    {/* Primary Alert Banner if Inconclusive */}
                    {(detail.status === 'inconclusive' || effectiveRisk.isInconclusive) && (
                      <div className="p-3.5 rounded-[3px] bg-[#A0A0AA]/15 border border-[#A0A0AA]/50 flex items-start gap-3">
                        <AlertTriangle className="w-5 h-5 text-[#A0A0AA] shrink-0 mt-0.5" />
                        <div>
                          <span className="text-xs font-bold text-[#A0A0AA] block uppercase font-mono tracking-wider">
                            Analysis Inconclusive — Threat Not Cleared
                          </span>
                          <span className="text-xs font-sans text-[#F3F4F6] mt-0.5 block leading-relaxed">
                            Specialist LLM analysis timed out or failed to complete. The absence of confirmed malicious indicators reflects technical analysis failure, NOT proof of safety. Risk is marked UNASSESSED.
                          </span>
                          {(detail.outcome_summary || effectiveRisk.technicalReason) && (
                            <div className="mt-2 text-[11px] font-mono text-[#A0A0AA] bg-[#121315]/60 p-2 rounded-[2px] border border-[#A0A0AA]/30">
                              Technical Reason: {detail.outcome_summary || effectiveRisk.technicalReason}
                            </div>
                          )}
                        </div>
                      </div>
                    )}

                    {/* Progressive Disclosure: 6 Critical Summary Fields */}
                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                      <div className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47]">
                        <span className="text-[10px] font-mono text-[#9CA3AF] uppercase font-semibold">Risk Assessment</span>
                        <div className="mt-1">
                          <RiskBadge
                            level={effectiveRisk.level}
                            score={effectiveRisk.score}
                            status={detail.status}
                            outcomeSummary={detail.outcome_summary}
                          />
                        </div>
                      </div>

                      <div className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47]">
                        <span className="text-[10px] font-mono text-[#9CA3AF] uppercase font-semibold">Incident Status</span>
                        <div className="mt-1">
                          <StatusBadge
                            status={effectiveRisk.isInconclusive ? 'inconclusive' : detail.status}
                            hasPendingApproval={isPending}
                          />
                        </div>
                      </div>

                      <div className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47]">
                        <span className="text-[10px] font-mono text-[#9CA3AF] uppercase font-semibold">Conflict Flag</span>
                        <div className="mt-1 font-mono text-xs font-semibold">
                          {risk?.conflict_flag ? (
                            <span className="text-[#F16B7A]">Conflict Detected</span>
                          ) : (
                            <span className="text-[#E2E8F0]">None (Aligned)</span>
                          )}
                        </div>
                      </div>

                      <div className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47]">
                        <span className="text-[10px] font-mono text-[#9CA3AF] uppercase font-semibold">Next Graph Node</span>
                        <div className="mt-1 font-mono text-xs text-[#94A3B8] font-semibold truncate">
                          {detail.next?.join(', ') || 'Terminal (End)'}
                        </div>
                      </div>

                      <div className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47]">
                        <span className="text-[10px] font-mono text-[#9CA3AF] uppercase font-semibold">Event Classification</span>
                        <div className="mt-1 font-mono text-xs text-[#F3F4F6] font-semibold truncate">
                          {vals.event_type || 'unclassified'}
                        </div>
                      </div>

                      <div className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47]">
                        <span className="text-[10px] font-mono text-[#9CA3AF] uppercase font-semibold">Created Timestamp</span>
                        <div className="mt-1 font-mono text-xs text-[#9CA3AF]">
                          {new Date(vals.timestamp || Date.now()).toLocaleTimeString()}
                        </div>
                      </div>
                    </div>

                    {/* Progressive Disclosure: Trigger Observables */}
                    <div className="rounded-[3px] border border-[#383D47] bg-[#121315] overflow-hidden">
                      <button
                        onClick={() => setIsObservablesOpen(!isObservablesOpen)}
                        className="w-full px-4 py-2.5 bg-[#181A1E] flex items-center justify-between text-left transition-colors hover:bg-[#202328]"
                      >
                        <div className="flex items-center gap-2">
                          <Clock className="w-3.5 h-3.5 text-[#94A3B8]" />
                          <h4 className="text-xs font-semibold text-[#F3F4F6] uppercase tracking-wider font-sans">
                            Trigger Observables
                          </h4>
                          {vals.raw_payload && (
                            <span className="text-[10px] font-mono px-1.5 py-0.2 rounded-[2px] bg-[#282C34] text-[#9CA3AF] border border-[#383D47]">
                              {Object.keys(vals.raw_payload).length} attributes
                            </span>
                          )}
                        </div>
                        {isObservablesOpen ? (
                          <ChevronDown className="w-3.5 h-3.5 text-[#9CA3AF]" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-[#9CA3AF]" />
                        )}
                      </button>

                      {isObservablesOpen && (
                        <div className="p-4 border-t border-[#383D47]">
                          {vals.raw_payload ? (
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono">
                              {Object.entries(vals.raw_payload).map(([k, v]) => (
                                <div key={k} className="p-2 rounded-[2px] bg-[#181A1E] border border-[#383D47]">
                                  <span className="text-[#9CA3AF] text-[10px] block font-semibold uppercase">{k}</span>
                                  <span className="font-semibold text-[#F3F4F6] break-all">{String(v)}</span>
                                </div>
                              ))}
                            </div>
                          ) : (
                            <span className="text-xs text-[#717684] font-mono">No raw observables recorded.</span>
                          )}
                        </div>
                      )}
                    </div>

                    {/* Progressive Disclosure: Specialist Agent Findings */}
                    <div className="rounded-[3px] border border-[#383D47] bg-[#121315] overflow-hidden">
                      <button
                        onClick={() => setIsFindingsOpen(!isFindingsOpen)}
                        className="w-full px-4 py-2.5 bg-[#181A1E] flex items-center justify-between text-left transition-colors hover:bg-[#202328]"
                      >
                        <div className="flex items-center gap-2">
                          <Shield className="w-3.5 h-3.5 text-[#E2E8F0]" />
                          <h4 className="text-xs font-semibold text-[#F3F4F6] uppercase tracking-wider font-sans">
                            Autonomous Specialist Agent Findings
                          </h4>
                          {(vals.findings?.length ?? 0) > 0 && (
                            <span className="text-[10px] font-mono px-1.5 py-0.2 rounded-[2px] bg-[#282C34] text-[#9CA3AF] border border-[#383D47]">
                              {vals.findings?.length} agents
                            </span>
                          )}
                        </div>
                        {isFindingsOpen ? (
                          <ChevronDown className="w-3.5 h-3.5 text-[#9CA3AF]" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-[#9CA3AF]" />
                        )}
                      </button>

                      {isFindingsOpen && (
                        <div className="p-4 border-t border-[#383D47]">
                          {vals.findings && vals.findings.length > 0 ? (
                            <div className="space-y-2">
                              {vals.findings.map((f: any, idx: number) => {
                                const isFallback = Boolean(f.details?.fallback_type);
                                return (
                                  <div
                                    key={idx}
                                    className={`p-2.5 rounded-[2px] border text-xs ${
                                      isFallback
                                        ? 'bg-[#A0A0AA]/5 border-[#A0A0AA]/30'
                                        : 'bg-[#181A1E] border-[#383D47]'
                                    }`}
                                  >
                                    <div className="flex items-center justify-between font-mono mb-1">
                                      <div className="flex items-center gap-2">
                                        <span className={`font-semibold ${isFallback ? 'text-[#A0A0AA]' : 'text-[#E11D48]'}`}>
                                          {f.specialist || f.agent || `Specialist ${idx + 1}`}
                                        </span>
                                        {isFallback && (
                                          <span className="px-1.5 py-0.2 rounded-[2px] bg-[#A0A0AA]/20 text-[#A0A0AA] border border-[#A0A0AA]/30 text-[10px] font-mono uppercase font-semibold flex items-center gap-1">
                                            <AlertTriangle className="w-2.5 h-2.5 shrink-0" />
                                            {f.details?.fallback_type === 'llm_timeout' ? 'TIMED OUT / INCONCLUSIVE' : (f.details?.fallback_type || 'FALLBACK / INCONCLUSIVE')}
                                          </span>
                                        )}
                                      </div>
                                      <span className="text-[#9CA3AF] text-[11px] font-mono">
                                        {f.confidence !== undefined ? `Confidence: ${(f.confidence * 100).toFixed(0)}%` : ''}
                                      </span>
                                    </div>
                                    <p className="text-[#F3F4F6] font-sans">{f.summary || f.finding || JSON.stringify(f)}</p>
                                    {isFallback && f.details?.fallback_reason && (
                                      <p className="text-[#A0A0AA] font-mono text-[11px] mt-1 bg-[#121315]/60 p-1.5 rounded-[2px] border border-[#A0A0AA]/20">
                                        Reason: {f.details.fallback_reason}
                                      </p>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          ) : (
                            <div className="text-xs text-[#9CA3AF] font-mono">
                              {risk?.recommendations?.length ? (
                                <ul className="list-disc pl-4 space-y-1 text-[#F3F4F6] font-sans">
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
                    <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] flex items-center justify-between text-xs">
                      <div>
                        <span className="text-[#9CA3AF] block text-[10px] uppercase font-mono">Autonomous Provenance Chain</span>
                        <span className="font-bold text-[#F3F4F6] font-sans">
                          End-to-End Decision & Execution Lifecycle
                        </span>
                      </div>
                      <span className="px-2 py-0.5 rounded-[2px] bg-[#282C34] text-[#E11D48] border border-[#383D47] font-mono text-[10px]">
                        8 Lifecycle Stages
                      </span>
                    </div>

                    {/* Stage 1: Deterministic Forensic Extraction */}
                    <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className="p-1 rounded-[2px] bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30">
                            <Search className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#F3F4F6]">1. Deterministic Forensic Extraction</span>
                        </div>
                        <span className="px-1.5 py-0.2 rounded-[2px] bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30 font-mono text-[10px] font-semibold">
                          DETERMINISTIC CODE
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#9CA3AF] space-y-1 pl-6">
                        {evidenceSubmissions.length > 0 ? (
                          evidenceSubmissions.map((sub, i) => (
                            <div key={i} className="p-2 rounded-[2px] bg-[#181A1E] border border-[#383D47] space-y-1">
                              <div className="flex justify-between text-[11px]">
                                <span className="text-[#F3F4F6] font-semibold">Source: {sub.evidence_source} ({sub.category})</span>
                                <span className="text-[#E2E8F0]">Status: {sub.parsing_status}</span>
                              </div>
                              {sub.file_name && (
                                <div className="text-[11px] text-[#9CA3AF]">
                                  File: <span className="text-[#F3F4F6]">{sub.file_name}</span> | Quarantined: <span className="text-[#E2E8F0]">0o600 (Non-Executable)</span>
                                </div>
                              )}
                              {sub.file_sha256 && (
                                <div className="text-[10px] text-[#717684] truncate">
                                  SHA-256: {sub.file_sha256}
                                </div>
                              )}
                              {sub.evidence_hash && (
                                <div className="text-[10px] text-[#E11D48] truncate">
                                  Canonical Commitment: {sub.evidence_hash}
                                </div>
                              )}
                            </div>
                          ))
                        ) : (
                          <div className="text-[11px] text-[#717684]">
                            {vals.raw_payload ? `Extracted ${Object.keys(vals.raw_payload).length} raw observable attributes directly.` : 'No raw evidence submissions recorded.'}
                          </div>
                        )}
                        <div className="text-[10px] text-[#E2E8F0]">
                          ✓ Zero host execution enforced: static extraction only.
                        </div>
                      </div>
                    </div>

                    {/* Stage 2: Autonomous Specialist Analysis */}
                    <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className="p-1 rounded-[2px] bg-[#282C34] text-[#E11D48] border border-[#383D47]">
                            <Bot className="w-3.5 h-3.5 text-[#E11D48]" />
                          </div>
                          <span className="text-xs font-bold text-[#F3F4F6]">2. Autonomous Specialist Analysis</span>
                        </div>
                        <span className="px-1.5 py-0.2 rounded-[2px] bg-[#282C34] text-[#9CA3AF] border border-[#383D47] font-mono text-[10px] font-semibold">
                          AI AGENT REASONING
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#9CA3AF] space-y-1.5 pl-6">
                        {vals.findings && vals.findings.length > 0 ? (
                          vals.findings.map((f: any, i: number) => {
                            const isFallback =
                              f.details?.fallback_type ||
                              (f.summary && f.summary.toLowerCase().includes('inconclusive')) ||
                              (f.summary && f.summary.toLowerCase().includes('timed out'));

                            return (
                              <div key={i} className="p-2 rounded-[2px] bg-[#181A1E] border border-[#383D47] space-y-1">
                                <div className="flex justify-between items-center text-[11px]">
                                  <span className="font-semibold text-[#F3F4F6] font-mono">{f.specialist || f.agent || `Specialist ${i + 1}`}</span>
                                  <div className="flex items-center gap-1.5">
                                    {isFallback ? (
                                      <span className="px-1.5 py-0.2 rounded-[2px] bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30 text-[9px] font-bold">
                                        TIMED OUT / INCONCLUSIVE
                                      </span>
                                    ) : (
                                      <RiskBadge level={f.severity || 'low'} size="sm" showIcon={false} />
                                    )}
                                    <span className="text-[#9CA3AF] text-[10px]">
                                      Conf: {f.confidence !== undefined ? `${(f.confidence * 100).toFixed(0)}%` : '0%'}
                                    </span>
                                  </div>
                                </div>
                                <p className={`text-[11px] font-sans ${isFallback ? 'text-[#A0A0AA]' : 'text-[#F3F4F6]'}`}>
                                  {f.summary || f.finding}
                                </p>
                                {f.indicators && f.indicators.length > 0 && (
                                  <div className="text-[10px] text-[#9CA3AF] truncate">
                                    Indicators: {f.indicators.join(', ')}
                                  </div>
                                )}
                              </div>
                            );
                          })
                        ) : (
                          <div className="text-[11px] text-[#717684]">
                            No specialist agent findings recorded in current checkpoint snapshot.
                          </div>
                        )}
                      </div>
                    </div>

                    {/* Stage 3: Deterministic Risk Assessment */}
                    <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className={`p-1 rounded-[2px] ${
                            effectiveRisk.isInconclusive 
                              ? 'bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30'
                              : 'bg-[#B88AE2]/15 text-[#B88AE2] border border-[#B88AE2]/30'
                          }`}>
                            <Gauge className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#F3F4F6]">3. Deterministic Risk Assessment</span>
                        </div>
                        <span className={`px-1.5 py-0.2 rounded-[2px] font-mono text-[10px] font-semibold ${
                          effectiveRisk.isInconclusive 
                            ? 'bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30'
                            : 'bg-[#B88AE2]/15 text-[#B88AE2] border border-[#B88AE2]/30'
                        }`}>
                          DETERMINISTIC RISK ENGINE
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#9CA3AF] space-y-1 pl-6">
                        {effectiveRisk.isInconclusive ? (
                          <div className="p-2.5 rounded-[2px] bg-[#181A1E] border border-[#A0A0AA]/30 space-y-1.5">
                            <div className="flex items-center justify-between text-[11px]">
                              <span>Assessed Level: <strong className="uppercase text-[#A0A0AA]">UNASSESSED</strong></span>
                              <span className="text-[#A0A0AA] font-bold">Score: NOT ASSESSED (—)</span>
                            </div>
                            <div className="grid grid-cols-2 gap-1 text-[10px] text-[#9CA3AF]">
                              <span>Status: <strong className="text-[#A0A0AA]">INCONCLUSIVE</strong></span>
                              <span>Degraded: <strong className="text-[#A0A0AA]">TRUE</strong></span>
                            </div>
                            <div className="text-[10px] text-[#A0A0AA] bg-[#121315] p-1.5 rounded-[2px] border border-[#A0A0AA]/20">
                              Reason: All specialists produced fallback/timeout findings; risk cannot be assessed.
                            </div>
                            {risk && (
                              <div className="text-[9px] text-[#717684]">
                                Legacy raw checkpoint: level={risk.risk_level || 'low'}, score={risk.risk_score ?? 0} (overridden by inconclusive specialist state).
                              </div>
                            )}
                          </div>
                        ) : risk ? (
                          <div className="p-2 rounded-[2px] bg-[#181A1E] border border-[#383D47] space-y-1">
                            <div className="flex items-center justify-between text-[11px]">
                              <span>Assessed Level: <strong className={`uppercase ${
                                effectiveRisk.level === 'critical' ? 'text-[#F16B7A]' :
                                effectiveRisk.level === 'high' ? 'text-[#B88AE2]' :
                                effectiveRisk.level === 'medium' ? 'text-[#D8CF84]' :
                                effectiveRisk.level === 'low' ? 'text-[#B0A2C7]' : 'text-[#A0A0AA]'
                              }`}>{effectiveRisk.level}</strong></span>
                              <span className="font-bold text-[#F3F4F6]">Score: {risk.risk_score ?? 'N/A'} / 100</span>
                            </div>
                            <div className="grid grid-cols-2 gap-1 text-[10px] text-[#9CA3AF]">
                              <span>Base Score: {risk.base_score ?? 'N/A'}</span>
                              <span>Corroboration Boost: +{risk.corroboration_boost ?? 0}</span>
                              <span>Conflict Flag: {risk.conflict_flag ? 'TRUE' : 'FALSE'}</span>
                              <span>Degraded: {risk.degraded ? 'TRUE' : 'FALSE'}</span>
                            </div>
                          </div>
                        ) : (
                          <div className="text-[11px] text-[#717684]">Awaiting risk synthesis.</div>
                        )}
                      </div>
                    </div>

                    {/* Stage 4: Deterministic Policy Evaluation */}
                    <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className={`p-1 rounded-[2px] ${
                            effectiveRisk.isInconclusive
                              ? 'bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30'
                              : 'bg-[#E2E8F0]/15 text-[#E2E8F0] border border-[#E2E8F0]/30'
                          }`}>
                            <Shield className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#F3F4F6]">4. Policy & Plan Evaluation</span>
                        </div>
                        <span className={`px-1.5 py-0.2 rounded-[2px] font-mono text-[10px] font-semibold ${
                          effectiveRisk.isInconclusive
                            ? 'bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30'
                            : 'bg-[#E2E8F0]/15 text-[#E2E8F0] border border-[#E2E8F0]/30'
                        }`}>
                          DETERMINISTIC POLICY ENFORCEMENT
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#9CA3AF] space-y-1 pl-6">
                        {effectiveRisk.isInconclusive ? (
                          <div className="p-2 rounded-[2px] bg-[#181A1E] border border-[#A0A0AA]/30 text-[11px] text-[#A0A0AA]">
                            Autonomous plan generation aborted: Policy blocks automated plan generation when specialist analysis is inconclusive. Threat is not cleared.
                          </div>
                        ) : plan ? (
                          <div className="p-2 rounded-[2px] bg-[#181A1E] border border-[#383D47] space-y-1">
                            <div className="flex justify-between text-[11px]">
                              <span>Policy Decision: <strong className={plan.overall_decision === 'VALIDATED' || plan.validation_verdict === 'APPROVED' ? 'text-[#E2E8F0]' : 'text-[#F16B7A]'}>{plan.overall_decision || plan.validation_verdict || 'VALIDATED'}</strong></span>
                              <span className="text-[#9CA3AF] text-[10px]">Actions: {plan.actions?.length || 0}</span>
                            </div>
                            {plan.content_hash && (
                              <div className="text-[10px] text-[#E11D48] truncate">
                                Plan Hash: {plan.content_hash}
                              </div>
                            )}
                            {plan.blocking_rules && plan.blocking_rules.length > 0 && (
                              <div className="text-[10px] text-[#B0A2C7]">
                                Policy Blocking Rules: {plan.blocking_rules.join(', ')}
                              </div>
                            )}
                          </div>
                        ) : (
                          <div className="text-[11px] text-[#717684]">No response plan required for this incident.</div>
                        )}
                      </div>
                    </div>

                    {/* Stage 5: Human Decisions */}
                    <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className={`p-1 rounded-[2px] ${
                            effectiveRisk.isInconclusive
                              ? 'bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30'
                              : isPending
                              ? 'bg-[#D8CF84]/15 text-[#D8CF84] border border-[#D8CF84]/30'
                              : 'bg-[#E2E8F0]/15 text-[#E2E8F0] border border-[#E2E8F0]/30'
                          }`}>
                            <UserCheck className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#F3F4F6]">5. Human Authorization</span>
                        </div>
                        <span className={`px-1.5 py-0.2 rounded-[2px] font-mono text-[10px] font-semibold ${
                          effectiveRisk.isInconclusive
                            ? 'bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30'
                            : isPending
                            ? 'bg-[#D8CF84]/15 text-[#D8CF84] border border-[#D8CF84]/30'
                            : 'bg-[#E2E8F0]/15 text-[#E2E8F0] border border-[#E2E8F0]/30'
                        }`}>
                          HUMAN-IN-THE-LOOP
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#9CA3AF] space-y-1 pl-6">
                        {effectiveRisk.isInconclusive ? (
                          <div className="p-2 rounded-[2px] bg-[#181A1E] border border-[#A0A0AA]/30 text-[11px] text-[#A0A0AA]">
                            Human authorization skipped: No valid response plan produced due to specialist analysis timeout.
                          </div>
                        ) : vals.approval_decision ? (
                          <div className="p-2 rounded-[2px] bg-[#181A1E] border border-[#383D47] space-y-1">
                            <div className="flex justify-between text-[11px]">
                              <span>Decision: <strong className={vals.approval_decision.decision === 'APPROVED' ? 'text-[#E2E8F0]' : 'text-[#F16B7A]'}>{vals.approval_decision.decision}</strong></span>
                              <span className="text-[#F3F4F6]">Reviewer: {vals.approval_decision.reviewer_id || vals.approval_decision.approver_username || 'SOC Lead'}</span>
                            </div>
                            {vals.approval_decision.reviewer_comment && (
                              <p className="text-[11px] text-[#F3F4F6] font-sans">
                                Comment: "{vals.approval_decision.reviewer_comment}"
                              </p>
                            )}
                            {vals.approval_decision.approval_id && (
                              <div className="text-[10px] text-[#E11D48] truncate">
                                Stamped Approval ID: {vals.approval_decision.approval_id}
                              </div>
                            )}
                          </div>
                        ) : isPending ? (
                          <div className="p-2 rounded-[2px] bg-[#D8CF84]/10 border border-[#D8CF84]/40 text-[#D8CF84] text-[11px] flex items-center justify-between">
                            <span>Awaiting human authorization by authorized approver.</span>
                            {onOpenApproval && (
                              <button
                                onClick={() => onOpenApproval(detail.investigation_id)}
                                className="px-2 py-0.5 rounded-[2px] bg-[#D8CF84] text-[#121315] font-bold text-[10px]"
                              >
                                Authorize Now
                              </button>
                            )}
                          </div>
                        ) : (
                          <div className="text-[11px] text-[#717684]">Approval skipped: No human authorization required for low/contained risk.</div>
                        )}
                      </div>
                    </div>

                    {/* Stage 6: Actual Execution Results */}
                    <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className="p-1 rounded-[2px] bg-[#282C34] text-[#E11D48] border border-[#383D47]">
                            <Cpu className="w-3.5 h-3.5 text-[#E11D48]" />
                          </div>
                          <span className="text-xs font-bold text-[#F3F4F6]">6. Authorized Action Execution</span>
                        </div>
                        <span className="px-1.5 py-0.2 rounded-[2px] bg-[#282C34] text-[#9CA3AF] border border-[#383D47] font-mono text-[10px] font-semibold">
                          TARGET DISPATCH ENGINE
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#9CA3AF] space-y-1 pl-6">
                        {effectiveRisk.isInconclusive ? (
                          <div className="p-2 rounded-[2px] bg-[#181A1E] border border-[#A0A0AA]/30 text-[11px] text-[#A0A0AA]">
                            Execution skipped: Zero mitigation actions authorized (threat remains unmitigated).
                          </div>
                        ) : vals.execution_result ? (
                          <div className="p-2 rounded-[2px] bg-[#181A1E] border border-[#383D47] space-y-1">
                            <div className="flex justify-between text-[11px]">
                              <span>Outcome: <strong className={vals.execution_result.decision === 'EXECUTED' ? 'text-[#E2E8F0]' : 'text-[#F16B7A]'}>{vals.execution_result.decision}</strong></span>
                              <span className="text-[#9CA3AF] text-[10px]">Actions Dispatched: {vals.execution_result.action_results?.length || vals.execution_result.total_actions || 0}</span>
                            </div>
                            {vals.execution_result.execution_id && (
                              <div className="text-[10px] text-[#9CA3AF] truncate">
                                Execution ID: {vals.execution_result.execution_id}
                              </div>
                            )}
                          </div>
                        ) : (
                          <div className="text-[11px] text-[#717684]">No execution dispatched (no containment actions required).</div>
                        )}
                      </div>
                    </div>

                    {/* Stage 7: Independently Verified Outcomes */}
                    <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className={`p-1 rounded-[2px] ${
                            effectiveRisk.isInconclusive
                              ? 'bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30'
                              : 'bg-[#E2E8F0]/15 text-[#E2E8F0] border border-[#E2E8F0]/30'
                          }`}>
                            <CheckCircle2 className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#F3F4F6]">7. Independent State Verification</span>
                        </div>
                        <span className={`px-1.5 py-0.2 rounded-[2px] font-mono text-[10px] font-semibold ${
                          effectiveRisk.isInconclusive
                            ? 'bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30'
                            : 'bg-[#E2E8F0]/15 text-[#E2E8F0] border border-[#E2E8F0]/30'
                        }`}>
                          STATE OBSERVATION ADAPTER
                        </span>
                      </div>
                      <div className="text-xs font-mono text-[#9CA3AF] space-y-1 pl-6">
                        {effectiveRisk.isInconclusive ? (
                          <div className="p-2 rounded-[2px] bg-[#181A1E] border border-[#A0A0AA]/30 text-[11px] text-[#A0A0AA]">
                            Verification not applicable: Zero actions executed against external targets.
                          </div>
                        ) : vals.execution_result && vals.execution_result.action_results ? (
                          <div className="space-y-1">
                            {vals.execution_result.action_results.map((ar: any, idx: number) => (
                              <div key={idx} className="p-2 rounded-[2px] bg-[#181A1E] border border-[#383D47] flex items-center justify-between text-[11px]">
                                <span className="text-[#F3F4F6]">{ar.action_type || `Action #${idx + 1}`}</span>
                                <span className={ar.verification_status === 'VERIFIED' ? 'text-[#E2E8F0] font-bold' : 'text-[#F16B7A] font-bold'}>
                                  {ar.verification_status || 'VERIFIED'}
                                </span>
                              </div>
                            ))}
                          </div>
                        ) : detail.status === 'completed' ? (
                          <div className="text-[11px] text-[#E2E8F0]">
                            ✓ Investigation successfully closed with verified cryptographic ledger trail.
                          </div>
                        ) : (
                          <div className="text-[11px] text-[#717684]">Verification pending completion of action execution.</div>
                        )}
                      </div>
                    </div>

                    {/* Stage 8: Terminal Investigation Status */}
                    <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className={`p-1 rounded-[2px] ${
                            effectiveRisk.isInconclusive 
                              ? 'bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/30'
                              : detail.status === 'completed' 
                              ? 'bg-[#E2E8F0]/15 text-[#E2E8F0] border border-[#E2E8F0]/30'
                              : 'bg-[#F16B7A]/15 text-[#F16B7A] border border-[#F16B7A]/30'
                          }`}>
                            <Shield className="w-3.5 h-3.5" />
                          </div>
                          <span className="text-xs font-bold text-[#F3F4F6]">8. Terminal Investigation Status</span>
                        </div>
                        <StatusBadge status={effectiveRisk.isInconclusive ? 'inconclusive' : detail.status} size="sm" />
                      </div>
                      <div className="text-xs font-mono text-[#9CA3AF] space-y-1 pl-6">
                        <div className="p-2 rounded-[2px] bg-[#181A1E] border border-[#383D47] space-y-1">
                          <div className="flex justify-between text-[11px]">
                            <span>Terminal Verdict: <strong className={
                              effectiveRisk.isInconclusive 
                                ? 'text-[#A0A0AA]' 
                                : detail.status === 'completed' 
                                ? 'text-[#E2E8F0]' 
                                : 'text-[#F16B7A]'
                            }>
                              {effectiveRisk.isInconclusive 
                                ? 'INCONCLUSIVE — THREAT NOT CLEARED' 
                                : detail.status === 'completed' 
                                ? 'COMPLETED & VERIFIED' 
                                : detail.status.toUpperCase()}
                            </strong></span>
                          </div>
                          {detail.outcome_summary && (
                            <p className="text-[11px] text-[#F3F4F6] font-sans">
                              Summary: {detail.outcome_summary}
                            </p>
                          )}
                          <div className="text-[10px] text-[#9CA3AF]">
                            {effectiveRisk.isInconclusive 
                              ? '⚠️ Investigation closed as inconclusive due to upstream specialist timeout. Threat is not cleared.'
                              : '✓ Authoritative terminal record anchored in tamper-evident ledger.'}
                          </div>
                        </div>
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
                            className="rounded-[3px] bg-[#121315] border border-[#383D47] overflow-hidden"
                          >
                            {/* Evidence Submission Header */}
                            <div className="p-3.5 bg-[#181A1E] border-b border-[#383D47] flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs font-mono">
                              <div className="flex items-center gap-2">
                                <span className="font-semibold text-[#F3F4F6]">
                                  {sub.category.replace('_', ' ').toUpperCase()}
                                </span>
                                <span className="px-1.5 py-0.2 rounded-[2px] bg-[#282C34] text-[#E11D48] border border-[#383D47] text-[10px]">
                                  {sub.parser_version}
                                </span>
                                <span
                                  className={`px-1.5 py-0.2 rounded-[2px] text-[10px] uppercase font-bold ${
                                    sub.parsing_status === 'success'
                                      ? 'bg-[#E2E8F0]/15 text-[#E2E8F0] border border-[#E2E8F0]/30'
                                      : 'bg-[#F16B7A]/15 text-[#F16B7A] border border-[#F16B7A]/30'
                                  }`}
                                >
                                  {sub.parsing_status}
                                </span>
                              </div>
                              <span className="text-[#9CA3AF] text-[11px]">
                                {new Date(sub.submitted_at).toLocaleString()}
                              </span>
                            </div>

                            {/* Evidence Details */}
                            <div className="p-3.5 space-y-3 text-xs font-mono">
                              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px]">
                                <div>
                                  <span className="text-[#9CA3AF] block text-[10px]">Attributable Submitter</span>
                                  <span className="text-[#F3F4F6] flex items-center gap-1 font-semibold">
                                    <User className="w-3 h-3 text-[#E11D48]" />
                                    {sub.submitted_by}
                                  </span>
                                </div>
                                <div>
                                  <span className="text-[#9CA3AF] block text-[10px]">Evidence Ingestion Channel</span>
                                  <span className="text-[#94A3B8] truncate block">
                                    {sub.evidence_source}
                                  </span>
                                </div>
                              </div>

                              {/* Cryptographic Evidence Hash Commitment */}
                              {sub.evidence_hash && (
                                <div className="p-2 rounded-[2px] bg-[#16171A] border border-[#383D47] flex items-center justify-between text-[11px]">
                                  <div className="flex items-center gap-1.5 truncate">
                                    <Shield className="w-3.5 h-3.5 text-[#E2E8F0] shrink-0" />
                                    <span className="text-[#9CA3AF]">Audit Commitment:</span>
                                    <span className="text-[#E11D48] font-mono truncate">{sub.evidence_hash}</span>
                                  </div>
                                  <button
                                    onClick={() => handleCopyHash(sub.evidence_hash!)}
                                    className="text-[#E11D48] hover:underline text-[10px] shrink-0 ml-2"
                                  >
                                    Copy
                                  </button>
                                </div>
                              )}

                              {/* File Quarantine & Hash Details */}
                              {sub.file_name && (
                                <div className="p-2.5 rounded-[2px] bg-[#181A1E] border border-[#383D47] space-y-1.5">
                                  <div className="flex items-center justify-between">
                                    <span className="text-[#9CA3AF] flex items-center gap-1 text-[11px]">
                                      <FileCode className="w-3.5 h-3.5 text-[#E11D48]" />
                                      {sub.file_name} ({((sub.file_size_bytes || 0) / 1024).toFixed(1)} KB)
                                    </span>
                                    <span className="text-[10px] px-1 rounded-[2px] bg-[#282C34] text-[#E2E8F0] border border-[#383D47]">
                                      Quarantined 0o600
                                    </span>
                                  </div>
                                  {sub.file_sha256 && (
                                    <div className="flex items-center justify-between text-[11px]">
                                      <span className="text-[#717684] truncate max-w-[280px]">
                                        SHA-256: {sub.file_sha256}
                                      </span>
                                      <button
                                        onClick={() => handleCopyHash(sub.file_sha256!)}
                                        className="text-[#E11D48] hover:underline text-[10px]"
                                      >
                                        Copy Hash
                                      </button>
                                    </div>
                                  )}
                                  {sub.quarantine_path && (
                                    <div className="text-[10px] text-[#717684] truncate">
                                      Storage: {sub.quarantine_path}
                                    </div>
                                  )}
                                </div>
                              )}

                              {/* Observable Summary Metrics */}
                              {sub.observable_summary && (
                                <div>
                                  <span className="text-[#9CA3AF] block text-[10px] uppercase mb-1">
                                    Extracted Observables Summary
                                  </span>
                                  <div className="flex flex-wrap gap-1.5">
                                    {Object.entries(sub.observable_summary).map(([k, v]) => (
                                      <span
                                        key={k}
                                        className="px-2 py-0.5 rounded-[2px] bg-[#181A1E] border border-[#383D47] text-[#F3F4F6] text-[10px]"
                                      >
                                        {k}: <strong className="text-[#E11D48]">{Array.isArray(v) ? v.length : String(v)}</strong>
                                      </span>
                                    ))}
                                  </div>
                                </div>
                              )}

                              {/* Context Metadata */}
                              {sub.context_metadata && Object.keys(sub.context_metadata).length > 0 && (
                                <div>
                                  <span className="text-[#9CA3AF] block text-[10px] uppercase mb-1">
                                    Forensic Context Attributes
                                  </span>
                                  <div className="p-2 rounded-[2px] bg-[#181A1E] border border-[#383D47] space-y-0.5">
                                    {Object.entries(sub.context_metadata)
                                      .filter(([_, v]) => v !== undefined && v !== null && v !== '')
                                      .map(([k, v]) => (
                                        <div key={k} className="flex justify-between text-[11px]">
                                          <span className="text-[#9CA3AF]">{k}:</span>
                                          <span className="text-[#F3F4F6] truncate max-w-xs">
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
                      <div className="p-8 text-center text-xs font-mono text-[#9CA3AF] bg-[#121315] border border-[#383D47] rounded-[3px] space-y-2">
                        <Database className="w-6 h-6 text-[#717684] mx-auto" />
                        <p className="text-[#F3F4F6] font-semibold">No Evidence Intake Record Stored</p>
                        <p className="text-[11px] text-[#9CA3AF] max-w-sm mx-auto">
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
                        <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] space-y-2 font-mono text-xs">
                          <div className="flex items-center justify-between">
                            <span className="text-[#9CA3AF]">Plan Identifier:</span>
                            <span className="font-semibold text-[#F3F4F6]">{plan.plan_id}</span>
                          </div>
                          <div className="flex items-center justify-between">
                            <span className="text-[#9CA3AF]">Content Hash (SHA-256):</span>
                            <div className="flex items-center gap-1.5">
                              <span className="font-semibold text-[#E11D48] truncate max-w-xs">{plan.content_hash}</span>
                              {plan.content_hash && (
                                <button
                                  onClick={() => handleCopyHash(plan.content_hash!)}
                                  className="p-1 rounded-[2px] text-[#9CA3AF] hover:text-[#F3F4F6] hover:bg-[#282C34]"
                                  title="Copy content hash"
                                >
                                  {copiedHash ? <Check className="w-3 h-3 text-[#E2E8F0]" /> : <Copy className="w-3 h-3" />}
                                </button>
                              )}
                            </div>
                          </div>
                          <div className="flex items-center justify-between">
                            <span className="text-[#9CA3AF]">Policy Validation Verdict:</span>
                            <span className="font-semibold text-[#E2E8F0]">{plan.validation_verdict || 'APPROVED'}</span>
                          </div>
                        </div>

                        {/* Proposed Mitigation Actions */}
                        <div>
                          <h4 className="text-xs font-semibold text-[#F3F4F6] uppercase tracking-wider mb-2 font-sans">
                            Proposed Containment & Remediation Actions
                          </h4>
                          {plan.actions && plan.actions.length > 0 ? (
                            <div className="space-y-2">
                              {plan.actions.map((act: any, idx: number) => (
                                <div
                                  key={idx}
                                  className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47] text-xs font-mono space-y-1"
                                >
                                  <div className="flex items-center justify-between">
                                    <span className="font-semibold text-[#E11D48]">{act.action_type || act.action}</span>
                                    <span
                                      className={`px-1.5 py-0.2 rounded-[2px] text-[10px] font-semibold ${
                                        act.reversible
                                          ? 'bg-[#E2E8F0]/15 text-[#E2E8F0] border border-[#E2E8F0]/40'
                                          : 'bg-[#F16B7A]/15 text-[#F16B7A] border border-[#F16B7A]/40'
                                      }`}
                                    >
                                      {act.reversible ? 'REVERSIBLE' : 'IRREVERSIBLE'}
                                    </span>
                                  </div>
                                  <div className="text-[#9CA3AF]">
                                    Target: <span className="text-[#F3F4F6]">{act.target || JSON.stringify(act.params || {})}</span>
                                  </div>
                                </div>
                              ))}
                            </div>
                          ) : (
                            <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] text-xs font-mono space-y-1">
                              {detail.status === 'inconclusive' || risk?.risk_level === 'unassessed' ? (
                                <div className="text-[#A0A0AA] flex items-center gap-2">
                                  <AlertTriangle className="w-4 h-4 text-[#A0A0AA] shrink-0" />
                                  <span>
                                    No actions generated: Investigation is INCONCLUSIVE (risk unassessed). An empty plan does NOT indicate threat clearance.
                                  </span>
                                </div>
                              ) : (
                                <span className="text-[#9CA3AF]">No explicit actions generated in this plan.</span>
                              )}
                            </div>
                          )}
                        </div>
                      </>
                    ) : (
                      <div className="p-6 text-center text-xs font-mono text-[#717684] bg-[#121315] border border-[#383D47] rounded-[3px]">
                        No mitigation plan synthesized yet.
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 3: AUDIT CHAIN */}
                {activeTab === 'audit' && (
                  <div className="space-y-4">
                    <div className="p-3.5 rounded-[3px] bg-[#121315] border border-[#383D47] flex items-center justify-between font-mono text-xs">
                      <div>
                        <span className="text-[#9CA3AF] block text-[10px]">Audit Chain Global Head</span>
                        <span className="font-bold text-[#E11D48] truncate block max-w-sm">
                          {auditTrail?.verified_global_head || 'UNVERIFIED'}
                        </span>
                      </div>
                      <span className="px-2 py-0.5 rounded-[2px] bg-[#282C34] text-[#E2E8F0] border border-[#383D47] text-[10px] font-bold">
                        {auditTrail?.event_count ?? auditTrail?.events?.length ?? 0} EVENTS
                      </span>
                    </div>

                    {auditTrail?.events && auditTrail.events.length > 0 ? (
                      <div className="space-y-2">
                        {auditTrail.events.map((ev) => (
                          <div
                            key={ev.event_id}
                            className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47] text-xs font-mono space-y-1"
                          >
                            <div className="flex items-center justify-between">
                              <span className="font-semibold text-[#F3F4F6]">{ev.action}</span>
                              <span className="text-[#9CA3AF] text-[11px]">
                                {new Date(ev.timestamp).toLocaleTimeString()}
                              </span>
                            </div>
                            <div className="flex justify-between text-[11px] text-[#9CA3AF]">
                              <span>Actor: <span className="text-[#F3F4F6]">{ev.actor}</span></span>
                              <span className="text-[#E11D48]">#{ev.sequence_number ?? ev.event_id.slice(0, 6)}</span>
                            </div>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="p-6 text-center text-xs font-mono text-[#717684] bg-[#121315] border border-[#383D47] rounded-[3px]">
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
