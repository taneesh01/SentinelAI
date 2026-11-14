import React, { useState, useEffect } from 'react';
import { X, ShieldAlert, CheckSquare, Terminal, FileText, Clock, AlertTriangle, Layers, Copy, Check } from 'lucide-react';
import { api } from '../services/api';
import { InvestigationDetail, InvestigationAuditTrail } from '../types/api';
import { StatusBadge } from './StatusBadge';
import { RiskBadge } from './RiskBadge';
import { JsonViewer } from './JsonViewer';

interface InvestigationDrawerProps {
  investigationId: string | null;
  isOpen?: boolean;
  onClose: () => void;
  onOpenApprovalModal?: (investigationId: string, plan: any) => void;
  onInvestigationUpdated?: () => void;
  canApprove?: boolean;
}

export const InvestigationDrawer: React.FC<InvestigationDrawerProps> = ({
  investigationId,
  isOpen = true,
  onClose,
  onOpenApprovalModal,
  onInvestigationUpdated: _onInvestigationUpdated,
  canApprove = false,
}) => {
  const [activeTab, setActiveTab] = useState<'overview' | 'plan' | 'audit' | 'raw'>('overview');
  const [detail, setDetail] = useState<InvestigationDetail | null>(null);
  const [auditTrail, setAuditTrail] = useState<InvestigationAuditTrail | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState(false);

  useEffect(() => {
    if (!investigationId) {
      setDetail(null);
      setAuditTrail(null);
      return;
    }

    let isMounted = true;
    const fetchDetails = async () => {
      setIsLoading(true);
      setError(null);
      try {
        const [invData, auditData] = await Promise.all([
          api.getInvestigation(investigationId),
          api.getAuditTrail(investigationId).catch(() => null),
        ]);
        if (isMounted) {
          setDetail(invData);
          setAuditTrail(auditData);
        }
      } catch (err: any) {
        if (isMounted) {
          setError(err.message || 'Failed to load investigation details.');
        }
      } finally {
        if (isMounted) setIsLoading(false);
      }
    };

    fetchDetails();
    return () => {
      isMounted = false;
    };
  }, [investigationId]);

  if (!investigationId || !isOpen) return null;

  const handleCopyId = () => {
    navigator.clipboard.writeText(investigationId);
    setCopiedId(true);
    setTimeout(() => setCopiedId(false), 2000);
  };

  const vals = detail?.values || {};
  const plan = vals.response_plan;
  const risk = vals.risk_assessment;
  const isPending = detail?.next?.includes('approval_gate') || detail?.next_nodes?.includes('approval_gate');

  return (
    <div className="fixed inset-0 z-50 overflow-hidden bg-slate-950/70 backdrop-blur-sm animate-fadeIn">
      <div className="absolute inset-y-0 right-0 max-w-full flex pl-10">
        <div className="w-screen max-w-3xl bg-soc-surface border-l border-slate-700 shadow-2xl flex flex-col">
          {/* Drawer Header */}
          <div className="px-6 py-4 border-b border-slate-700 bg-slate-900/60 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded bg-blue-500/10 text-blue-400 border border-blue-500/30">
                <Terminal className="w-5 h-5" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-sm font-semibold text-white">{investigationId}</span>
                  <button
                    onClick={handleCopyId}
                    className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
                    title="Copy Investigation ID"
                  >
                    {copiedId ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  </button>
                  <StatusBadge
                    status={detail?.status || 'pending_approval'}
                    hasPendingApproval={isPending}
                  />
                </div>
                <div className="text-xs text-slate-400 mt-0.5">
                  Event: <span className="font-mono text-slate-200">{vals.event_type || 'Unknown'}</span>
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2">
              {isPending && canApprove && onOpenApprovalModal && plan && (
                <button
                  onClick={() => onOpenApprovalModal(investigationId, plan)}
                  className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold flex items-center gap-1.5 shadow-sm transition-colors"
                >
                  <CheckSquare className="w-3.5 h-3.5" />
                  Review & Decide
                </button>
              )}
              <button
                onClick={onClose}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
                aria-label="Close details"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
          </div>

          {/* Navigation Tabs */}
          <div className="flex border-b border-slate-700 px-6 bg-slate-900/40 font-mono text-xs">
            <button
              onClick={() => setActiveTab('overview')}
              className={`py-3 px-3 border-b-2 font-medium flex items-center gap-1.5 transition-colors ${
                activeTab === 'overview'
                  ? 'border-blue-500 text-blue-400'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Layers className="w-4 h-4" />
              Overview & Evidence
            </button>
            <button
              onClick={() => setActiveTab('plan')}
              className={`py-3 px-3 border-b-2 font-medium flex items-center gap-1.5 transition-colors ${
                activeTab === 'plan'
                  ? 'border-blue-500 text-blue-400'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <ShieldAlert className="w-4 h-4" />
              Response Plan
            </button>
            <button
              onClick={() => setActiveTab('audit')}
              className={`py-3 px-3 border-b-2 font-medium flex items-center gap-1.5 transition-colors ${
                activeTab === 'audit'
                  ? 'border-blue-500 text-blue-400'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <FileText className="w-4 h-4" />
              Audit Chain ({auditTrail?.event_count || 0})
            </button>
            <button
              onClick={() => setActiveTab('raw')}
              className={`py-3 px-3 border-b-2 font-medium flex items-center gap-1.5 transition-colors ${
                activeTab === 'raw'
                  ? 'border-blue-500 text-blue-400'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Terminal className="w-4 h-4" />
              Raw State
            </button>
          </div>

          {/* Drawer Body */}
          <div className="flex-1 overflow-y-auto p-6 space-y-6">
            {isLoading ? (
              <div className="py-12 flex flex-col items-center justify-center text-slate-400 space-y-2">
                <div className="w-6 h-6 border-2 border-blue-500 border-t-transparent rounded-full animate-spin"></div>
                <span className="text-xs font-mono">Loading investigation snapshot...</span>
              </div>
            ) : error ? (
              <div className="p-4 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-xs font-mono">
                {error}
              </div>
            ) : !detail ? (
              <div className="text-center py-12 text-slate-400 text-xs">No snapshot data found.</div>
            ) : (
              <>
                {/* TAB 1: OVERVIEW & EVIDENCE */}
                {activeTab === 'overview' && (
                  <div className="space-y-6">
                    {/* Key Attributes Grid */}
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                      <div className="p-3 rounded-lg bg-slate-900/50 border border-slate-700/60">
                        <span className="text-[11px] font-mono text-slate-400 uppercase">Risk Level</span>
                        <div className="mt-1">
                          <RiskBadge riskLevel={risk?.risk_level || 'unassigned'} riskScore={risk?.risk_score} />
                        </div>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-900/50 border border-slate-700/60">
                        <span className="text-[11px] font-mono text-slate-400 uppercase">Status</span>
                        <div className="mt-1">
                          <StatusBadge status={detail.status} hasPendingApproval={isPending} />
                        </div>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-900/50 border border-slate-700/60">
                        <span className="text-[11px] font-mono text-slate-400 uppercase">Conflict Flag</span>
                        <div className="mt-1 font-mono text-sm font-semibold text-slate-200">
                          {risk?.conflict_flag ? (
                            <span className="text-amber-400 flex items-center gap-1">
                              <AlertTriangle className="w-3.5 h-3.5" /> Conflict
                            </span>
                          ) : (
                            <span className="text-slate-400">None</span>
                          )}
                        </div>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-900/50 border border-slate-700/60">
                        <span className="text-[11px] font-mono text-slate-400 uppercase">Next Graph Node</span>
                        <div className="mt-1 font-mono text-xs text-blue-400 font-semibold truncate">
                          {detail.next?.join(', ') || 'Terminal (End)'}
                        </div>
                      </div>
                    </div>

                    {/* Trigger Event & Observables */}
                    <div className="rounded-lg border border-slate-700 bg-slate-900/40 p-4">
                      <h4 className="text-xs font-semibold text-white uppercase tracking-wider mb-2 flex items-center gap-2">
                        <Clock className="w-4 h-4 text-blue-400" />
                        Trigger Observables
                      </h4>
                      <div className="text-xs font-mono space-y-1.5 text-slate-300">
                        {vals.raw_payload ? (
                          <div className="grid grid-cols-2 gap-2 mt-2">
                            {Object.entries(vals.raw_payload).map(([k, v]) => (
                              <div key={k} className="p-2 rounded bg-slate-800/60 border border-slate-700/60">
                                <span className="text-slate-400 text-[11px] block">{k}</span>
                                <span className="font-semibold text-slate-100 break-all">{String(v)}</span>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <span className="text-slate-400">No raw observables recorded.</span>
                        )}
                      </div>
                    </div>

                    {/* Agent Findings & Synthesis */}
                    <div className="rounded-lg border border-slate-700 bg-slate-900/40 p-4">
                      <h4 className="text-xs font-semibold text-white uppercase tracking-wider mb-3">
                        Autonomous Specialist Agent Findings
                      </h4>
                      {vals.findings && vals.findings.length > 0 ? (
                        <div className="space-y-2">
                          {vals.findings.map((f: any, idx: number) => (
                            <div key={idx} className="p-3 rounded bg-slate-800/50 border border-slate-700/70 text-xs">
                              <div className="flex items-center justify-between font-mono mb-1">
                                <span className="font-semibold text-blue-400">{f.specialist || f.agent || `Specialist ${idx + 1}`}</span>
                                <span className="text-slate-400 text-[11px]">{f.confidence ? `Confidence: ${(f.confidence * 100).toFixed(0)}%` : ''}</span>
                              </div>
                              <p className="text-slate-300">{f.summary || f.finding || JSON.stringify(f)}</p>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <div className="text-xs text-slate-400 font-mono">
                          {risk?.recommendations?.length ? (
                            <ul className="list-disc pl-4 space-y-1 text-slate-300">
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
                  </div>
                )}

                {/* TAB 2: RESPONSE PLAN & ACTIONS */}
                {activeTab === 'plan' && (
                  <div className="space-y-6">
                    {plan ? (
                      <>
                        <div className="p-4 rounded-lg bg-slate-900/50 border border-slate-700 space-y-2 font-mono text-xs">
                          <div className="flex items-center justify-between">
                            <span className="text-slate-400">Plan Identifier:</span>
                            <span className="font-semibold text-white">{plan.plan_id}</span>
                          </div>
                          <div className="flex items-center justify-between">
                            <span className="text-slate-400">Content Hash (SHA-256):</span>
                            <span className="font-semibold text-blue-400 truncate max-w-xs">{plan.content_hash}</span>
                          </div>
                          <div className="flex items-center justify-between">
                            <span className="text-slate-400">Policy Validation Verdict:</span>
                            <span className="font-semibold text-emerald-400">{plan.validation_verdict || 'APPROVED'}</span>
                          </div>
                          {plan.valid_until && (
                            <div className="flex items-center justify-between">
                              <span className="text-slate-400">Valid Until:</span>
                              <span className="text-amber-400">{new Date(plan.valid_until).toLocaleString()}</span>
                            </div>
                          )}
                        </div>

                        <div>
                          <h4 className="text-xs font-semibold text-white uppercase tracking-wider mb-3">
                            Proposed Actions ({plan.actions?.length || 0})
                          </h4>
                          <div className="space-y-3">
                            {plan.actions?.map((act: any, idx: number) => (
                              <div key={idx} className="p-4 rounded-lg bg-slate-900/60 border border-slate-700 space-y-2 text-xs">
                                <div className="flex items-center justify-between font-mono">
                                  <span className="font-bold text-blue-400">
                                    Action #{act.action_index !== undefined ? act.action_index : idx + 1}: {act.action_type}
                                  </span>
                                  <span className="px-2 py-0.5 rounded bg-slate-800 text-[11px] text-slate-300 border border-slate-700">
                                    {act.action_class}
                                  </span>
                                </div>
                                <div className="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-300">
                                  <div>
                                    <span className="text-slate-500">Namespace: </span>
                                    <span className="text-slate-200">{act.target_namespace}</span>
                                  </div>
                                  <div>
                                    <span className="text-slate-500">Targets: </span>
                                    <span className="text-amber-300 font-semibold">{act.targets?.join(', ') || 'N/A'}</span>
                                  </div>
                                </div>
                                <div className="pt-2 border-t border-slate-800 text-slate-300">
                                  <span className="text-slate-400 block text-[11px] font-mono">Rationale:</span>
                                  <p className="mt-0.5 italic">{act.rationale}</p>
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      </>
                    ) : (
                      <div className="py-12 text-center text-slate-400 text-xs font-mono">
                        No response plan generated for this investigation.
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 3: AUDIT TRAIL */}
                {activeTab === 'audit' && (
                  <div className="space-y-4">
                    {auditTrail && (
                      <div className="p-3 rounded-lg bg-slate-900/50 border border-slate-700 text-xs font-mono flex items-center justify-between">
                        <span className="text-slate-400">Verified Global Chain Head:</span>
                        <span className="text-emerald-400 font-semibold truncate max-w-sm">
                          {auditTrail.verified_global_head}
                        </span>
                      </div>
                    )}

                    {auditTrail && auditTrail.events.length > 0 ? (
                      <div className="relative pl-6 space-y-4 before:absolute before:left-2 before:top-2 before:bottom-2 before:w-0.5 before:bg-slate-700">
                        {auditTrail.events.map((ev) => (
                          <div key={ev.event_id} className="relative group text-xs">
                            <div className="absolute -left-6 top-1 w-2.5 h-2.5 rounded-full bg-blue-500 ring-4 ring-soc-surface"></div>
                            <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-700 space-y-1">
                              <div className="flex items-center justify-between font-mono">
                                <span className="font-semibold text-white">{ev.event_type}</span>
                                <span className="text-[11px] text-slate-400">{new Date(ev.timestamp).toLocaleTimeString()}</span>
                              </div>
                              <div className="flex items-center gap-2 text-[11px] font-mono text-slate-400">
                                <span>Seq #{ev.sequence_number}</span>
                                <span>•</span>
                                <span>Component: {ev.component}</span>
                                <span>•</span>
                                <span className={ev.outcome === 'SUCCESS' ? 'text-emerald-400' : 'text-amber-400'}>
                                  {ev.outcome}
                                </span>
                              </div>
                              {ev.payload && Object.keys(ev.payload).length > 0 && (
                                <div className="mt-2 pt-2 border-t border-slate-800">
                                  <JsonViewer data={ev.payload} title={`Payload: ${ev.event_type}`} initialExpanded={false} />
                                </div>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="py-12 text-center text-slate-400 text-xs font-mono">
                        No audit events recorded for this investigation.
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 4: RAW JSON STATE */}
                {activeTab === 'raw' && (
                  <div className="space-y-4">
                    <JsonViewer data={detail} title={`Snapshot State: ${investigationId}`} />
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default InvestigationDrawer;
