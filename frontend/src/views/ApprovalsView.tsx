import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  Clock,
  CheckCircle,
  XCircle,
  AlertTriangle,
  RefreshCw,
  ExternalLink,
  Shield,
  FileCheck
} from 'lucide-react';
import { api } from '../services/api';
import { PendingApprovalItem, ApprovalDecisionRequest } from '../types/api';
import { useAuth } from '../context/AuthContext';
import RiskBadge from '../components/RiskBadge';
import ApprovalModal from '../components/ApprovalModal';

interface ApprovalsViewProps {
  onSelectInvestigation: (id: string) => void;
}

export const ApprovalsView: React.FC<ApprovalsViewProps> = ({
  onSelectInvestigation,
}) => {
  const { hasRole } = useAuth();
  const isApprover = hasRole('security_approver', 'administrator');

  const [items, setItems] = useState<PendingApprovalItem[]>([]);
  const [total, setTotal] = useState(0);
  const [limit] = useState(20);
  const [offset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Modal state
  const [activeItem, setActiveItem] = useState<PendingApprovalItem | null>(null);
  const [modalMode, setModalMode] = useState<'approve' | 'reject'>('approve');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const fetchApprovals = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);

    try {
      const resp = await api.getPendingApprovals(limit, offset);
      setItems(resp.items);
      setTotal(resp.total);
      setError(null);
    } catch (err: any) {
      console.error('Failed to fetch pending approvals:', err);
      setError(err?.message || 'Failed to retrieve pending approvals queue');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [limit, offset]);

  useEffect(() => {
    fetchApprovals();
    const interval = setInterval(() => fetchApprovals(false), 8000);
    return () => clearInterval(interval);
  }, [fetchApprovals]);

  const handleOpenAction = (item: PendingApprovalItem, mode: 'approve' | 'reject') => {
    setActiveItem(item);
    setModalMode(mode);
  };

  const handleConfirmDecision = async (req: ApprovalDecisionRequest) => {
    if (!activeItem) return;
    setIsSubmitting(true);
    setActionSuccess(null);

    try {
      if (modalMode === 'approve') {
        await api.approveInvestigation(activeItem.investigation_id, req);
        setActionSuccess(`Investigation ${activeItem.investigation_id} approved. Execution resumed.`);
      } else {
        await api.rejectInvestigation(activeItem.investigation_id, req);
        setActionSuccess(`Investigation ${activeItem.investigation_id} rejected. Execution aborted.`);
      }
      setActiveItem(null);
      await fetchApprovals(true);
    } catch (err: any) {
      console.error('Failed to submit approval decision:', err);
      throw err;
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-amber-500" />
              Human Approval Queue
            </h1>
            <span className="px-2.5 py-0.5 rounded-full bg-amber-500/20 text-amber-300 text-xs font-mono font-bold">
              {total} Pending
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Deterministic Phase 7/8 policy gate: consequential remediation actions require explicit operator authorization before execution.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {!isApprover && (
            <span className="text-xs text-amber-400 bg-amber-950/40 border border-amber-800/60 px-2.5 py-1 rounded-lg">
              Read-Only: Requires Approver Role
            </span>
          )}
          <button
            onClick={() => fetchApprovals(true)}
            disabled={refreshing || loading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800/60 hover:bg-slate-700/60 text-slate-300 text-xs font-medium transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {actionSuccess && (
        <div className="p-3.5 bg-emerald-950/50 border border-emerald-800/60 rounded-xl text-xs text-emerald-300 flex items-center gap-2">
          <CheckCircle className="w-4 h-4 shrink-0 text-emerald-400" />
          <span>{actionSuccess}</span>
        </div>
      )}

      {error && (
        <div className="p-3.5 bg-rose-950/50 border border-rose-800/60 rounded-xl text-xs text-rose-300 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Main Review Cards */}
      {loading && items.length === 0 ? (
        <div className="flex flex-col items-center justify-center py-20 text-slate-400">
          <RefreshCw className="w-6 h-6 animate-spin text-amber-500 mb-2" />
          <p className="text-xs">Loading pending approval queue...</p>
        </div>
      ) : items.length === 0 ? (
        <div className="bg-slate-900/40 border border-slate-800 rounded-2xl p-12 text-center space-y-3">
          <div className="w-12 h-12 rounded-full bg-slate-800/80 flex items-center justify-center mx-auto text-emerald-400">
            <FileCheck className="w-6 h-6" />
          </div>
          <h2 className="text-sm font-bold text-white">Approval Queue Clear</h2>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            All proposed remediation plans have been reviewed or auto-executed within baseline policy limits. No investigations are currently halted at the human approval gate.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {items.map((item) => (
            <div
              key={item.investigation_id}
              className="bg-slate-900/70 border border-amber-900/30 hover:border-amber-600/40 rounded-xl p-5 shadow-lg shadow-black/20 transition-all space-y-4"
            >
              {/* Card Header */}
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-800">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-amber-500/10 border border-amber-500/20 text-amber-400 shrink-0">
                    <Clock className="w-5 h-5 animate-pulse" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-bold text-white">
                        {item.investigation_id}
                      </span>
                      <RiskBadge level={item.risk_level} score={item.risk_score} size="sm" />
                    </div>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Escalated {new Date(item.escalated_at || item.created_at).toLocaleString()}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => onSelectInvestigation(item.investigation_id)}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800/60 hover:bg-slate-700 text-slate-300 text-xs font-medium transition-colors"
                  >
                    Inspect Evidence <ExternalLink className="w-3.5 h-3.5" />
                  </button>

                  <button
                    onClick={() => handleOpenAction(item, 'reject')}
                    disabled={!isApprover}
                    className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg border border-rose-800/60 bg-rose-950/40 hover:bg-rose-900/40 text-rose-300 text-xs font-semibold disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    Reject
                  </button>

                  <button
                    onClick={() => handleOpenAction(item, 'approve')}
                    disabled={!isApprover}
                    className="flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold disabled:opacity-40 disabled:cursor-not-allowed shadow-md shadow-emerald-950 transition-colors"
                  >
                    <CheckCircle className="w-3.5 h-3.5" />
                    Approve Plan
                  </button>
                </div>
              </div>

              {/* Proposed Actions Table */}
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-2">
                  Proposed Consequential Actions ({item.proposed_actions?.length || 0})
                </div>

                {(!item.proposed_actions || item.proposed_actions.length === 0) ? (
                  <div className="text-xs text-slate-500 italic p-2 bg-slate-950/40 rounded border border-slate-800">
                    No individual action details attached. Plan requires full sign-off.
                  </div>
                ) : (
                  <div className="border border-slate-800 rounded-lg overflow-hidden bg-slate-950/40">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-950/80 border-b border-slate-800 text-slate-400 font-semibold uppercase tracking-wider">
                        <tr>
                          <th className="py-2 px-3">Action Type</th>
                          <th className="py-2 px-3">Target Entity</th>
                          <th className="py-2 px-3">Risk Assessment</th>
                          <th className="py-2 px-3">Rollback Capability</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {item.proposed_actions.map((act, idx) => (
                          <tr key={idx} className="hover:bg-slate-800/20">
                            <td className="py-2 px-3 font-mono font-medium text-amber-300">
                              {act.action_type || act.action || 'remediation_step'}
                            </td>
                            <td className="py-2 px-3 font-mono text-slate-300">
                              {act.target || act.entity || 'system_perimeter'}
                            </td>
                            <td className="py-2 px-3 text-slate-300">
                              <span className="px-1.5 py-0.5 rounded bg-slate-800 font-mono text-[11px]">
                                {act.risk_score ? `Score: ${act.risk_score}` : 'High Impact'}
                              </span>
                            </td>
                            <td className="py-2 px-3">
                              {act.reversible !== false ? (
                                <span className="text-emerald-400 font-medium">Reversible</span>
                              ) : (
                                <span className="text-rose-400 font-medium">Irreversible</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Policy Evaluation Notice */}
              <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800 flex items-center justify-between text-xs text-slate-400">
                <div className="flex items-center gap-2">
                  <Shield className="w-3.5 h-3.5 text-blue-400 shrink-0" />
                  <span>
                    Deterministic gate: Actions halted by Phase 7 Policy Engine threshold rule (Confidence: 0.95+ required).
                  </span>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  checkpoint: langgraph_approval_gate
                </span>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Confirmation Modal */}
      {activeItem && (
        <ApprovalModal
          isOpen={!!activeItem}
          investigationId={activeItem.investigation_id}
          mode={modalMode}
          proposedActions={activeItem.proposed_actions || []}
          onClose={() => setActiveItem(null)}
          onConfirm={handleConfirmDecision}
          isSubmitting={isSubmitting}
        />
      )}
    </div>
  );
};

export default ApprovalsView;
