import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  CheckCircle,
  AlertTriangle,
  RefreshCw,
  ExternalLink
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
  const limit = 20;
  const offset = 0;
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
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-3 border-b border-[#394339]">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="p-1.5 rounded-[3px] bg-[#263027] border border-[#E9A34A]/40 text-[#E9A34A]">
              <ShieldAlert className="w-4 h-4 text-[#E9A34A]" />
            </div>
            <h1 className="text-lg font-bold tracking-tight text-[#E9EFE3] font-sans">
              Human Approval Queue
            </h1>
            <span className="text-xs font-mono font-semibold px-2 py-0.5 rounded-[2px] bg-[#E9A34A]/15 text-[#E9A34A] border border-[#E9A34A]/40">
              {total} Requiring Action
            </span>
          </div>
          <p className="text-xs text-[#A0AA9F] mt-1 font-mono">
            Phase 8 Deterministic Checkpoint: High-risk autonomous remediation holds for cryptographic human operator signature.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => fetchApprovals(true)}
            disabled={refreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] bg-[#263027] border border-[#394339] text-[#A0AA9F] hover:text-[#E9EFE3] hover:bg-[#222B23] text-xs font-mono transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-[#C4E36C]' : ''}`} />
            <span>Refresh Queue</span>
          </button>
        </div>
      </div>

      {/* Policy Warning Banner */}
      <div className="p-3.5 rounded-[4px] bg-[#E9A34A]/10 border border-[#E9A34A]/40 text-xs font-mono text-[#E9A34A] flex items-start gap-3">
        <AlertTriangle className="w-4 h-4 text-[#E9A34A] shrink-0 mt-0.5" />
        <div className="space-y-1">
          <span className="font-bold block font-sans">Standing SOC Rule: LLMs reason, deterministic code enforces</span>
          <p className="text-[11px] text-[#E9EFE3]/80 font-sans leading-relaxed">
            Every containment action (host isolation, IP blocking, token revocation) must pass through the deterministic policy engine.
            Decisions are recorded into the tamper-evident SHA-256 ledger with operator credentials.
          </p>
        </div>
      </div>

      {actionSuccess && (
        <div className="p-3 rounded-[3px] bg-[#68B99A]/10 border border-[#68B99A]/40 text-[#68B99A] text-xs font-mono flex items-center justify-between">
          <div className="flex items-center gap-2">
            <CheckCircle className="w-4 h-4" />
            <span>{actionSuccess}</span>
          </div>
          <button onClick={() => setActionSuccess(null)} className="text-[#A0AA9F] hover:text-[#E9EFE3]">Dismiss</button>
        </div>
      )}

      {error && (
        <div className="p-3 rounded-[3px] bg-[#F06464]/10 border border-[#F06464]/40 text-[#F06464] text-xs font-mono">
          {error}
        </div>
      )}

      {/* Main Approval Cards List */}
      {loading ? (
        <div className="py-20 text-center text-xs font-mono text-[#A0AA9F] flex flex-col items-center justify-center gap-2">
          <RefreshCw className="w-5 h-5 animate-spin text-[#C4E36C]" />
          <span>Polling human approval queue...</span>
        </div>
      ) : items.length === 0 ? (
        <div className="p-12 text-center text-xs font-mono text-[#A0AA9F] bg-[#191F1A] border border-[#394339] rounded-[4px] space-y-2">
          <CheckCircle className="w-6 h-6 text-[#68B99A] mx-auto" />
          <p className="font-bold text-[#E9EFE3]">No Investigations Awaiting Approval</p>
          <p className="text-[11px] text-[#6C776B]">All active incidents have completed or are progressing autonomously.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <div
              key={item.investigation_id}
              className="rounded-[4px] bg-[#191F1A] border border-[#394339] hover:border-[#546354] p-4 transition-colors space-y-3"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-[#252D26] pb-3">
                <div className="flex items-center gap-3 flex-wrap">
                  <button
                    onClick={() => onSelectInvestigation(item.investigation_id)}
                    className="font-mono text-sm font-bold text-[#E9EFE3] hover:text-[#C4E36C]"
                  >
                    {item.investigation_id}
                  </button>
                  <RiskBadge level={item.risk_level} score={item.risk_score} size="sm" />
                  <span className="text-[11px] font-mono text-[#A0AA9F]">
                    Plan: <span className="text-[#8CB8D8]">{item.plan_id}</span>
                  </span>
                </div>

                <div className="text-[11px] font-mono text-[#6C776B]">
                  Halted: {new Date(item.created_at).toLocaleTimeString()}
                </div>
              </div>

              {/* Action summary and impact tags */}
              <div className="space-y-2">
                <div className="text-xs text-[#E9EFE3] font-sans">
                  {item.actions_summary && item.actions_summary.length > 0 ? (
                    <div className="flex items-center gap-1.5 flex-wrap">
                      {item.actions_summary.map((act, idx) => (
                        <span key={idx} className="px-1.5 py-0.5 rounded-[2px] bg-[#263027] border border-[#394339] text-[11px] font-mono text-[#E9EFE3]">
                          {act.action_type || act.action || 'containment_action'}
                          {act.reversible !== undefined && (
                            <span className={`ml-1 text-[9px] ${act.reversible ? 'text-[#68B99A]' : 'text-[#E9A34A]'}`}>
                              ({act.reversible ? 'rev' : 'irrev'})
                            </span>
                          )}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <span>Autonomous containment actions proposed by specialist agents.</span>
                  )}
                </div>

                <div className="flex items-center gap-3 text-xs font-mono text-[#A0AA9F] flex-wrap">
                  <span>SHA-256: <span className="text-[#C4E36C] truncate max-w-xs">{item.content_hash}</span></span>
                </div>
              </div>

              {/* Operator Decision Actions */}
              <div className="flex items-center justify-between gap-3 pt-2 border-t border-[#252D26]">
                <button
                  onClick={() => onSelectInvestigation(item.investigation_id)}
                  className="px-2.5 py-1.5 rounded-[3px] bg-[#263027] hover:bg-[#222B23] border border-[#394339] text-[#E9EFE3] text-xs font-mono transition-colors flex items-center gap-1.5"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>Inspect Evidence & Graph</span>
                </button>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => handleOpenAction(item, 'reject')}
                    disabled={!isApprover}
                    className="px-3 py-1.5 rounded-[3px] bg-[#111512] hover:bg-[#222B23] border border-[#F06464]/50 text-[#F06464] text-xs font-sans font-semibold transition-colors disabled:opacity-40"
                    title={!isApprover ? 'Requires security_approver role' : 'Reject proposed response plan'}
                  >
                    Reject Plan
                  </button>

                  <button
                    onClick={() => handleOpenAction(item, 'approve')}
                    disabled={!isApprover}
                    className="px-4 py-1.5 rounded-[3px] bg-[#C4E36C] hover:bg-[#D4EE85] text-[#111512] text-xs font-sans font-semibold transition-colors disabled:opacity-40"
                    title={!isApprover ? 'Requires security_approver role' : 'Authorize and execute response plan'}
                  >
                    Approve & Execute
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Decision Modal */}
      {activeItem && (
        <ApprovalModal
          isOpen={true}
          investigationId={activeItem.investigation_id}
          mode={modalMode}
          plan={{
            plan_id: activeItem.plan_id,
            content_hash: activeItem.content_hash,
          }}
          onClose={() => setActiveItem(null)}
          onConfirm={handleConfirmDecision}
          isSubmitting={isSubmitting}
        />
      )}
    </div>
  );
};

export default ApprovalsView;
