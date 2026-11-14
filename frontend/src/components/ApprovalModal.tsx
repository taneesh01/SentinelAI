import React, { useState } from 'react';
import { X, ShieldAlert, CheckCircle, XCircle, AlertTriangle, UserCheck } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { ApprovalDecisionRequest, ActionSummary } from '../types/api';

interface ApprovalModalProps {
  isOpen: boolean;
  investigationId: string | null;
  mode?: 'approve' | 'reject';
  plan?: {
    plan_id: string;
    content_hash: string;
    actions?: any[];
  } | null;
  _proposedActions?: ActionSummary[];
  proposedActions?: ActionSummary[];
  onClose: () => void;
  onSuccess?: () => void;
  onConfirm?: (req: ApprovalDecisionRequest) => Promise<void>;
  isSubmitting?: boolean;
}

export const ApprovalModal: React.FC<ApprovalModalProps> = ({
  isOpen,
  investigationId,
  mode = 'approve',
  plan,
  onClose,
  onSuccess,
  onConfirm,
  isSubmitting: externalSubmitting = false,
}) => {
  const { user } = useAuth();
  const [decision, setDecision] = useState<'APPROVED' | 'REJECTED'>(
    mode === 'reject' ? 'REJECTED' : 'APPROVED'
  );
  const [comment, setComment] = useState('');
  const [internalSubmitting, setInternalSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isSubmitting = externalSubmitting || internalSubmitting;

  if (!isOpen || !investigationId) return null;

  const planId = plan?.plan_id || 'plan_auto_assigned';
  const contentHash = plan?.content_hash || 'hash_verified';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setInternalSubmitting(true);
    setError(null);

    const req: ApprovalDecisionRequest = {
      decision,
      plan_id: planId,
      content_hash: contentHash,
      reviewer_comment:
        comment.trim() ||
        (decision === 'APPROVED' ? 'Approved by operator via SOC console' : 'Rejected by operator via SOC console'),
    };

    try {
      if (onConfirm) {
        await onConfirm(req);
      } else {
        await api.decideApproval(investigationId, req);
      }
      if (onSuccess) onSuccess();
      onClose();
    } catch (err: any) {
      setError(err?.message || 'Failed to submit approval decision.');
    } finally {
      setInternalSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-fadeIn">
      <div className="w-full max-w-lg bg-slate-900 border border-slate-700 rounded-xl shadow-2xl overflow-hidden text-slate-200">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-700 bg-slate-950/60 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5 text-amber-400" />
            <h3 className="font-semibold text-white text-sm">Human Approval Gate</h3>
          </div>
          <button
            onClick={onClose}
            disabled={isSubmitting}
            className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {error && (
            <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-xs font-mono">
              {error}
            </div>
          )}

          {/* Context Info */}
          <div className="p-3 rounded-lg bg-slate-950/50 border border-slate-800 font-mono text-xs space-y-1.5">
            <div className="flex justify-between">
              <span className="text-slate-400">Investigation:</span>
              <span className="text-white font-semibold">{investigationId}</span>
            </div>
            {plan?.plan_id && (
              <div className="flex justify-between">
                <span className="text-slate-400">Plan ID:</span>
                <span className="text-blue-400">{plan.plan_id}</span>
              </div>
            )}
            {plan?.content_hash && (
              <div className="flex justify-between">
                <span className="text-slate-400">Content Hash:</span>
                <span className="text-slate-300 truncate max-w-[240px]">{plan.content_hash}</span>
              </div>
            )}
            <div className="flex justify-between">
              <span className="text-slate-400">Reviewer ID:</span>
              <span className="text-emerald-400 flex items-center gap-1">
                <UserCheck className="w-3.5 h-3.5" />
                {user?.username} ({user?.role})
              </span>
            </div>
          </div>

          {/* Decision Selection */}
          <div className="space-y-2">
            <label className="block text-xs font-semibold text-white uppercase tracking-wider">
              Consequential Decision
            </label>
            <div className="grid grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setDecision('APPROVED')}
                disabled={isSubmitting}
                className={`flex items-center justify-center gap-2 p-3 rounded-lg border text-xs font-semibold transition-all ${
                  decision === 'APPROVED'
                    ? 'bg-emerald-600/20 border-emerald-500 text-emerald-400 ring-1 ring-emerald-500/50'
                    : 'bg-slate-950/40 border-slate-700 text-slate-400 hover:text-slate-200 hover:bg-slate-800'
                }`}
              >
                <CheckCircle className="w-4 h-4" />
                Approve & Execute
              </button>
              <button
                type="button"
                onClick={() => setDecision('REJECTED')}
                disabled={isSubmitting}
                className={`flex items-center justify-center gap-2 p-3 rounded-lg border text-xs font-semibold transition-all ${
                  decision === 'REJECTED'
                    ? 'bg-rose-600/20 border-rose-500 text-rose-400 ring-1 ring-rose-500/50'
                    : 'bg-slate-950/40 border-slate-700 text-slate-400 hover:text-slate-200 hover:bg-slate-800'
                }`}
              >
                <XCircle className="w-4 h-4" />
                Reject Plan
              </button>
            </div>
          </div>

          {/* Decision Warning */}
          <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/20 text-amber-300/90 text-xs flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>
              {decision === 'APPROVED'
                ? 'Consequential actions in the approved plan will execute immediately on an autonomous worker thread.'
                : 'Execution will be skipped and marked rejected. The approval gate checkpoint will be permanently closed.'}
            </span>
          </div>

          {/* Reviewer Comment */}
          <div className="space-y-1.5">
            <label htmlFor="reviewerComment" className="block text-xs font-semibold text-white uppercase tracking-wider">
              Reviewer Audit Justification / Comment
            </label>
            <textarea
              id="reviewerComment"
              rows={3}
              placeholder={
                decision === 'APPROVED'
                  ? 'Approved based on IOC validation and containment necessity...'
                  : 'Rejected due to asset business impact...'
              }
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              disabled={isSubmitting}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 placeholder-slate-400 focus:outline-none focus:border-blue-500"
            />
          </div>

          {/* Footer Controls */}
          <div className="pt-2 flex items-center justify-end gap-3 border-t border-slate-800">
            <button
              type="button"
              onClick={onClose}
              disabled={isSubmitting}
              className="px-4 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 text-xs font-medium text-slate-300 transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isSubmitting}
              className={`px-4 py-2 rounded-lg text-xs font-semibold text-white shadow-sm flex items-center gap-1.5 transition-colors ${
                decision === 'APPROVED' ? 'bg-emerald-600 hover:bg-emerald-500' : 'bg-rose-600 hover:bg-rose-500'
              } disabled:opacity-50`}
            >
              {isSubmitting ? 'Recording Decision...' : decision === 'APPROVED' ? 'Confirm Approval' : 'Confirm Rejection'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default ApprovalModal;
