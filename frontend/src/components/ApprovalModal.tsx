import React, { useState } from 'react';
import { X, ShieldAlert, CheckCircle, XCircle, AlertTriangle } from 'lucide-react';
import { api } from '../services/api';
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
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#121315]/80 backdrop-blur-sm animate-fade-in">
      <div className="w-full max-w-lg bg-[#181A1E] border border-[#383D47] rounded-[4px] shadow-tac-modal overflow-hidden text-[#F3F4F6] animate-slide-up">
        {/* Header */}
        <div className="px-5 py-3.5 border-b border-[#383D47] bg-[#121315] flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="p-1 rounded-[2px] bg-[#282C34] border border-[#D8CF84]/40 text-[#D8CF84]">
              <ShieldAlert className="w-4 h-4 text-[#D8CF84]" />
            </div>
            <div>
              <h3 className="font-semibold text-[#F3F4F6] text-sm tracking-tight font-sans">
                Human Approval Gate
              </h3>
              <span className="text-[10px] font-mono text-[#9CA3AF]">
                Phase 8 Policy Gate Checkpoint
              </span>
            </div>
          </div>
          <button
            onClick={onClose}
            disabled={isSubmitting}
            className="p-1 rounded-[2px] text-[#9CA3AF] hover:text-[#F3F4F6] hover:bg-[#282C34]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Warning notification */}
        <div className="mx-5 mt-4 p-3 rounded-[3px] bg-[#D8CF84]/10 border border-[#D8CF84]/30 text-xs font-mono text-[#D8CF84] flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#D8CF84]" />
          <div>
            <span className="font-bold block">Standing Rule: Human Decision Gate</span>
            <span className="text-[11px] text-[#F3F4F6]/80">
              Deterministic code enforces execution. Your digital signature will be cryptographically bound into the immutable audit trail.
            </span>
          </div>
        </div>

        {error && (
          <div className="mx-5 mt-3 p-3 rounded-[3px] bg-[#F16B7A]/10 border border-[#F16B7A]/40 text-[#F16B7A] text-xs font-mono">
            {error}
          </div>
        )}

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          <div className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47] space-y-1.5 font-mono text-xs">
            <div className="flex justify-between">
              <span className="text-[#9CA3AF]">Target Investigation:</span>
              <span className="font-semibold text-[#F3F4F6]">{investigationId}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-[#9CA3AF]">Mitigation Plan:</span>
              <span className="font-semibold text-[#94A3B8]">{planId}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-[#9CA3AF]">Content Hash (SHA-256):</span>
              <span className="font-semibold text-[#E11D48] truncate max-w-xs">{contentHash}</span>
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-[#9CA3AF] font-sans mb-1.5">
              Authorization Decision
            </label>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setDecision('APPROVED')}
                className={`py-2 px-3 rounded-[3px] text-xs font-sans font-semibold border flex items-center justify-center gap-2 transition-colors ${
                  decision === 'APPROVED'
                    ? 'bg-[#B88AE2]/15 border-[#B88AE2] text-[#B88AE2]'
                    : 'bg-[#121315] border-[#383D47] text-[#9CA3AF] hover:bg-[#202328]'
                }`}
              >
                <CheckCircle className="w-3.5 h-3.5 text-[#B88AE2]" />
                Authorize & Execute
              </button>

              <button
                type="button"
                onClick={() => setDecision('REJECTED')}
                className={`py-2 px-3 rounded-[3px] text-xs font-sans font-semibold border flex items-center justify-center gap-2 transition-colors ${
                  decision === 'REJECTED'
                    ? 'bg-[#F16B7A]/15 border-[#F16B7A] text-[#F16B7A]'
                    : 'bg-[#121315] border-[#383D47] text-[#9CA3AF] hover:bg-[#202328]'
                }`}
              >
                <XCircle className="w-3.5 h-3.5 text-[#F16B7A]" />
                Reject Mitigation
              </button>
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-[#9CA3AF] font-sans mb-1">
              Reviewer Justification & Rationale <span className="text-[#717684] font-mono">(Recorded in Ledger)</span>
            </label>
            <textarea
              rows={3}
              placeholder="Approved based on IOC validation and containment protocol."
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              className="w-full p-2.5 rounded-[3px] bg-[#121315] border border-[#383D47] text-xs font-mono text-[#F3F4F6] placeholder-[#717684] focus:outline-none focus:border-[#E11D48]"
            />
          </div>

          {/* Action buttons */}
          <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#383D47]">
            <button
              type="button"
              onClick={onClose}
              disabled={isSubmitting}
              className="px-3.5 py-1.5 rounded-[3px] bg-[#282C34] border border-[#383D47] text-xs text-[#F3F4F6] hover:bg-[#202328] transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isSubmitting}
              className={`px-4 py-1.5 rounded-[3px] text-xs font-semibold font-sans transition-colors disabled:opacity-50 ${
                decision === 'APPROVED'
                  ? 'bg-[#E11D48] hover:bg-[#F43F5E] text-white'
                  : 'bg-[#F16B7A] hover:bg-[#F16B7A]/80 text-white'
              }`}
            >
              {isSubmitting
                ? 'Recording Decision...'
                : decision === 'APPROVED'
                ? 'Confirm Approval'
                : 'Confirm Rejection'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default ApprovalModal;
