import React from 'react';
import { InvestigationStatus } from '../types/api';
import { AlertCircle, CheckCircle, Clock, Loader2, XCircle, HelpCircle } from 'lucide-react';

interface StatusBadgeProps {
  status: InvestigationStatus | string;
  hasPendingApproval?: boolean;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({
  status,
  hasPendingApproval = false,
  size = 'md',
  className = '',
}) => {
  const sizeClasses = size === 'sm' ? 'px-2 py-0.5 text-[11px]' : 'px-2.5 py-1 text-xs';

  // Rule 1: pending_approval + has_pending_approval === true -> "Pending Human Approval"
  if (status === 'pending_approval' && hasPendingApproval) {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-full font-medium bg-amber-500/10 text-amber-400 border border-amber-500/30 ${className}`}
        title="Investigation paused awaiting human reviewer decision"
      >
        <Clock className="w-3.5 h-3.5 animate-pulse" />
        Pending Human Approval
      </span>
    );
  }

  // Rule 2: pending_approval + has_pending_approval === false -> "Approved / Execution in Progress"
  // CRITICAL: NEVER display as completed!
  if (status === 'pending_approval' && !hasPendingApproval) {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-full font-medium bg-blue-500/10 text-blue-400 border border-blue-500/30 ${className}`}
        title="Approval decision accepted; execution engine actively dispatching mitigation actions"
      >
        <Loader2 className="w-3.5 h-3.5 animate-spin" />
        Approved / Execution in Progress
      </span>
    );
  }

  // Rule 3: completed -> "Completed"
  if (status === 'completed') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-full font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 ${className}`}
        title="Authoritative terminal completion recorded"
      >
        <CheckCircle className="w-3.5 h-3.5" />
        Completed
      </span>
    );
  }

  // Rule 4: rejected -> "Rejected"
  if (status === 'rejected') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-full font-medium bg-rose-500/10 text-rose-400 border border-rose-500/30 ${className}`}
        title="Approval decision was rejected by human operator"
      >
        <XCircle className="w-3.5 h-3.5" />
        Rejected
      </span>
    );
  }

  // Rule 5: failed -> "Failed"
  if (status === 'failed') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-full font-medium bg-red-600/10 text-red-400 border border-red-600/30 ${className}`}
        title="Execution or orchestration failed"
      >
        <AlertCircle className="w-3.5 h-3.5" />
        Failed
      </span>
    );
  }

  // Rule 6: indeterminate -> "Indeterminate"
  if (status === 'indeterminate') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-full font-medium bg-purple-500/10 text-purple-400 border border-purple-500/30 ${className}`}
        title="Interrupted execution or crash reconciliation"
      >
        <HelpCircle className="w-3.5 h-3.5" />
        Indeterminate
      </span>
    );
  }

  // Fallback
  return (
    <span
      className={`inline-flex items-center gap-1 ${sizeClasses} rounded-full font-medium bg-slate-800 text-slate-400 border border-slate-700 ${className}`}
    >
      {status}
    </span>
  );
};

export default StatusBadge;
