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
  const sizeClasses =
    size === 'sm'
      ? 'px-1.5 py-0.5 text-[10px]'
      : size === 'lg'
      ? 'px-2.5 py-1 text-xs'
      : 'px-2 py-0.5 text-xs';

  // Rule 1: pending_approval + has_pending_approval === true -> "Pending Human Approval"
  if (status === 'pending_approval' && hasPendingApproval) {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#E9A34A]/10 text-[#E9A34A] border border-[#E9A34A]/40 ${className}`}
        title="Investigation paused awaiting human reviewer decision"
      >
        <span className="relative flex h-1.5 w-1.5">
          <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#E9A34A] opacity-75"></span>
          <span className="relative inline-flex rounded-full h-1.5 w-1.5 bg-[#E9A34A]"></span>
        </span>
        <Clock className="w-3 h-3 text-[#E9A34A]" />
        <span>Pending Human Approval</span>
      </span>
    );
  }

  // Rule 2: pending_approval + has_pending_approval === false -> "Approved / Execution in Progress"
  if (status === 'pending_approval' && !hasPendingApproval) {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#8CB8D8]/10 text-[#8CB8D8] border border-[#8CB8D8]/40 ${className}`}
        title="Approval decision accepted; execution engine actively dispatching mitigation actions"
      >
        <Loader2 className="w-3 h-3 animate-spin text-[#8CB8D8]" />
        <span>Approved / Execution in Progress</span>
      </span>
    );
  }

  // Rule 3: completed -> "Completed"
  if (status === 'completed') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#68B99A]/10 text-[#68B99A] border border-[#68B99A]/40 ${className}`}
        title="Authoritative terminal completion recorded"
      >
        <CheckCircle className="w-3 h-3 text-[#68B99A]" />
        <span>Completed</span>
      </span>
    );
  }

  // Rule 4: rejected -> "Rejected"
  if (status === 'rejected') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#F06464]/10 text-[#F06464] border border-[#F06464]/40 ${className}`}
        title="Approval decision was rejected by human operator"
      >
        <XCircle className="w-3 h-3 text-[#F06464]" />
        <span>Rejected</span>
      </span>
    );
  }

  // Rule 5: failed -> "Failed"
  if (status === 'failed') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#F06464]/15 text-[#F06464] border border-[#F06464]/50 ${className}`}
        title="Execution or orchestration failed"
      >
        <AlertCircle className="w-3 h-3 text-[#F06464]" />
        <span>Failed</span>
      </span>
    );
  }

  // Rule 6: indeterminate -> "Indeterminate"
  if (status === 'indeterminate') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#A0AA9F]/10 text-[#A0AA9F] border border-[#A0AA9F]/40 ${className}`}
        title="Investigation terminated in indeterminate state"
      >
        <HelpCircle className="w-3 h-3 text-[#A0AA9F]" />
        <span>Indeterminate</span>
      </span>
    );
  }

  // Rule 7: inconclusive -> "Inconclusive"
  if (status === 'inconclusive') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#E9A34A]/15 text-[#E9A34A] border border-[#E9A34A]/50 ${className}`}
        title="Specialist analysis timed out or failed; investigation inconclusive and threat not cleared"
      >
        <AlertCircle className="w-3 h-3 text-[#E9A34A]" />
        <span>Inconclusive</span>
      </span>
    );
  }

  // Fallback for ongoing or custom states
  return (
    <span
      className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#263027] text-[#E9EFE3] border border-[#394339] ${className}`}
    >
      <span className="capitalize">{status.replace('_', ' ')}</span>
    </span>
  );
};

export default StatusBadge;
