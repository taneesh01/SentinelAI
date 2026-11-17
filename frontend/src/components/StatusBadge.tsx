import React from 'react';
import { InvestigationStatus } from '../types/api';
import { AlertCircle, CheckCircle, Clock, Loader2, XCircle, HelpCircle, ShieldOff, SkipForward, AlertTriangle } from 'lucide-react';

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

  const normStatus = (status || '').toLowerCase().trim();

  // Rule 1: Pending Human Approval -> Soft Pale Yellow (#D8CF84)
  if ((normStatus === 'pending_approval' && hasPendingApproval) || normStatus === 'pending') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#D8CF84]/10 text-[#D8CF84] border border-[#D8CF84]/40 ${className}`}
        title="Investigation paused awaiting human reviewer decision"
      >
        <span className="relative flex h-1.5 w-1.5">
          <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#D8CF84] opacity-75"></span>
          <span className="relative inline-flex rounded-full h-1.5 w-1.5 bg-[#D8CF84]"></span>
        </span>
        <Clock className="w-3 h-3 text-[#D8CF84]" />
        <span>Pending Human Approval</span>
      </span>
    );
  }

  // Rule 2: Approved / Execution in Progress -> Amethyst Violet (#B88AE2)
  if (normStatus === 'pending_approval' && !hasPendingApproval) {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#B88AE2]/10 text-[#B88AE2] border border-[#B88AE2]/40 ${className}`}
        title="Approval decision accepted; execution engine actively dispatching mitigation actions"
      >
        <Loader2 className="w-3 h-3 animate-spin text-[#B88AE2]" />
        <span>Approved / Execution in Progress</span>
      </span>
    );
  }

  // Rule 3: Completed / Verified -> Neutral Silver (#E2E8F0) with check icon
  if (normStatus === 'completed' || normStatus === 'verified') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#E2E8F0]/10 text-[#E2E8F0] border border-[#E2E8F0]/40 ${className}`}
        title="Authoritative terminal completion and verification recorded"
      >
        <CheckCircle className="w-3 h-3 text-[#E2E8F0]" />
        <span>Completed</span>
      </span>
    );
  }

  // Rule 4: Rejected -> Rose Crimson (#F16B7A) with X icon
  if (normStatus === 'rejected') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#F16B7A]/10 text-[#F16B7A] border border-[#F16B7A]/40 ${className}`}
        title="Approval decision was rejected by human operator"
      >
        <XCircle className="w-3 h-3 text-[#F16B7A]" />
        <span>Rejected</span>
      </span>
    );
  }

  // Rule 5: Failed -> Rose Crimson (#F16B7A) with AlertCircle icon
  if (normStatus === 'failed') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#F16B7A]/15 text-[#F16B7A] border border-[#F16B7A]/50 ${className}`}
        title="Execution or orchestration failed"
      >
        <AlertCircle className="w-3 h-3 text-[#F16B7A]" />
        <span>Failed</span>
      </span>
    );
  }

  // Rule 6: Blocked -> Dusty Lavender (#B0A2C7) with blocked icon
  if (normStatus === 'blocked' || normStatus === 'policy_blocked') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#B0A2C7]/10 text-[#B0A2C7] border border-[#B0A2C7]/40 ${className}`}
        title="Action blocked deterministically by safety policy"
      >
        <ShieldOff className="w-3 h-3 text-[#B0A2C7]" />
        <span>Blocked</span>
      </span>
    );
  }

  // Rule 7: Skipped -> Neutral Grey (#A0A0AA) with skip icon
  if (normStatus === 'skipped') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#A0A0AA]/10 text-[#A0A0AA] border border-[#A0A0AA]/40 ${className}`}
        title="Action or step skipped by policy"
      >
        <SkipForward className="w-3 h-3 text-[#A0A0AA]" />
        <span>Skipped</span>
      </span>
    );
  }

  // Rule 8: Inconclusive -> Neutral Silver Grey (#A0A0AA) with warning / question icon
  if (normStatus === 'inconclusive') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#A0A0AA]/15 text-[#A0A0AA] border border-[#A0A0AA]/50 ${className}`}
        title="Specialist analysis timed out or failed; investigation inconclusive and threat not cleared"
      >
        <AlertTriangle className="w-3 h-3 text-[#A0A0AA]" />
        <span>Inconclusive</span>
      </span>
    );
  }

  // Rule 9: Indeterminate / Unassessed -> Neutral Silver Grey (#A0A0AA)
  if (normStatus === 'indeterminate' || normStatus === 'unassessed') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#A0A0AA]/10 text-[#A0A0AA] border border-[#A0A0AA]/40 ${className}`}
        title="Investigation terminated in unassessed / indeterminate state"
      >
        <HelpCircle className="w-3 h-3 text-[#A0A0AA]" />
        <span>{normStatus === 'unassessed' ? 'Unassessed' : 'Indeterminate'}</span>
      </span>
    );
  }

  // Fallback for ongoing or custom states
  return (
    <span
      className={`inline-flex items-center gap-1.5 ${sizeClasses} rounded-[2px] font-mono font-medium bg-[#282C34] text-[#F3F4F6] border border-[#383D47] ${className}`}
    >
      <span className="capitalize">{status.replace('_', ' ')}</span>
    </span>
  );
};

export default StatusBadge;
