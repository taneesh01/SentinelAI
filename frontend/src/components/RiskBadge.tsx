import React from 'react';
import { InvestigationRiskLevel } from '../types/api';
import { ShieldAlert, ShieldCheck, Shield } from 'lucide-react';

interface RiskBadgeProps {
  level?: InvestigationRiskLevel | string | null;
  riskLevel?: InvestigationRiskLevel | string | null;
  score?: number | null;
  riskScore?: number | null;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
  showIcon?: boolean;
}

export const RiskBadge: React.FC<RiskBadgeProps> = ({
  level,
  riskLevel,
  score,
  riskScore,
  size = 'md',
  className = '',
  showIcon = true,
}) => {
  const actualLevel = (level || riskLevel || 'unassigned').toLowerCase();
  const actualScore = score !== undefined ? score : riskScore;

  let colorClasses = 'bg-[#191F1A] text-[#A0AA9F] border-[#394339]';
  let icon = <Shield className="w-3 h-3 text-[#A0AA9F]" />;

  switch (actualLevel) {
    case 'critical':
      colorClasses = 'bg-[#F06464]/10 text-[#F06464] border-[#F06464]/40';
      icon = <ShieldAlert className="w-3 h-3 text-[#F06464]" />;
      break;
    case 'high':
      colorClasses = 'bg-[#E9A34A]/10 text-[#E9A34A] border-[#E9A34A]/40';
      icon = <ShieldAlert className="w-3 h-3 text-[#E9A34A]" />;
      break;
    case 'medium':
      colorClasses = 'bg-[#E5D36D]/10 text-[#E5D36D] border-[#E5D36D]/40';
      icon = <Shield className="w-3 h-3 text-[#E5D36D]" />;
      break;
    case 'low':
      colorClasses = 'bg-[#83B49D]/10 text-[#83B49D] border-[#83B49D]/40';
      icon = <ShieldCheck className="w-3 h-3 text-[#83B49D]" />;
      break;
    case 'unassessed':
      colorClasses = 'bg-[#E9A34A]/10 text-[#E9A34A] border-[#E9A34A]/40';
      icon = <ShieldAlert className="w-3 h-3 text-[#E9A34A]" />;
      break;
    default:
      colorClasses = 'bg-[#191F1A] text-[#A0AA9F] border-[#394339]';
      icon = <Shield className="w-3 h-3 text-[#A0AA9F]" />;
  }

  const sizeClasses = size === 'sm' ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-xs';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[2px] font-mono font-medium tracking-tight border ${sizeClasses} ${colorClasses} ${className}`}
    >
      {showIcon && icon}
      <span className="uppercase">{actualLevel}</span>
      {actualScore !== undefined && actualScore !== null && actualLevel !== 'unassessed' && (
        <span className="ml-1 pl-1 border-l border-current/30 font-mono text-[11px] tabular-nums font-semibold">
          {actualScore.toFixed(1)}
        </span>
      )}
    </span>
  );
};

export default RiskBadge;
