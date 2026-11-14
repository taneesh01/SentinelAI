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

  let colorClasses = 'bg-slate-800 text-slate-400 border-slate-700';
  let icon = <Shield className="w-3.5 h-3.5" />;

  switch (actualLevel) {
    case 'critical':
      colorClasses = 'bg-rose-500/15 text-rose-400 border-rose-500/30';
      icon = <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />;
      break;
    case 'high':
      colorClasses = 'bg-amber-500/15 text-amber-400 border-amber-500/30';
      icon = <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />;
      break;
    case 'medium':
      colorClasses = 'bg-blue-500/15 text-blue-400 border-blue-500/30';
      icon = <Shield className="w-3.5 h-3.5 text-blue-400" />;
      break;
    case 'low':
      colorClasses = 'bg-slate-500/15 text-slate-400 border-slate-500/30';
      icon = <ShieldCheck className="w-3.5 h-3.5 text-slate-400" />;
      break;
    default:
      colorClasses = 'bg-slate-800 text-slate-400 border-slate-700';
      icon = <Shield className="w-3.5 h-3.5 text-slate-500" />;
  }

  const sizeClasses = size === 'sm' ? 'px-2 py-0.5 text-[10px]' : 'px-2.5 py-0.5 text-xs';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded font-semibold uppercase tracking-wider border ${sizeClasses} ${colorClasses} ${className}`}
    >
      {showIcon && icon}
      <span>{actualLevel}</span>
      {actualScore !== undefined && actualScore !== null && (
        <span className="ml-1 pl-1 border-l border-current/20 font-mono text-[11px] normal-case">
          {actualScore.toFixed(1)}
        </span>
      )}
    </span>
  );
};

export default RiskBadge;
