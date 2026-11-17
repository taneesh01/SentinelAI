import React from 'react';
import { InvestigationRiskLevel } from '../types/api';
import { ShieldAlert, ShieldCheck, Shield, HelpCircle } from 'lucide-react';
import { resolveEffectiveRisk } from '../utils/investigationSemantics';

interface RiskBadgeProps {
  level?: InvestigationRiskLevel | string | null;
  riskLevel?: InvestigationRiskLevel | string | null;
  score?: number | null;
  riskScore?: number | null;
  status?: string | null;
  outcomeSummary?: string | null;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
  showIcon?: boolean;
}

export const RiskBadge: React.FC<RiskBadgeProps> = ({
  level,
  riskLevel,
  score,
  riskScore,
  status,
  outcomeSummary,
  size = 'md',
  className = '',
  showIcon = true,
}) => {
  const rawLvl = level || riskLevel;
  const rawScr = score !== undefined ? score : riskScore;
  
  // Resolve effective risk state ensuring inconclusive investigations are never presented as LOW
  const effective = resolveEffectiveRisk(rawLvl, rawScr, status, outcomeSummary);
  const actualLevel = effective.level.toLowerCase();

  let colorClasses = 'bg-[#181A1E] text-[#A0A0AA] border-[#383D47]';
  let icon = <HelpCircle className="w-3 h-3 text-[#A0A0AA]" />;

  switch (actualLevel) {
    case 'critical':
      colorClasses = 'bg-[#F16B7A]/10 text-[#F16B7A] border-[#F16B7A]/40';
      icon = <ShieldAlert className="w-3 h-3 text-[#F16B7A]" />;
      break;
    case 'high':
      colorClasses = 'bg-[#B88AE2]/10 text-[#B88AE2] border-[#B88AE2]/40';
      icon = <ShieldAlert className="w-3 h-3 text-[#B88AE2]" />;
      break;
    case 'medium':
      colorClasses = 'bg-[#D8CF84]/10 text-[#D8CF84] border-[#D8CF84]/40';
      icon = <Shield className="w-3 h-3 text-[#D8CF84]" />;
      break;
    case 'low':
      colorClasses = 'bg-[#B0A2C7]/10 text-[#B0A2C7] border-[#B0A2C7]/40';
      icon = <ShieldCheck className="w-3 h-3 text-[#B0A2C7]" />;
      break;
    case 'unassessed':
    case 'unassigned':
    default:
      colorClasses = 'bg-[#A0A0AA]/10 text-[#A0A0AA] border-[#A0A0AA]/40';
      icon = <HelpCircle className="w-3 h-3 text-[#A0A0AA]" />;
      break;
  }

  const sizeClasses = size === 'sm' ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-xs';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[2px] font-mono font-medium tracking-tight border ${sizeClasses} ${colorClasses} ${className}`}
    >
      {showIcon && icon}
      <span className="uppercase">{actualLevel === 'unassigned' ? 'UNASSESSED' : actualLevel}</span>
      {actualLevel !== 'unassessed' && actualLevel !== 'unassigned' && effective.score !== null && (
        <span className="ml-1 pl-1 border-l border-current/30 font-mono text-[11px] tabular-nums font-semibold">
          {effective.score.toFixed(1)}
        </span>
      )}
      {(actualLevel === 'unassessed' || actualLevel === 'unassigned') && (
        <span className="ml-1 pl-1 border-l border-current/30 font-mono text-[11px] tabular-nums font-semibold text-[#A0A0AA]">
          —
        </span>
      )}
    </span>
  );
};

export default RiskBadge;
