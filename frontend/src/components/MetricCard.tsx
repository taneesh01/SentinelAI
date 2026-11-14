import React from 'react';

interface MetricCardProps {
  label?: string;
  title?: string;
  value: number | string;
  subtext?: string;
  subtitle?: string;
  icon?: React.ReactNode | React.ComponentType<{ className?: string }>;
  accentColor?: 'blue' | 'amber' | 'emerald' | 'rose' | 'purple' | 'slate';
  variant?: 'default' | 'info' | 'warning' | 'danger' | 'success';
  onClick?: () => void;
  className?: string;
}

export const MetricCard: React.FC<MetricCardProps> = ({
  label,
  title,
  value,
  subtext,
  subtitle,
  icon,
  accentColor,
  variant,
  onClick,
  className = '',
}) => {
  const displayLabel = label || title || '';
  const displaySubtext = subtext || subtitle;

  // Resolve color from variant or accentColor
  let resolvedColor: 'blue' | 'amber' | 'emerald' | 'rose' | 'purple' | 'slate' = 'slate';
  if (accentColor) {
    resolvedColor = accentColor;
  } else if (variant) {
    const variantMap: Record<string, 'blue' | 'amber' | 'emerald' | 'rose' | 'slate'> = {
      default: 'slate',
      info: 'blue',
      warning: 'amber',
      danger: 'rose',
      success: 'emerald',
    };
    resolvedColor = variantMap[variant] || 'slate';
  }

  const colorMap = {
    blue: 'border-blue-500/30 hover:border-blue-500/60 bg-blue-500/5',
    amber: 'border-amber-500/30 hover:border-amber-500/60 bg-amber-500/5',
    emerald: 'border-emerald-500/30 hover:border-emerald-500/60 bg-emerald-500/5',
    rose: 'border-rose-500/30 hover:border-rose-500/60 bg-rose-500/5',
    purple: 'border-purple-500/30 hover:border-purple-500/60 bg-purple-500/5',
    slate: 'border-slate-800 hover:border-slate-700 bg-slate-900/60',
  };

  const textMap = {
    blue: 'text-blue-400',
    amber: 'text-amber-400',
    emerald: 'text-emerald-400',
    rose: 'text-rose-400',
    purple: 'text-purple-400',
    slate: 'text-slate-300',
  };

  const renderIcon = () => {
    if (!icon) return null;
    if (React.isValidElement(icon)) {
      return icon;
    }
    const IconComponent = icon as React.ComponentType<{ className?: string }>;
    return <IconComponent className="w-4 h-4" />;
  };

  return (
    <div
      onClick={onClick}
      className={`rounded-xl p-4 border transition-all duration-150 backdrop-blur-sm ${colorMap[resolvedColor]} ${
        onClick ? 'cursor-pointer hover:translate-y-[-1px] shadow-sm' : ''
      } ${className}`}
    >
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-400">{displayLabel}</span>
        {icon && <div className={`p-1.5 rounded-lg bg-slate-900/80 border border-slate-800 ${textMap[resolvedColor]}`}>{renderIcon()}</div>}
      </div>

      <div className="mt-2 flex items-baseline gap-2">
        <span className="text-2xl font-bold tracking-tight text-white font-mono">{value}</span>
      </div>

      {displaySubtext && <div className="mt-1 text-[11px] text-slate-400 font-mono">{displaySubtext}</div>}
    </div>
  );
};

export default MetricCard;
