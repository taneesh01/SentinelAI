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
  accentColor: _accentColor,
  variant = 'default',
  onClick,
  className = '',
}) => {
  const displayLabel = label || title || '';
  const displaySubtext = subtext || subtitle;

  const variantStyles = {
    default: 'border-[#394339] hover:border-[#546354]',
    info: 'border-[#8CB8D8]/40 hover:border-[#8CB8D8]/60',
    warning: 'border-[#E9A34A]/40 hover:border-[#E9A34A]/60',
    danger: 'border-[#F06464]/40 hover:border-[#F06464]/60',
    success: 'border-[#68B99A]/40 hover:border-[#68B99A]/60',
  }[variant] || 'border-[#394339]';

  const variantValueColor = {
    default: 'text-[#E9EFE3]',
    info: 'text-[#8CB8D8]',
    warning: 'text-[#E9A34A]',
    danger: 'text-[#F06464]',
    success: 'text-[#68B99A]',
  }[variant] || 'text-[#E9EFE3]';

  const renderIcon = () => {
    if (!icon) return null;
    if (React.isValidElement(icon)) {
      return icon;
    }
    const IconComponent = icon as React.ComponentType<{ className?: string }>;
    return <IconComponent className="w-4 h-4 text-[#A0AA9F]" />;
  };

  return (
    <div
      onClick={onClick}
      className={`relative p-4 rounded-[4px] bg-[#191F1A] border transition-all duration-150 ${variantStyles} ${
        onClick ? 'cursor-pointer hover:bg-[#222B23]' : ''
      } ${className}`}
    >
      <div className="flex items-center justify-between mb-2">
        <span className="text-[11px] font-sans font-medium uppercase tracking-wider text-[#A0AA9F]">
          {displayLabel}
        </span>
        {icon && (
          <div className="p-1 rounded-[2px] bg-[#263027] border border-[#394339]">
            {renderIcon()}
          </div>
        )}
      </div>

      <div className={`text-2xl font-mono font-bold tracking-tight tabular-nums ${variantValueColor}`}>
        {value}
      </div>

      {displaySubtext && (
        <div className="mt-1 text-[11px] font-mono text-[#6C776B] truncate">
          {displaySubtext}
        </div>
      )}
    </div>
  );
};

export default MetricCard;
