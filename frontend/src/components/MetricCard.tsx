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
    default: 'border-[#383D47] hover:border-[#4F5666]',
    info: 'border-[#B88AE2]/40 hover:border-[#B88AE2]/60',
    warning: 'border-[#D8CF84]/40 hover:border-[#D8CF84]/60',
    danger: 'border-[#F16B7A]/40 hover:border-[#F16B7A]/60',
    success: 'border-[#E2E8F0]/40 hover:border-[#E2E8F0]/60',
  }[variant] || 'border-[#383D47]';

  const variantValueColor = {
    default: 'text-[#F3F4F6]',
    info: 'text-[#B88AE2]',
    warning: 'text-[#D8CF84]',
    danger: 'text-[#F16B7A]',
    success: 'text-[#E2E8F0]',
  }[variant] || 'text-[#F3F4F6]';

  const renderIcon = () => {
    if (!icon) return null;
    if (React.isValidElement(icon)) {
      return icon;
    }
    const IconComponent = icon as React.ComponentType<{ className?: string }>;
    return <IconComponent className="w-4 h-4 text-[#9CA3AF]" />;
  };

  return (
    <div
      onClick={onClick}
      className={`relative p-4 rounded-[4px] bg-[#181A1E] border transition-all duration-150 ${variantStyles} ${
        onClick ? 'cursor-pointer hover:bg-[#202328]' : ''
      } ${className}`}
    >
      <div className="flex items-center justify-between mb-2">
        <span className="text-[11px] font-sans font-medium uppercase tracking-wider text-[#9CA3AF]">
          {displayLabel}
        </span>
        {icon && (
          <div className="p-1 rounded-[2px] bg-[#282C34] border border-[#383D47]">
            {renderIcon()}
          </div>
        )}
      </div>

      <div className={`text-2xl font-mono font-bold tracking-tight tabular-nums ${variantValueColor}`}>
        {value}
      </div>

      {displaySubtext && (
        <div className="mt-1 text-[11px] font-mono text-[#717684] truncate">
          {displaySubtext}
        </div>
      )}
    </div>
  );
};

export default MetricCard;
