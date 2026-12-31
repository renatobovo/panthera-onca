import React from 'react';

interface KpiCardProps {
  label: string;
  value: string | number;
  sub?: string;
  accent?: 'amber' | 'emerald' | 'blue' | 'cyan' | 'purple' | 'red';
  actionLabel?: string;
  onAction?: () => void;
}

const ACCENT_MAP = {
  amber: 'text-amber-400 border-amber-500/40',
  emerald: 'text-emerald-400 border-emerald-500/40',
  blue: 'text-blue-400 border-blue-500/40',
  cyan: 'text-cyan-400 border-cyan-500/40',
  purple: 'text-purple-400 border-purple-500/40',
  red: 'text-red-400 border-red-500/40',
};

export const KpiCard: React.FC<KpiCardProps> = ({
  label,
  value,
  sub,
  accent = 'amber',
  actionLabel,
  onAction,
}) => {
  const cls = ACCENT_MAP[accent];
  return (
    <div className={`glass-panel rounded-2xl p-4 border-l-4 ${cls} space-y-1.5`}>
      <div className="text-[10.5px] uppercase tracking-wider text-gray-400 font-semibold">{label}</div>
      <div className={`text-2xl font-extrabold ${cls.split(' ')[0]}`}>{value}</div>
      {sub && <div className="text-[11px] text-gray-400">{sub}</div>}
      {actionLabel && onAction && (
        <button
          type="button"
          onClick={onAction}
          className="mt-1 px-2.5 py-1 rounded-lg bg-gray-800 hover:bg-gray-700 text-[10.5px] font-bold text-gray-200 transition"
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
};
