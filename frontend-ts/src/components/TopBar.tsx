import React from 'react';
import { useApp } from '@/context/AppContext';
import type { Locale } from '@/types/api';

const TIMEZONES = [
  'America/Sao_Paulo',
  'UTC',
  'America/New_York',
  'America/Mexico_City',
  'Europe/Lisbon',
  'Europe/Madrid',
];

export const TopBar: React.FC = () => {
  const {
    health,
    locale,
    setLocale,
    timezone,
    setTimezone,
    activeOrgCode,
    setActiveOrgCode,
    organizations,
    t,
  } = useApp();

  return (
    <header className="sticky top-0 z-30 border-b border-gray-800/80 bg-[#070b14]/90 backdrop-blur-xl px-5 py-3 flex flex-wrap items-center justify-between gap-3">
      <div className="flex items-center gap-2.5">
        <span
          className={`px-2.5 py-1 rounded-full text-[10.5px] font-bold border ${
            health?.status === 'healthy'
              ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300'
              : 'bg-amber-500/15 border-amber-500/35 text-amber-300'
          }`}
        >
          ● {health?.status === 'healthy' ? `API Live${health.demo_mode ? ' (Demo)' : ''}` : 'Connecting...'}
        </span>
        <span className="text-[11px] text-gray-400 hidden sm:inline">{t('subtitle')}</span>
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs">
        <select
          value={activeOrgCode}
          onChange={(e) => setActiveOrgCode(e.target.value)}
          className="bg-gray-950 border border-amber-500/35 rounded-xl px-2.5 py-1.5 text-[11px] text-amber-200 font-semibold max-w-[210px]"
        >
          <option value="">
            🌐 {t('allPortfolio')} ({organizations.length})
          </option>
          {organizations.map((o) => (
            <option key={o.org_code} value={o.org_code}>
              {o.sector_icon} {o.name}
            </option>
          ))}
        </select>

        <select
          value={locale}
          onChange={(e) => setLocale(e.target.value as Locale)}
          className="bg-gray-950 border border-gray-700 rounded-xl px-2 py-1.5 text-[11px] text-cyan-300 font-semibold"
        >
          <option value="pt-BR">PT-BR</option>
          <option value="en-US">EN-US</option>
          <option value="es-ES">ES-ES</option>
        </select>

        <select
          value={timezone}
          onChange={(e) => setTimezone(e.target.value)}
          className="bg-gray-950 border border-gray-700 rounded-xl px-2 py-1.5 text-[11px] text-emerald-300 font-mono"
        >
          {TIMEZONES.map((tz) => (
            <option key={tz} value={tz}>
              {tz}
            </option>
          ))}
        </select>
      </div>
    </header>
  );
};
