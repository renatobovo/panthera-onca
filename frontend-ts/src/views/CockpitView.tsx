import React, { useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import { KpiCard } from '@/components/KpiCard';
import { useApp } from '@/context/AppContext';
import type { DashboardSummary, OperationsCenter } from '@/types/api';

export const CockpitView: React.FC = () => {
  const { activeOrgCode, setActiveTab, t } = useApp();
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [ops, setOps] = useState<OperationsCenter | null>(null);

  useEffect(() => {
    void apiFetch<DashboardSummary>('/dashboard/summary').then(setSummary).catch(() => {});
  }, []);

  useEffect(() => {
    const qs = activeOrgCode ? `?org_code=${encodeURIComponent(activeOrgCode)}` : '';
    void apiFetch<OperationsCenter>(`/organizations/operations-center${qs}`)
      .then(setOps)
      .catch(() => {});
  }, [activeOrgCode]);

  if (!summary) {
    return <div className="text-xs text-gray-400 p-4">{t('loading')}</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-extrabold text-white">{t('tabCockpit')}</h1>
          <p className="text-xs text-gray-400">{t('subtitle')}</p>
        </div>
        <button
          type="button"
          onClick={() => setActiveTab('archlab')}
          className="px-3 py-1.5 rounded-xl bg-cyan-600/25 hover:bg-cyan-600/40 border border-cyan-500/40 text-cyan-200 text-xs font-bold"
        >
          {t('tabArchLab')} →
        </button>
      </div>

      {ops?.active_organization && (
        <div className="glass-panel rounded-2xl p-3.5 border border-amber-500/40 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div>
            <span className="font-bold text-white">
              {ops.active_organization.sector_icon} {ops.active_organization.name}
            </span>
            <span className="ml-2 text-gray-400">
              {ops.active_organization.entity_category_label} • {ops.active_organization.sector_name}
            </span>
          </div>
          <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 font-bold text-[10.5px]">
            {ops.active_organization.adoption_status}
          </span>
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard
          label="Postura CSMA Unificada"
          value={`${summary.overall_security_posture_score}%`}
          sub={summary.ciso_risk_index}
          accent="amber"
        />
        <KpiCard
          label="Conectores Ativos"
          value={summary.connected_tools_count}
          sub={`${ops?.connectors_online ?? 0}/${ops?.connectors_total ?? 0} online`}
          accent="blue"
          actionLabel="Ver Mapa →"
          onAction={() => setActiveTab('mesh')}
        />
        <KpiCard
          label="Telemetria OCSF"
          value={`${summary.events_per_second} EPS`}
          sub={`${summary.total_ocsf_events_synced.toLocaleString()} eventos`}
          accent="emerald"
        />
        <KpiCard
          label="MITRE / Zero Trust / PQC"
          value={`${summary.mitre_attack_coverage}%`}
          sub={`ZT ${summary.zero_trust_readiness}% • PQC ${summary.pqc_migration_progress}%`}
          accent="purple"
        />
      </div>

      {ops && (
        <section className="glass-panel rounded-2xl p-5 space-y-3 border border-cyan-500/25">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-gray-800 pb-2">
            <div>
              <h2 className="text-sm font-bold text-white">
                Visibilidade Completa da Operação de Segurança (8 Domínios)
              </h2>
              <p className="text-[11px] text-gray-400">
                Clique em qualquer domínio para atuar diretamente
              </p>
            </div>
            <span className="px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/35 text-emerald-300 text-xs font-bold">
              Operação: {ops.overall_operations_score}%
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            {ops.domains.map((dom) => (
              <button
                key={dom.key}
                type="button"
                onClick={() => setActiveTab(dom.tab)}
                className="text-left p-3.5 rounded-xl bg-gray-950/90 border border-gray-800 hover:border-amber-500/50 transition space-y-2"
              >
                <div className="flex justify-between items-center gap-2">
                  <span className="font-bold text-white leading-tight">{dom.name}</span>
                  <span
                    className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                      dom.status === 'Healthy'
                        ? 'bg-emerald-500/20 text-emerald-300'
                        : 'bg-amber-500/20 text-amber-300'
                    }`}
                  >
                    {dom.score}%
                  </span>
                </div>
                <div className="w-full h-1.5 bg-gray-800 rounded-full overflow-hidden">
                  <div className="h-full bg-amber-500" style={{ width: `${Math.min(100, dom.score)}%` }} />
                </div>
                <div className="flex justify-between text-[10.5px]">
                  <span className="text-gray-200 font-semibold">{dom.metric_primary}</span>
                  <span className="font-mono text-gray-500">{dom.agent}</span>
                </div>
                <div className="text-[10px] text-gray-400">{dom.metric_secondary}</div>
              </button>
            ))}
          </div>

          <div className="flex flex-wrap justify-between gap-2 pt-2 border-t border-gray-800/80 text-[11px] text-gray-400">
            <div className="flex flex-wrap gap-3">
              <span>
                {ops.audit_chain_valid ? '✅' : '❌'} SHA-256:{' '}
                <b className="text-white">{ops.audit_records_checked}</b>
              </span>
              <span>
                OCSF: <b className="text-blue-300">{ops.ocsf_events_count}</b>
              </span>
              <span>
                SoD Conflitos:{' '}
                <b className={ops.sod_conflicts === 0 ? 'text-emerald-400' : 'text-red-400'}>
                  {ops.sod_conflicts}
                </b>
              </span>
            </div>
          </div>
        </section>
      )}
    </div>
  );
};
