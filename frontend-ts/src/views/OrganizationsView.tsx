import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import { KpiCard } from '@/components/KpiCard';
import { useApp } from '@/context/AppContext';
import type { PortfolioSummary } from '@/types/api';

interface IsicSection {
  isic_code: string;
  section_name: string;
  gics_sector: string;
  global_industries: string;
  operational_tier: string;
  primary_frameworks: string[];
}

const CATEGORIES = [
  { key: '', label: 'Todas' },
  { key: 'corporate', label: '🏢 Corporativo' },
  { key: 'government', label: '🏛️ Governo' },
  { key: 'defense_aerospace', label: '🛡️ Defesa & Aeroespacial' },
  { key: 'nonprofit', label: '🌱 ONGs' },
  { key: 'university', label: '🎓 Universidades' },
  { key: 'school', label: '🏫 Escolas (K-12)' },
];

export const OrganizationsView: React.FC = () => {
  const { setActiveOrgCode, refreshOrganizations, pushToast, t } = useApp();
  const [category, setCategory] = useState('');
  const [data, setData] = useState<PortfolioSummary | null>(null);
  const [isicQuery, setIsicQuery] = useState('');
  const [isicRows, setIsicRows] = useState<IsicSection[]>([]);

  const load = useCallback(async () => {
    const qs = category ? `?entity_category=${encodeURIComponent(category)}` : '';
    const [portRes, taxRes] = await Promise.all([
      apiFetch<PortfolioSummary>(`/organizations/portfolio/summary${qs}`),
      apiFetch<{ sections: IsicSection[] }>(`/taxonomy/isic-gics?q=${encodeURIComponent(isicQuery)}`),
    ]);
    setData(portRes);
    setIsicRows(taxRes.sections || []);
  }, [category, isicQuery]);

  useEffect(() => {
    void load().catch(() => {});
  }, [load]);

  const handleSpecialize = async (orgCode: string) => {
    try {
      const r = await apiFetch<{
        sector_name: string;
        controls_created: number;
        risks_created: number;
        ctem_assets_created: number;
        already_provisioned: boolean;
      }>(`/organizations/${encodeURIComponent(orgCode)}/apply-specialization`, { method: 'POST' });
      pushToast(
        r.already_provisioned
          ? `Especialização ${r.sector_name} já estava aplicada.`
          : `+${r.controls_created} GRC, +${r.risks_created} riscos, +${r.ctem_assets_created} CTEM aplicados!`,
        'success'
      );
      await Promise.all([load(), refreshOrganizations()]);
    } catch (e) {
      pushToast(e instanceof Error ? e.message : 'Erro ao especializar.', 'error');
    }
  };

  if (!data) return <div className="text-xs text-gray-400 p-4">{t('loading')}</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-extrabold text-white">{t('tabOrgs')}</h1>
        <p className="text-xs text-gray-400">
          Corporações, governo, defesa, ONGs, universidades e escolas alinhados à Matriz Global UN ISIC Rev. 4 / GICS.
        </p>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard
          label="Entidades Gerenciadas"
          value={data.total_organizations}
          sub={`${data.categories_covered}/6 categorias • ${data.sectors_covered} setores`}
          accent="amber"
        />
        <KpiCard
          label="Postura Média"
          value={`${data.avg_posture_score}%`}
          sub={`Compliance ${data.avg_compliance_score}%`}
          accent="emerald"
        />
        <KpiCard
          label="Endpoints"
          value={data.total_endpoints.toLocaleString()}
          sub={`${data.total_users.toLocaleString()} usuários`}
          accent="blue"
        />
        <KpiCard
          label="Incidentes / CVEs Crít."
          value={data.total_active_incidents}
          sub={`${data.total_open_critical_cves} CVEs críticas`}
          accent="red"
        />
      </div>

      <div className="flex flex-wrap gap-1.5 text-xs">
        {CATEGORIES.map((c) => (
          <button
            key={c.key || 'all'}
            type="button"
            onClick={() => setCategory(c.key)}
            className={`px-3 py-1 rounded-full font-semibold transition ${
              category === c.key ? 'bg-amber-500 text-black font-bold' : 'bg-gray-800 text-gray-300 hover:bg-gray-700'
            }`}
          >
            {c.label}
          </button>
        ))}
      </div>

      <div className="glass-panel rounded-2xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-gray-950 text-gray-400 uppercase border-b border-gray-800">
              <tr>
                <th className="p-3">Entidade</th>
                <th className="p-3">Categoria / Setor</th>
                <th className="p-3">Postura</th>
                <th className="p-3">Adoção</th>
                <th className="p-3">Frameworks</th>
                <th className="p-3 text-right">Ações</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800">
              {data.organizations.map((org) => (
                <tr key={org.org_code} className="hover:bg-gray-900/60">
                  <td className="p-3">
                    <div className="font-bold text-white">
                      {org.sector_icon} {org.name}
                    </div>
                    <div className="text-[10px] text-gray-400 font-mono">{org.org_code}</div>
                  </td>
                  <td className="p-3">
                    <div className="text-gray-200">{org.entity_category_label}</div>
                    <div className="text-[10px] text-gray-400">{org.sector_name}</div>
                  </td>
                  <td className="p-3 font-mono text-amber-300">{org.posture_score}%</td>
                  <td className="p-3">
                    <span className="px-2 py-0.5 rounded-full bg-gray-800 text-cyan-300 text-[10px] font-bold">
                      {org.adoption_status}
                    </span>
                  </td>
                  <td className="p-3">
                    <div className="flex flex-wrap gap-1">
                      {org.primary_frameworks.slice(0, 3).map((fw) => (
                        <span key={fw} className="px-1.5 py-0.5 rounded bg-gray-900 border border-gray-800 text-[10px]">
                          {fw}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="p-3 text-right space-x-1 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => {
                        setActiveOrgCode(org.org_code);
                        pushToast(`Escopo focado em ${org.name}`, 'info');
                      }}
                      className="px-2 py-1 rounded bg-gray-800 hover:bg-gray-700 text-gray-200 text-[10px]"
                    >
                      Focar
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleSpecialize(org.org_code)}
                      className="px-2 py-1 rounded bg-amber-500/20 hover:bg-amber-500 hover:text-black border border-amber-500/40 text-amber-200 text-[10px] font-bold"
                    >
                      Especializar
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Global UN ISIC Rev. 4 (A-U) + GICS Matrix Parity */}
      <div className="glass-panel rounded-2xl p-5 space-y-3 border border-cyan-500/25">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-white">Matriz Global UN ISIC Rev. 4 (A–U) + GICS</h2>
            <p className="text-[11px] text-gray-400">
              21 seções econômicas globais mapeadas para níveis segregados e frameworks Panthera onca.
            </p>
          </div>
          <a
            href="/api/v1/taxonomy/export/csv?scope=all"
            className="px-3 py-1.5 rounded-lg bg-emerald-600/25 hover:bg-emerald-600 border border-emerald-500/40 text-emerald-200 hover:text-white text-[11px] font-bold"
          >
            Exportar Planilha CSV
          </a>
        </div>
        <input
          type="text"
          value={isicQuery}
          onChange={(e) => setIsicQuery(e.target.value)}
          placeholder="Buscar seção ISIC, indústria, GICS ou framework..."
          className="w-full bg-gray-950 border border-gray-700 rounded-lg px-3 py-2 text-xs text-white"
        />
        <div className="overflow-x-auto max-h-80 overflow-y-auto rounded-xl border border-gray-800">
          <table className="w-full text-left text-[11px]">
            <thead className="bg-gray-950 text-gray-400 uppercase border-b border-gray-800 sticky top-0">
              <tr>
                <th className="p-2">ISIC</th>
                <th className="p-2">Seção (ONU)</th>
                <th className="p-2">GICS</th>
                <th className="p-2">Nível / Frameworks</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800">
              {isicRows.map((r) => (
                <tr key={r.isic_code} className="hover:bg-gray-900/50">
                  <td className="p-2 font-mono font-bold text-amber-300">{r.isic_code}</td>
                  <td className="p-2 font-semibold text-white">{r.section_name}</td>
                  <td className="p-2 text-cyan-200">{r.gics_sector}</td>
                  <td className="p-2 font-mono text-[10px] text-gray-300">
                    {r.operational_tier} • {r.primary_frameworks.slice(0, 2).join(', ')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
