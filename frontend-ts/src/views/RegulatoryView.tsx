import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import { useApp } from '@/context/AppContext';
import type { OperationProfile, OperationalTier, RegulatoryBaseline } from '@/types/api';

const REGIONS = ['BR', 'US', 'EU', 'UK', 'APAC', 'GLOBAL'];

export const RegulatoryView: React.FC = () => {
  const { pushToast } = useApp();
  const [tiers, setTiers] = useState<OperationalTier[]>([]);
  const [baselines, setBaselines] = useState<RegulatoryBaseline[]>([]);
  const [tierFilter, setTierFilter] = useState('');
  const [regionFilter, setRegionFilter] = useState('');
  const [query, setQuery] = useState('');
  const [opName, setOpName] = useState('Banco Digital LatAm/UE');
  const [opDesc, setOpDesc] = useState('Banco digital com Pix no Brasil e operação em Portugal com IA antifraude.');
  const [selectedRegions, setSelectedRegions] = useState<string[]>(['BR', 'EU', 'GLOBAL']);
  const [applyControls, setApplyControls] = useState(false);
  const [customResult, setCustomResult] = useState<OperationProfile | null>(null);

  const loadBaselines = useCallback(async () => {
    const params = new URLSearchParams();
    if (tierFilter) params.set('tier', tierFilter);
    if (regionFilter) params.set('region', regionFilter);
    if (query) params.set('q', query);
    const data = await apiFetch<{ baselines: RegulatoryBaseline[] }>(`/regulatory/baselines?${params.toString()}`);
    setBaselines(data.baselines ?? []);
  }, [tierFilter, regionFilter, query]);

  useEffect(() => {
    void apiFetch<{ tiers: OperationalTier[] }>('/regulatory/tiers')
      .then((d) => setTiers(d.tiers ?? []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    void loadBaselines().catch(() => {});
  }, [loadBaselines]);

  const toggleRegion = (r: string) => {
    setSelectedRegions((prev) => (prev.includes(r) ? prev.filter((x) => x !== r) : [...prev, r]));
  };

  const handleCustomize = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiFetch<{ profile: OperationProfile }>('/regulatory/customize-operation', {
        method: 'POST',
        body: JSON.stringify({
          operation_name: opName,
          description: opDesc,
          regions: selectedRegions,
          apply_controls: applyControls,
        }),
      });
      setCustomResult(res.profile);
      pushToast(`Perfil ${res.profile.profile_code} (${res.profile.operational_tier}) criado!`, 'success');
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Erro ao customizar operação.', 'error');
    }
  };

  const handleSync = async () => {
    try {
      const res = await apiFetch<{ summary: string }>('/regulatory/sync', { method: 'POST' });
      pushToast(res.summary, 'success');
      void loadBaselines();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Erro ao sincronizar baselines.', 'error');
    }
  };

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-extrabold text-white">Regulação Global & Operação Segregada</h1>
          <p className="text-xs text-gray-400">
            3 níveis segregados, 23 linhas de base mundiais (BR/US/EU/UK/APAC/GLOBAL), evolução e customizador CISO.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void handleSync()}
          className="px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-black font-bold"
        >
          Atualizar Linhas de Base
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {tiers.map((t) => (
          <button
            key={t.key}
            type="button"
            onClick={() => setTierFilter(tierFilter === t.key ? '' : t.key)}
            className={`text-left glass-panel rounded-2xl p-4 space-y-2 border transition ${
              tierFilter === t.key ? 'border-amber-400' : 'border-gray-800 hover:border-cyan-500/40'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-bold text-sm text-white">
                {t.icon} {t.label}
              </span>
              <span className="px-1.5 py-0.5 rounded bg-gray-800 font-mono text-[10px] text-cyan-300">
                {t.classification_floor}
              </span>
            </div>
            <p className="text-[11px] text-gray-300">{t.audience}</p>
            <div className="text-[10px] font-mono text-gray-400">
              Autonomia ≤ {t.autonomy_ceiling} • {t.air_gap_required ? 'Air-Gap Obrig.' : 'Cloud/Hybrid'} •{' '}
              {t.signed_sbom_required ? 'SBOM Assinado' : 'SBOM Recom.'}
            </div>
          </button>
        ))}
      </div>

      <form onSubmit={(e) => void handleCustomize(e)} className="glass-panel rounded-2xl p-5 space-y-3 border border-amber-500/30">
        <div className="font-bold text-sm text-white">Customizar Plataforma para sua Operação (CISO)</div>
        <input
          required
          value={opName}
          onChange={(e) => setOpName(e.target.value)}
          className="w-full bg-gray-950 border border-gray-700 rounded-lg px-3 py-2 text-white font-semibold"
        />
        <textarea
          required
          rows={2}
          value={opDesc}
          onChange={(e) => setOpDesc(e.target.value)}
          className="w-full bg-gray-950 border border-gray-700 rounded-lg px-3 py-2 text-white"
        />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1.5">
            {REGIONS.map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => toggleRegion(r)}
                className={`px-2.5 py-1 rounded font-mono text-[10.5px] font-bold ${
                  selectedRegions.includes(r) ? 'bg-cyan-500 text-black' : 'bg-gray-800 text-gray-300'
                }`}
              >
                {r}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-3">
            <label className="flex items-center gap-1.5 text-amber-200 cursor-pointer">
              <input
                type="checkbox"
                checked={applyControls}
                onChange={(e) => setApplyControls(e.target.checked)}
                className="accent-amber-500"
              />
              Provisionar GRC
            </label>
            <button type="submit" className="px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-black font-bold">
              Customizar Operação
            </button>
          </div>
        </div>
      </form>

      {customResult && (
        <div className="glass-panel rounded-2xl p-4 border border-cyan-500/40 space-y-2">
          <div className="font-bold text-sm text-white">
            {customResult.tier_icon} {customResult.operation_name} — <span className="text-cyan-300">{customResult.tier_label}</span>
          </div>
          <div className="font-mono text-[10.5px] text-gray-400">
            Setor: {customResult.sector_key} • Piso: {customResult.data_classification_floor} • Autonomia ≤ {customResult.autonomy_ceiling}
          </div>
          <div className="space-y-1">
            {customResult.notification_slas.map((s) => (
              <div key={s.baseline} className="text-[11px] text-gray-300">
                • <strong className="text-cyan-300">{s.baseline}</strong> ({s.region}): {s.sla}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="glass-panel rounded-2xl p-4 space-y-3">
        <div className="flex flex-wrap gap-2 justify-between items-center">
          <span className="font-bold text-sm text-white">Catálogo Global ({baselines.length})</span>
          <div className="flex flex-wrap gap-2">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Buscar norma, país, SLA..."
              className="bg-gray-950 border border-gray-700 rounded-lg px-2.5 py-1.5 text-white"
            />
            <select
              value={regionFilter}
              onChange={(e) => setRegionFilter(e.target.value)}
              className="bg-gray-950 border border-gray-700 rounded-lg px-2.5 py-1.5 text-white"
            >
              <option value="">Todas Regiões</option>
              {REGIONS.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[11px]">
            <thead className="bg-gray-950 text-gray-400 uppercase border-b border-gray-800">
              <tr>
                <th className="p-2">Norma</th>
                <th className="p-2">Região / Nível</th>
                <th className="p-2">Versão</th>
                <th className="p-2">SLA Incidente</th>
                <th className="p-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800">
              {baselines.map((b) => (
                <tr key={b.baseline_code} className="hover:bg-gray-900/40">
                  <td className="p-2">
                    <div className="font-bold text-white">{b.name}</div>
                    <div className="font-mono text-[10px] text-gray-400">{b.baseline_code}</div>
                  </td>
                  <td className="p-2 font-mono text-[10px]">
                    {b.region} • {b.operational_tier}
                  </td>
                  <td className="p-2 font-mono text-emerald-300">{b.baseline_version}</td>
                  <td className="p-2 text-amber-200">{b.incident_sla}</td>
                  <td className="p-2">{b.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
