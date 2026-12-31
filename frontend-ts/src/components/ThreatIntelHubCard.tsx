import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import { useApp } from '@/context/AppContext';
import type { ThreatIntelHubSummary } from '@/types/api';

export const ThreatIntelHubCard: React.FC = () => {
  const { pushToast } = useApp();
  const [summary, setSummary] = useState<ThreatIntelHubSummary | null>(null);
  const [tlp, setTlp] = useState('TLP:AMBER');
  const [output, setOutput] = useState<string>('');

  const load = useCallback(async () => {
    const data = await apiFetch<ThreatIntelHubSummary>('/threat-intel-hub/summary');
    setSummary(data);
  }, []);

  useEffect(() => {
    void load().catch(() => {});
  }, [load]);

  const harvest = async (dryRun: boolean) => {
    try {
      const res = await apiFetch<{ message: string }>('/threat-intel-hub/harvest', {
        method: 'POST',
        body: JSON.stringify({ dry_run: dryRun, tlp, include_internal_ips: false, min_confidence: 65 }),
      });
      setOutput(JSON.stringify(res, null, 2));
      pushToast(res.message, dryRun ? 'info' : 'success');
      void load();
    } catch (e) {
      pushToast(e instanceof Error ? e.message : 'Erro na coleta.', 'error');
    }
  };

  const publish = async () => {
    try {
      const res = await apiFetch<{ bundle_sha256: string }>('/threat-intel-hub/publish', {
        method: 'POST',
        body: JSON.stringify({ format: 'stix21', tlp, min_confidence: 70 }),
      });
      setOutput(JSON.stringify(res, null, 2));
      pushToast(`STIX 2.1 publicado (${res.bundle_sha256.slice(0, 12)})`, 'success');
    } catch (e) {
      pushToast(e instanceof Error ? e.message : 'Erro ao publicar.', 'error');
    }
  };

  return (
    <div className="glass-panel rounded-2xl p-5 space-y-3 border border-purple-500/35 text-xs">
      <div className="flex flex-wrap justify-between items-center gap-2">
        <div>
          <h2 className="text-sm font-bold text-white">
            Hub de Inteligência de Ameaças (STIX 2.1 / MISP / TAXII 2.1)
          </h2>
          <p className="text-[11px] text-gray-400">
            Coleta descobertas de Incidentes, ITDR, CTEM/KEV, Pentest e SBOMs adulterados com marcação TLP 2.0.
          </p>
        </div>
        {summary && (
          <span className="px-2.5 py-1 rounded-full bg-purple-500/20 text-purple-200 font-bold text-[10.5px]">
            IoCs: {summary.total_iocs} • Pendentes: {summary.pending_discoveries_count}
          </span>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <select
          value={tlp}
          onChange={(e) => setTlp(e.target.value)}
          className="bg-gray-950 border border-amber-500/40 rounded-lg px-2.5 py-1.5 text-amber-200 font-bold"
        >
          {['TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:GREEN', 'TLP:CLEAR', 'TLP:RED'].map((x) => (
            <option key={x} value={x}>
              {x}
            </option>
          ))}
        </select>
        <button
          type="button"
          onClick={() => void harvest(true)}
          className="px-3 py-1.5 rounded-lg bg-gray-800 hover:bg-gray-700 text-amber-300 font-semibold"
        >
          Simular Coleta
        </button>
        <button
          type="button"
          onClick={() => void harvest(false)}
          className="px-3 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 text-white font-bold"
        >
          Alimentar Threat Intel
        </button>
        <button
          type="button"
          onClick={() => void publish()}
          className="px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-black font-bold"
        >
          Publicar STIX 2.1
        </button>
      </div>
      {output && (
        <pre className="p-3 rounded-xl bg-black border border-gray-800 text-[10.5px] text-emerald-300 overflow-x-auto max-h-48">
          {output}
        </pre>
      )}
    </div>
  );
};
