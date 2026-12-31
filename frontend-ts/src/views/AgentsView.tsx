import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import { useApp } from '@/context/AppContext';
import type { AgentRecord } from '@/types/api';

const GROUPS = [
  { key: 'all', label: 'Todos (22)' },
  { key: 'security', label: '🛡️ Segurança (8)' },
  { key: 'itsm', label: '🎫 ITSM / TI (6)' },
  { key: 'dev', label: '💻 Dev Auto-Fix (4)' },
  { key: 'ops', label: '☁️ Cloud/Infra Ops (4)' },
];

export const AgentsView: React.FC = () => {
  const { pushToast } = useApp();
  const [group, setGroup] = useState('all');
  const [agents, setAgents] = useState<AgentRecord[]>([]);

  const load = useCallback(async () => {
    const qs = group === 'all' ? '' : `?group=${encodeURIComponent(group)}`;
    const list = await apiFetch<AgentRecord[]>(`/agents/${qs}`);
    setAgents(list);
  }, [group]);

  useEffect(() => {
    void load().catch(() => {});
  }, [load]);

  const runAgent = async (code: string) => {
    try {
      await apiFetch(`/agents/${encodeURIComponent(code)}/run`, { method: 'POST' });
      pushToast(`Ciclo executado: ${code}`, 'success');
      void load();
    } catch (e) {
      pushToast(e instanceof Error ? e.message : 'Erro ao executar.', 'error');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap justify-between items-center gap-2">
        <div>
          <h1 className="text-xl font-extrabold text-white">Agentes & Operadores Autônomos (22)</h1>
          <p className="text-xs text-gray-400">
            Segurança, ITSM/TI, Dev Auto-Fix e Operadores Multi-Hyperscaler (AWS, Azure, GCP, OCI, K8s & FinOps).
          </p>
        </div>
        <button
          type="button"
          onClick={async () => {
            try {
              await apiFetch(`/agents/orchestrate?group=${encodeURIComponent(group)}`, { method: 'POST' });
              pushToast(`Grupo [${group}] orquestrado!`, 'success');
              void load();
            } catch (e) {
              pushToast(e instanceof Error ? e.message : 'Erro ao orquestrar.', 'error');
            }
          }}
          className="px-3.5 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-black text-xs font-bold"
        >
          Orquestrar Grupo
        </button>
      </div>

      <div className="flex flex-wrap gap-1.5 text-xs">
        {GROUPS.map((g) => (
          <button
            key={g.key}
            type="button"
            onClick={() => setGroup(g.key)}
            className={`px-3 py-1.5 rounded-full font-semibold ${
              group === g.key ? 'bg-amber-500 text-black font-bold' : 'bg-gray-800 text-gray-300 hover:bg-gray-700'
            }`}
          >
            {g.label}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4 text-xs">
        {agents.map((ag) => (
          <div key={ag.agent_code} className="glass-panel rounded-2xl p-4 space-y-2 flex flex-col justify-between">
            <div className="space-y-1.5">
              <div className="flex justify-between items-center gap-2">
                <span className="font-mono text-amber-400 font-bold text-[11px]">{ag.agent_code}</span>
                <span className="px-2 py-0.5 rounded bg-gray-800 text-cyan-300 text-[10px] uppercase">
                  {ag.mode}
                </span>
              </div>
              <div className="font-bold text-white text-sm">{ag.name}</div>
              <div className="text-[11px] text-gray-400">{ag.security_function}</div>
              <div className="text-[10.5px] font-mono text-gray-500">
                Runs: {ag.total_runs} • Achados: {ag.total_findings} • Ações: {ag.total_actions_executed}
              </div>
            </div>
            <button
              type="button"
              onClick={() => void runAgent(ag.agent_code)}
              className="w-full py-1.5 rounded-lg bg-amber-500/20 hover:bg-amber-500 hover:text-black border border-amber-500/40 text-amber-200 font-bold transition"
            >
              Executar Ciclo
            </button>
          </div>
        ))}
      </div>
    </div>
  );
};
