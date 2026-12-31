import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import { useApp } from '@/context/AppContext';
import type { AIInvokeResult, AIProviderConfig, AgentRecord } from '@/types/api';

const GROUPS = [
  { key: 'all', label: 'Todos (26)' },
  { key: 'security', label: '🛡️ Segurança (12)' },
  { key: 'itsm', label: '🎫 ITSM / TI (6)' },
  { key: 'dev', label: '💻 Dev Auto-Fix (4)' },
  { key: 'ops', label: '☁️ Cloud/Infra Ops (4)' },
];

export const AgentsView: React.FC = () => {
  const { pushToast } = useApp();
  const [group, setGroup] = useState('all');
  const [agents, setAgents] = useState<AgentRecord[]>([]);
  const [providers, setProviders] = useState<AIProviderConfig[]>([]);
  const [invAgent, setInvAgent] = useState('AGT-REG-01');
  const [invProvider, setInvProvider] = useState('AI-LOCAL');
  const [invClass, setInvClass] = useState<'Public' | 'Internal' | 'CUI' | 'Restricted'>('Internal');
  const [invPrompt, setInvPrompt] = useState('Resuma os principais riscos ativos, status de SBOMs e prazos regulatórios.');
  const [invOut, setInvOut] = useState<string>('');

  const load = useCallback(async () => {
    const qs = group === 'all' ? '' : `?group=${encodeURIComponent(group)}`;
    const [list, provData] = await Promise.all([
      apiFetch<AgentRecord[]>(`/agents/${qs}`),
      apiFetch<{ providers: AIProviderConfig[] }>('/ai-providers/'),
    ]);
    setAgents(list);
    setProviders(provData.providers ?? []);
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

  const invokeAi = async () => {
    try {
      const res = await apiFetch<AIInvokeResult>('/ai-providers/invoke-agent', {
        method: 'POST',
        body: JSON.stringify({
          agent_code: invAgent,
          provider_code_override: invProvider,
          data_classification: invClass,
          prompt: invPrompt,
        }),
      });
      setInvOut(
        `requested=${res.requested_provider} | used=${res.used_provider} | class=${res.data_classification} | fallback=${res.fallback_used} | ${res.latency_ms}ms\n${res.fallback_reason ? `${res.fallback_reason}\n\n` : '\n'}${res.output}`,
      );
      pushToast(res.blocked_by_guardrail ? 'Bloqueado pelo Guardrail!' : `Executado via ${res.used_provider}`, res.blocked_by_guardrail ? 'error' : 'success');
    } catch (e) {
      pushToast(e instanceof Error ? e.message : 'Erro ao invocar agente.', 'error');
    }
  };

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap justify-between items-center gap-2">
        <div>
          <h1 className="text-xl font-extrabold text-white">Agentes & Operadores Autônomos (26)</h1>
          <p className="text-xs text-gray-400">
            Segurança (12), ITSM/TI (6), Dev Auto-Fix (4) e Cloud/Infra Ops (4) — agnósticos a qualquer serviço de IA.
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

      <div className="flex flex-wrap gap-1.5">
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

      <div className="glass-panel rounded-2xl p-4 space-y-3 border border-purple-500/35">
        <div className="font-bold text-sm text-white">Runtime Universal de IA ({providers.length} provedores)</div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
          {providers.map((p) => (
            <div key={p.provider_code} className="p-2.5 rounded-xl bg-gray-950 border border-gray-800 space-y-1">
              <div className="font-mono font-bold text-purple-300 text-[10.5px]">{p.provider_code}</div>
              <div className="text-[10px] text-gray-400 truncate">{p.default_model}</div>
              <div className="text-[9.5px] font-mono text-amber-300">
                Teto: {p.data_classification_ceiling} • {p.is_air_gapped ? 'air-gap' : 'cloud'}
              </div>
            </div>
          ))}
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
          <select value={invAgent} onChange={(e) => setInvAgent(e.target.value)} className="bg-gray-950 border border-gray-700 rounded-lg px-2.5 py-2 text-white">
            {agents.map((a) => (
              <option key={a.agent_code} value={a.agent_code}>
                {a.agent_code}
              </option>
            ))}
          </select>
          <select value={invProvider} onChange={(e) => setInvProvider(e.target.value)} className="bg-gray-950 border border-gray-700 rounded-lg px-2.5 py-2 text-white">
            {providers.map((p) => (
              <option key={p.provider_code} value={p.provider_code}>
                {p.provider_code}
              </option>
            ))}
          </select>
          <select
            value={invClass}
            onChange={(e) => setInvClass(e.target.value as 'Public' | 'Internal' | 'CUI' | 'Restricted')}
            className="bg-gray-950 border border-amber-500/40 rounded-lg px-2.5 py-2 text-amber-200 font-bold"
          >
            <option value="Internal">Internal</option>
            <option value="Public">Public</option>
            <option value="CUI">CUI</option>
            <option value="Restricted">Restricted (Air-Gap)</option>
          </select>
        </div>
        <div className="flex gap-2">
          <input value={invPrompt} onChange={(e) => setInvPrompt(e.target.value)} className="flex-1 bg-gray-950 border border-gray-700 rounded-lg px-3 py-2 text-white" />
          <button type="button" onClick={() => void invokeAi()} className="px-4 py-2 rounded-lg bg-purple-600 hover:bg-purple-500 text-white font-bold">
            Executar
          </button>
        </div>
        {invOut && <pre className="p-3 rounded-xl bg-black border border-gray-800 text-[10.5px] text-emerald-300 whitespace-pre-wrap">{invOut}</pre>}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {agents.map((ag) => (
          <div key={ag.agent_code} className="glass-panel rounded-2xl p-4 space-y-2 flex flex-col justify-between">
            <div className="space-y-1.5">
              <div className="flex justify-between items-center gap-2">
                <span className="font-mono text-amber-400 font-bold text-[11px]">{ag.agent_code}</span>
                <span className="px-2 py-0.5 rounded bg-gray-800 text-cyan-300 text-[10px] uppercase">{ag.mode}</span>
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
