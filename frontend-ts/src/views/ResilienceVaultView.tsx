import React, { useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import { useApp } from '@/context/AppContext';
import type { ArchitecturePosture } from '@/types/api';

interface VaultPosture {
  hardening_score_pct: number;
  backups_total: number;
  backups_verified: number;
  active_break_glass_count: number;
  lockdown_active: boolean;
  checklist: Array<{ control: string; status: string; detail: string }>;
}

export const ResilienceVaultView: React.FC = () => {
  const { pushToast } = useApp();
  const [vault, setVault] = useState<VaultPosture | null>(null);
  const [arch, setArch] = useState<ArchitecturePosture | null>(null);

  const load = async () => {
    const [v, a] = await Promise.all([
      apiFetch<VaultPosture>('/vault/posture'),
      apiFetch<ArchitecturePosture>('/system/architecture-posture'),
    ]);
    setVault(v);
    setArch(a);
  };

  useEffect(() => {
    void load().catch(() => {});
  }, []);

  const createSnapshot = async () => {
    try {
      const r = await apiFetch<{ backup_id: string }>('/vault/backups/create', { method: 'POST' });
      pushToast(`Snapshot imutável ${r.backup_id} criado!`, 'success');
      void load();
    } catch (e) {
      pushToast(e instanceof Error ? e.message : 'Erro ao criar snapshot.', 'error');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap justify-between items-center gap-2">
        <div>
          <h1 className="text-xl font-extrabold text-white">Resiliência, Cofre & Arquitetura de Dados</h1>
          <p className="text-xs text-gray-400">
            Backups imutáveis Fernet AES, Break-the-Glass, Panic Lockdown e auditoria de escala Hot/Warm/Cold.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void createSnapshot()}
          className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold"
        >
          🔐 Criar Snapshot Imutável
        </button>
      </div>

      {vault && (
        <div className="glass-panel rounded-2xl p-5 space-y-3 border border-emerald-500/30">
          <div className="flex justify-between text-xs">
            <span className="font-bold text-white">Cofre de Segurança ({vault.hardening_score_pct}%)</span>
            <span className="font-mono text-emerald-300">
              Backups: {vault.backups_verified}/{vault.backups_total} verificados
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2 text-xs">
            {vault.checklist.map((item) => (
              <div key={item.control} className="p-2.5 rounded-lg bg-gray-950 border border-gray-800">
                <div className="font-semibold text-gray-100">
                  {item.status === 'ok' ? '✅' : '⚠️'} {item.control}
                </div>
                <div className="text-[10px] font-mono text-gray-400">{item.detail}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {arch && (
        <div className="glass-panel rounded-2xl p-5 space-y-3 border border-cyan-500/30">
          <div className="flex justify-between text-xs">
            <span className="font-bold text-white">Escala & Controles ({arch.readiness_score_pct}%)</span>
            <span className="font-mono text-cyan-300 uppercase">{arch.database_engine}</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            {arch.scaling_tiers.map((tier) => (
              <div
                key={tier.tier}
                className={`p-3 rounded-xl bg-gray-950 border ${
                  tier.status === 'Active' ? 'border-emerald-500/45' : 'border-gray-800'
                } space-y-1`}
              >
                <div className="font-bold text-white">{tier.tier}</div>
                <div className="font-mono text-amber-300 text-[11px]">{tier.target_eps}</div>
                <div className="text-[10.5px] text-gray-400">{tier.stack}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
