import React, { useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import { useApp } from '@/context/AppContext';
import type { ArchAnalysisResult, ArchBlueprint } from '@/types/api';

const CONTROLS: Array<[string, string]> = [
  ['passkey_fido2', 'Passkey / FIDO2'],
  ['sso_oidc', 'SSO / OIDC'],
  ['mtls', 'mTLS'],
  ['tls13', 'TLS 1.3'],
  ['kms_aes256', 'AES-256 + KMS'],
  ['pqc_ready', 'PQC Ready'],
  ['waf_edge', 'WAF / SASE'],
  ['immutable_backup', 'Backup Imutável'],
  ['rbac_sod', 'RBAC + SoD'],
  ['audit_sha256', 'Auditoria SHA-256'],
  ['data_minimization', 'Minimização LGPD'],
  ['consent_lgpd', 'Consentimento / Art. 14'],
  ['ai_guardrails', 'AI Guardrails'],
];

export const ArchLabView: React.FC = () => {
  const { pushToast } = useApp();
  const [blueprints, setBlueprints] = useState<ArchBlueprint[]>([]);
  const [name, setName] = useState('API Open Finance & Pix Instantâneo');
  const [description, setDescription] = useState(
    'Gateway transacional multi-cloud exposto a parceiros e clientes finais.'
  );
  const [archType, setArchType] = useState('Microservices/API');
  const [clouds, setClouds] = useState('AWS, Azure');
  const [dataClass, setDataClass] = useState('Personal/LGPD');
  const [exposure, setExposure] = useState('Internet-Facing');
  const [selectedControls, setSelectedControls] = useState<string[]>([
    'sso_oidc',
    'tls13',
    'kms_aes256',
    'waf_edge',
    'audit_sha256',
    'rbac_sod',
  ]);
  const [result, setResult] = useState<ArchAnalysisResult | null>(null);

  useEffect(() => {
    void apiFetch<{ blueprints: ArchBlueprint[] }>('/arch-lab/blueprints')
      .then((d) => setBlueprints(d.blueprints))
      .catch(() => {});
  }, []);

  const runAnalysis = async (e?: React.FormEvent) => {
    e?.preventDefault();
    try {
      const r = await apiFetch<ArchAnalysisResult>('/arch-lab/analyze', {
        method: 'POST',
        body: JSON.stringify({
          solution_name: name,
          description,
          architecture_type: archType,
          hyperscalers: clouds.split(',').map((s) => s.trim()).filter(Boolean),
          data_classification: dataClass,
          exposure,
          controls_enabled: selectedControls,
        }),
      });
      setResult(r);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Erro ao analisar.', 'error');
    }
  };

  useEffect(() => {
    void runAnalysis();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const applyBlueprint = (b: ArchBlueprint) => {
    setName(b.solution_name);
    setDescription(b.description);
    setArchType(b.architecture_type);
    setClouds(b.hyperscalers.join(', '));
    setDataClass(b.data_classification);
    setExposure(b.exposure);
    setSelectedControls(b.controls_enabled);
    pushToast(`Blueprint carregado: ${b.solution_name}`, 'info');
  };

  const toggleCtrl = (key: string) => {
    setSelectedControls((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-extrabold text-white">
          Laboratório de Arquitetura, Threat Modeling & Privacy by Design
        </h1>
        <p className="text-xs text-gray-400">
          Conceba qualquer solução, avalie ameaças STRIDE, princípios Privacy by Design (LGPD) e guardrails IaC.
        </p>
      </div>

      <div className="flex flex-wrap gap-1.5 text-xs">
        {blueprints.map((b) => (
          <button
            key={b.key}
            type="button"
            onClick={() => applyBlueprint(b)}
            className="px-2.5 py-1 rounded-full bg-gray-800 hover:bg-cyan-600/30 border border-gray-700 text-gray-200 font-semibold"
          >
            {b.icon} {b.solution_name.split(' & ')[0]}
          </button>
        ))}
      </div>

      <form onSubmit={(e) => void runAnalysis(e)} className="glass-panel rounded-2xl p-5 space-y-3 text-xs">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="bg-gray-950 border border-gray-700 rounded-lg px-3 py-2 text-white"
          />
          <input
            value={clouds}
            onChange={(e) => setClouds(e.target.value)}
            className="bg-gray-950 border border-gray-700 rounded-lg px-3 py-2 text-white"
            placeholder="AWS, Azure, GCP..."
          />
          <select
            value={dataClass}
            onChange={(e) => setDataClass(e.target.value)}
            className="bg-gray-950 border border-gray-700 rounded-lg px-3 py-2 text-white"
          >
            <option value="Public">Dados Públicos</option>
            <option value="Internal">Dados Internos</option>
            <option value="Confidential">Confidenciais</option>
            <option value="Personal/LGPD">Pessoais (LGPD)</option>
            <option value="Sensitive/Children-Art.14">Sensíveis / Crianças (Art. 14)</option>
          </select>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2">
          {CONTROLS.map(([k, lbl]) => (
            <label
              key={k}
              className="flex items-center gap-2 p-2 rounded-lg bg-gray-950 border border-gray-800 cursor-pointer"
            >
              <input
                type="checkbox"
                checked={selectedControls.includes(k)}
                onChange={() => toggleCtrl(k)}
                className="accent-cyan-400"
              />
              <span className="truncate">{lbl}</span>
            </label>
          ))}
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-black font-bold"
          >
            Analisar STRIDE & Privacy by Design
          </button>
        </div>
      </form>

      {result && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="glass-panel rounded-2xl p-4 border border-cyan-500/35">
              <div className="text-[10px] text-gray-400 uppercase font-semibold">Security by Design</div>
              <div className="text-3xl font-extrabold text-emerald-400">
                {result.security_by_design_score}%
              </div>
              <div className="text-gray-400">
                {result.mitigated_count}/{result.total_threats} ameaças mitigadas
              </div>
            </div>
            <div className="glass-panel rounded-2xl p-4 border border-purple-500/35">
              <div className="text-[10px] text-gray-400 uppercase font-semibold">Privacy by Design</div>
              <div className="text-3xl font-extrabold text-amber-400">
                {result.privacy_by_design_score}%
              </div>
              <div className="text-gray-400">{result.overall_design_grade}</div>
            </div>
            <div className="glass-panel rounded-2xl p-4 border border-amber-500/35 space-y-1">
              <div className="text-[10px] text-amber-300 uppercase font-semibold">Operadores</div>
              <div className="flex flex-wrap gap-1">
                {result.recommended_operators.map((op) => (
                  <span key={op} className="px-1.5 py-0.5 rounded bg-amber-500/15 font-mono text-[10px]">
                    {op}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
            {result.stride_threats.map((th) => (
              <div
                key={th.category}
                className={`glass-panel rounded-xl p-3.5 border ${
                  th.mitigated ? 'border-emerald-500/35' : 'border-red-500/35'
                } space-y-1`}
              >
                <div className="flex justify-between font-bold">
                  <span className="text-amber-300">{th.category}</span>
                  <span className={th.mitigated ? 'text-emerald-300' : 'text-red-300'}>
                    {th.mitigated ? 'Mitigada' : th.severity}
                  </span>
                </div>
                <div className="font-semibold text-white">{th.title}</div>
                <div className="text-[11px] text-gray-300">{th.mitigation}</div>
              </div>
            ))}
          </div>

          <pre className="p-4 rounded-xl bg-black border border-gray-800 text-[11px] text-emerald-300 overflow-x-auto">
            {result.iac_guardrail_snippet}
          </pre>
        </div>
      )}
    </div>
  );
};
