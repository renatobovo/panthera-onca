import React, { useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import { useApp } from '@/context/AppContext';
import { ThreatIntelHubCard } from '@/components/ThreatIntelHubCard';
import { TAB_LABEL_KEY } from '@/i18n/translations';
import type { TabId } from '@/types/api';

const DOMAIN_ENDPOINTS: Partial<Record<TabId, { endpoint: string; summary: string }>> = {
  mesh: { endpoint: '/connectors/mesh-topology', summary: 'Topologia orbital CSMA e arestas de telemetria.' },
  csma: { endpoint: '/csma/identity-fabric', summary: 'Identity Fabric, CAEP/SSF e políticas OPA/Rego.' },
  blue: { endpoint: '/defensive/incidents', summary: 'Fila de incidentes SOC/XDR e playbooks SOAR.' },
  red: { endpoint: '/offensive/exposure-vulnerabilities', summary: 'Vulnerabilidades CISA KEV + EPSS e CTEM.' },
  sase: { endpoint: '/pillars/sase', summary: 'Políticas SASE/SSE (SD-WAN, FWaaS, SWG, CASB, ZTNA).' },
  arch: { endpoint: '/architecture/zero-trust-policies', summary: 'Zero Trust, AI Guardrails e migração PQC.' },
  ingest: { endpoint: '/ingest/formats', summary: 'Formatos universais JSON, SARIF, SBOM, STIX e CSV.' },
  connectors: { endpoint: '/connectors/', summary: 'Inventário de conectores e descoberta multi-cloud.' },
  grc: { endpoint: '/grc/controls', summary: 'Controles NIST CSF 2.0, ISO 27001, DORA e LGPD.' },
  itsm: { endpoint: '/itsm/tickets', summary: 'Tickets sincronizados ServiceNow, Jira SM e GLPI.' },
  iam: { endpoint: '/admin/users', summary: 'Usuários, papéis RBAC e matriz SoD.' },
  audit: { endpoint: '/audit/logs?limit=30', summary: 'Trilha encadeada SHA-256 verificável.' },
};

export const DomainView: React.FC<{ tabId: TabId }> = ({ tabId }) => {
  const { t } = useApp();
  const cfg = DOMAIN_ENDPOINTS[tabId];
  const [rows, setRows] = useState<Array<Record<string, unknown>>>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!cfg) return;
    setError(null);
    void apiFetch<unknown>(cfg.endpoint)
      .then((res) => {
        if (Array.isArray(res)) setRows(res.slice(0, 25) as Array<Record<string, unknown>>);
        else if (res && typeof res === 'object') setRows([res as Record<string, unknown>]);
        else setRows([]);
      })
      .catch((err: Error) => setError(err.message));
  }, [cfg]);

  if (!cfg) return null;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-extrabold text-white">{t(TAB_LABEL_KEY[tabId])}</h1>
        <p className="text-xs text-gray-400">
          {cfg.summary} • <span className="font-mono text-cyan-300">{cfg.endpoint}</span>
        </p>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-red-950/40 border border-red-500/40 text-xs text-red-200">
          {error}
        </div>
      )}

      {tabId === 'blue' && <ThreatIntelHubCard />}

      <div className="glass-panel rounded-2xl p-4 space-y-2 max-h-[65vh] overflow-auto">
        {rows.map((row, idx) => (
          <pre
            key={idx}
            className="p-3 rounded-xl bg-gray-950 border border-gray-800 text-[11px] text-emerald-300 overflow-x-auto"
          >
            {JSON.stringify(row, null, 2)}
          </pre>
        ))}
        {!error && rows.length === 0 && (
          <div className="text-xs text-gray-400">{t('loading')}</div>
        )}
      </div>
    </div>
  );
};
