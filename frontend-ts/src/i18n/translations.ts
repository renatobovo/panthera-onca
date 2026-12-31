import type { Locale, TabId } from '@/types/api';

type Dict = Record<string, string>;

export const TRANSLATIONS: Record<Locale, Dict> = {
  'pt-BR': {
    subtitle: 'Plataforma Operacional de Malha de Cibersegurança',
    navOverview: 'Comando & Visão',
    navOps: 'Defesa Ativa & Resposta',
    navAutonomy: 'Autonomia & Operadores',
    navArch: 'Infraestrutura & Dados',
    navGov: 'Governança & Resiliência',
    tabCockpit: 'Cockpit Geral',
    tabOrgs: 'Empresas & Setores',
    tabMesh: 'Malha CSMA',
    tabSpatial: 'Sala Espacial (XR)',
    tabCsma: '4 Camadas CSMA',
    tabBlue: 'Blue Team',
    tabRed: 'Red Team & CTEM',
    tabSase: 'SASE & DevSecOps',
    tabAgents: 'Agentes & Ops (22)',
    tabArch: 'Arquitetura (AI/PQC)',
    tabArchLab: 'Lab de Arquitetura',
    tabIngest: 'Ingestão',
    tabConnectors: 'Conectores',
    tabGrc: 'GRC & Riscos',
    tabResilience: 'Resiliência & Cofre',
    tabAcademy: 'Panthera Academy',
    tabItsm: 'ITSM & Pares',
    tabIam: 'Usuários & SoD',
    tabAudit: 'Auditoria',
    tabReports: 'Relatórios',
    allPortfolio: 'Portfólio Completo',
    refresh: 'Atualizar',
    loading: 'Carregando...',
    exportCsv: 'Exportar CSV',
  },
  'en-US': {
    subtitle: 'Cybersecurity Mesh Operating Platform',
    navOverview: 'Command & Vision',
    navOps: 'Active Defense & Response',
    navAutonomy: 'Autonomy & Operators',
    navArch: 'Infrastructure & Data',
    navGov: 'Governance & Resilience',
    tabCockpit: 'Executive Cockpit',
    tabOrgs: 'Companies & Sectors',
    tabMesh: 'CSMA Mesh',
    tabSpatial: 'Spatial Room (XR)',
    tabCsma: '4 CSMA Layers',
    tabBlue: 'Blue Team',
    tabRed: 'Red Team & CTEM',
    tabSase: 'SASE & DevSecOps',
    tabAgents: 'Agents & Ops (22)',
    tabArch: 'Architecture (AI/PQC)',
    tabArchLab: 'Architecture Lab',
    tabIngest: 'Ingestion',
    tabConnectors: 'Connectors',
    tabGrc: 'GRC & Risks',
    tabResilience: 'Resilience & Vault',
    tabAcademy: 'Panthera Academy',
    tabItsm: 'ITSM & Peers',
    tabIam: 'Users & SoD',
    tabAudit: 'Audit Trail',
    tabReports: 'Reports',
    allPortfolio: 'Full Portfolio',
    refresh: 'Refresh',
    loading: 'Loading...',
    exportCsv: 'Export CSV',
  },
  'es-ES': {
    subtitle: 'Plataforma Operativa de Malla de Ciberseguridad',
    navOverview: 'Comando y Visión',
    navOps: 'Defensa Activa y Respuesta',
    navAutonomy: 'Autonomía y Operadores',
    navArch: 'Infraestructura y Datos',
    navGov: 'Gobernanza y Resiliencia',
    tabCockpit: 'Cockpit General',
    tabOrgs: 'Empresas y Sectores',
    tabMesh: 'Malla CSMA',
    tabSpatial: 'Sala Espacial (XR)',
    tabCsma: '4 Capas CSMA',
    tabBlue: 'Blue Team',
    tabRed: 'Red Team y CTEM',
    tabSase: 'SASE y DevSecOps',
    tabAgents: 'Agentes y Ops (22)',
    tabArch: 'Arquitectura (IA/PQC)',
    tabArchLab: 'Lab de Arquitectura',
    tabIngest: 'Ingestión',
    tabConnectors: 'Conectores',
    tabGrc: 'GRC y Riesgos',
    tabResilience: 'Resiliencia y Bóveda',
    tabAcademy: 'Panthera Academy',
    tabItsm: 'ITSM y Pares',
    tabIam: 'Usuarios y SoD',
    tabAudit: 'Auditoría',
    tabReports: 'Informes',
    allPortfolio: 'Portafolio Completo',
    refresh: 'Actualizar',
    loading: 'Cargando...',
    exportCsv: 'Exportar CSV',
  },
};

export function translate(locale: Locale, key: string): string {
  return TRANSLATIONS[locale]?.[key] ?? TRANSLATIONS['pt-BR'][key] ?? key;
}

export function formatDateTimeTz(iso: string | null | undefined, locale: Locale, tz: string): string {
  if (!iso) return '—';
  const normalized = iso.endsWith('Z') || /[+-]\d{2}:\d{2}$/.test(iso) ? iso : `${iso}Z`;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return iso;
  try {
    return new Intl.DateTimeFormat(locale, {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    }).format(d);
  } catch {
    return iso;
  }
}

export const TAB_LABEL_KEY: Record<TabId, string> = {
  cockpit: 'tabCockpit',
  orgs: 'tabOrgs',
  mesh: 'tabMesh',
  spatial: 'tabSpatial',
  csma: 'tabCsma',
  blue: 'tabBlue',
  red: 'tabRed',
  sase: 'tabSase',
  agents: 'tabAgents',
  arch: 'tabArch',
  archlab: 'tabArchLab',
  ingest: 'tabIngest',
  connectors: 'tabConnectors',
  grc: 'tabGrc',
  resilience: 'tabResilience',
  academy: 'tabAcademy',
  itsm: 'tabItsm',
  iam: 'tabIam',
  audit: 'tabAudit',
  reports: 'tabReports',
};
