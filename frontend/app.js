/* Panthera onca - CSMA Control Plane SPA Engine (v2027.2) */

const API_BASE = (() => {
  if (window.location.protocol === 'file:') {
    return 'http://127.0.0.1:8000/api/v1';
  }
  if (window.location.port === '8000') {
    return `${window.location.origin}/api/v1`;
  }
  return '/api/v1';
})();

const HEALTH_URL = API_BASE.replace('/api/v1', '/health');

window.pantheraLocale = {
  lang: localStorage.getItem('panthera_lang') || 'pt-BR',
  tz: localStorage.getItem('panthera_tz') || 'America/Sao_Paulo'
};

const state = {
  activeTab: 'cockpit',
  dashboardLens: 'ciso',
  lastSummary: null,
  lastCriteria: null,
  token: sessionStorage.getItem('panthera_jwt') || null,
  user: null,
  online: false,
  connectors: [],
  grcControls: [],
  grcFilter: '',
  charts: { radar: null, bar: null, doughnut: null, orgs: null },
  playbooks: [],
  dispatchTemplates: [],
  activeOrgCode: localStorage.getItem('panthera_org_code') || '',
  orgFilterCategory: '',
  organizations: [],
  sectorProfiles: [],
  entityCategories: [],
};

/* ---------- Utilities & Security ---------- */
function escapeHtml(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeJsAttr(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "\\'")
    .replace(/"/g, '&quot;')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/</g, '\\x3C')
    .replace(/>/g, '\\x3E');
}

function safeHttpUrl(value) {
  try {
    const u = new URL(String(value));
    return (u.protocol === 'http:' || u.protocol === 'https:') ? u.href : '#';
  } catch {
    return '#';
  }
}

/* Close any open modal on Escape key or backdrop click */
document.addEventListener('keydown', (ev) => {
  if (ev.key === 'Escape') {
    document.querySelectorAll('.modal-backdrop:not(.hidden)').forEach(m => m.classList.add('hidden'));
  }
});
document.addEventListener('click', (ev) => {
  if (ev.target && ev.target.classList && ev.target.classList.contains('modal-backdrop')) {
    ev.target.classList.add('hidden');
  }
});

function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  const styles = {
    success: 'bg-emerald-950 border-emerald-500 text-emerald-100',
    error: 'bg-red-950 border-red-500 text-red-100',
    info: 'bg-gray-900 border-amber-500 text-amber-100'
  };
  toast.className = `motion-toast p-3 rounded-xl border shadow-2xl text-xs font-semibold pointer-events-auto ${styles[type] || styles.info}`;
  toast.textContent = typeof translateText === 'function' ? translateText(String(message)) : message;
  container.appendChild(toast);
  setTimeout(() => {
    toast.classList.add('is-leaving');
    setTimeout(() => toast.remove(), 200);
  }, 4000);
}

async function showApiError(res, fallbackMsg = 'Falha ao executar operação.') {
  let detail = '';
  try {
    const body = await res.json();
    detail = body?.detail || body?.message || '';
    if (Array.isArray(detail)) detail = detail.map(d => d.msg || JSON.stringify(d)).join('; ');
  } catch {}
  showToast(detail ? `${fallbackMsg} (${detail})` : `${fallbackMsg} (HTTP ${res?.status || 'erro'})`, 'error');
}

function triggerShake(elOrId) {
  const el = typeof elOrId === 'string' ? document.getElementById(elOrId) : elOrId;
  if (!el) return;
  el.classList.remove('motion-shake');
  void el.offsetWidth; // restart animation cleanly
  el.classList.add('motion-shake');
  setTimeout(() => el.classList.remove('motion-shake'), 400);
}

function applyStaggerToView(tabId) {
  const view = document.getElementById(`view-${tabId}`);
  if (!view) return;
  view.querySelectorAll('.grid').forEach(g => {
    if (g.children.length >= 2 && g.children.length <= 24) {
      g.classList.remove('motion-stagger');
      void g.offsetWidth;
      g.classList.add('motion-stagger');
    }
  });
}

function openModal(id) {
  const el = document.getElementById(id);
  if (el) el.classList.remove('hidden');
  if (id === 'modal-add-connector' && typeof initConnectorWizard === 'function') {
    initConnectorWizard();
  }
}

/* ---------- Animated Counters & Role Action KPI Strips ---------- */
function animateNumber(el, target, opts = {}) {
  if (!el) return;
  const { decimals = 0, suffix = '', prefix = '', duration = 680, formatLocale = false } = opts;
  const end = Number(target);
  if (!Number.isFinite(end)) {
    el.textContent = `${prefix}${target}${suffix}`;
    return;
  }
  const startTime = performance.now();
  const fmt = (val) => {
    const num = decimals > 0 ? Number(val.toFixed(decimals)) : Math.round(val);
    const body = formatLocale ? num.toLocaleString(window.pantheraLocale?.lang || 'pt-BR') : (decimals > 0 ? num.toFixed(decimals) : String(num));
    return `${prefix}${body}${suffix}`;
  };
  const step = (now) => {
    const t = Math.min(1, (now - startTime) / duration);
    const eased = 1 - Math.pow(1 - t, 3);
    el.textContent = fmt(end * eased);
    if (t < 1) requestAnimationFrame(step);
    else el.textContent = fmt(end);
  };
  requestAnimationFrame(step);
}

function renderKpiActionStrip(containerId, cards) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const colorMap = {
    red: 'text-red-400',
    amber: 'text-amber-400',
    emerald: 'text-emerald-400',
    blue: 'text-blue-400',
    purple: 'text-purple-400',
    cyan: 'text-cyan-400',
    pink: 'text-pink-400',
    sky: 'text-sky-400',
    indigo: 'text-indigo-400',
  };
  el.innerHTML = cards.map((c, idx) => {
    const pulseCls = c.alert === 'danger' ? 'kpi-pulse-danger' : (c.alert === 'warning' ? 'kpi-pulse-warning' : '');
    const cCls = colorMap[c.color] || 'text-white';
    const safeId = `${containerId}-num-${idx}`;
    return `
      <div class="kpi-action-card ${pulseCls} flex flex-col justify-between gap-2">
        <div class="space-y-1">
          <div class="flex items-center justify-between gap-2">
            <span class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold">${escapeHtml(c.label)}</span>
            ${c.alert ? `<span class="w-2 h-2 rounded-full ${c.alert === 'danger' ? 'bg-red-400 animate-ping' : 'bg-amber-400 animate-pulse'}"></span>` : ''}
          </div>
          <div id="${safeId}" class="kpi-num text-2xl font-extrabold ${cCls}">0</div>
          <div class="text-[11px] text-gray-400">${escapeHtml(c.sub || '')}</div>
        </div>
        ${c.actionLabel ? `
          <button type="button" onclick="${c.onClick}" class="mt-1 self-start px-2.5 py-1 rounded-lg bg-gray-950/90 hover:bg-amber-500/20 border border-gray-700 hover:border-amber-500/50 text-[10px] font-bold text-amber-300 transition flex items-center gap-1">
            ${escapeHtml(c.actionLabel)}
          </button>
        ` : ''}
      </div>
    `;
  }).join('');

  cards.forEach((c, idx) => {
    animateNumber(document.getElementById(`${containerId}-num-${idx}`), c.value, {
      decimals: c.decimals || 0,
      suffix: c.suffix || '',
      prefix: c.prefix || '',
      formatLocale: !!c.formatLocale,
    });
  });
}

function closeModal(id) {
  const el = document.getElementById(id);
  if (!el || el.classList.contains('hidden')) return;
  el.classList.add('is-closing');
  setTimeout(() => {
    el.classList.add('hidden');
    el.classList.remove('is-closing');
  }, 150);
}

let _apiInFlight = 0;
function _setApiLoading(delta) {
  _apiInFlight = Math.max(0, _apiInFlight + delta);
  const bar = document.getElementById('motion-progress-bar');
  if (bar) bar.classList.toggle('is-loading', _apiInFlight > 0);
}

async function apiFetch(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  if (state.token) {
    headers['Authorization'] = `Bearer ${state.token}`;
  }
  _setApiLoading(1);
  try {
    const response = await fetch(`${API_BASE}${path}`, { ...options, headers });
    if (response.status === 401) {
      showToast('Autenticação necessária. Clique no perfil para entrar.', 'error');
      openModal('modal-login');
    }
    return response;
  } finally {
    _setApiLoading(-1);
  }
}

function updateApiBadge(online, demoMode = false) {
  state.online = online;
  const badge = document.getElementById('api-status-badge');
  const banner = document.getElementById('mode-banner');
  const bannerText = document.getElementById('mode-banner-text');
  if (online) {
    badge.className = 'px-2 py-0.5 text-[10px] font-semibold rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 flex items-center gap-1';
    badge.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span> API Live${demoMode ? ' (Demo)' : ''}`;
    if (demoMode) {
      banner.classList.remove('hidden');
      bannerText.textContent = 'Backend conectado em Demo Mode. Use o botão de perfil no topo para autenticar com JWT / Passkey.';
    } else {
      banner.classList.add('hidden');
    }
  } else {
    badge.className = 'px-2 py-0.5 text-[10px] font-semibold rounded-full bg-red-500/10 text-red-400 border border-red-500/20 flex items-center gap-1';
    badge.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-red-400"></span> Offline`;
    banner.classList.remove('hidden');
    bannerText.textContent = `API indisponível em ${API_BASE}. Inicie o backend FastAPI para dados ao vivo.`;
  }
}

/* ---------- Navigation & Auth ---------- */
function toggleSidebar(open) {
  const sb = document.getElementById('app-sidebar');
  if (!sb) return;
  if (typeof open === 'boolean') sb.classList.toggle('is-open', open);
  else sb.classList.toggle('is-open');
}

function switchTab(tabId) {
  state.activeTab = tabId;
  const tabs = ['cockpit', 'orgs', 'assets', 'mesh', 'spatial', 'csma', 'regulatory', 'grc', 'blue', 'red', 'arch', 'archlab', 'sase', 'resilience', 'academy', 'ingest', 'itsm', 'iam', 'agents', 'connectors', 'audit', 'reports', 'docs'];
  tabs.forEach(t => {
    const view = document.getElementById(`view-${t}`);
    const btn = document.getElementById(`tab-${t}`);
    if (!view || !btn) return;
    if (t === tabId) {
      view.classList.remove('hidden');
      btn.classList.add('is-active');
    } else {
      view.classList.add('hidden');
      btn.classList.remove('is-active');
    }
  });
  toggleSidebar(false);

  if (tabId === 'cockpit') loadDashboardSummary();
  if (tabId === 'orgs') loadOrgsTab();
  if (tabId === 'assets') loadAssetsCommandTab();
  if (tabId === 'mesh') refreshMeshTopology();
  if (tabId === 'spatial') loadSpatialTab();
  if (tabId === 'csma') loadCSMATab();
  if (tabId === 'regulatory') loadRegulatoryTab();
  if (tabId === 'grc') loadGRCTab();
  if (tabId === 'blue') { loadDefensiveTab(); loadWarRoomStatus(); }
  if (tabId === 'red') { loadOffensiveTab(); loadAttackPaths(); }
  if (tabId === 'arch') loadArchitectureTab();
  if (tabId === 'archlab') loadArchLabTab();
  if (tabId === 'sase') { loadSaseAndDevSecOpsTab(); loadPolicyHubPanel(); }
  if (tabId === 'docs') loadPlatformDocsTab();
  if (tabId === 'resilience') loadResilienceTab();
  if (tabId === 'academy') loadAcademyTab();
  if (tabId === 'ingest') loadIngestTab();
  if (tabId === 'itsm') loadItsmAndDispatchTab();
  if (tabId === 'iam') { loadIamTab(); loadApprovalsQueue(); loadIamLifecyclePanel(); }
  if (tabId === 'agents') loadAgentsTab();
  if (tabId === 'connectors') loadConnectors();
  if (tabId === 'audit') { loadAuditLogs(); loadReadinessScorecard(); }
  if (tabId === 'reports') loadReportsTab();
  if (typeof loadTabActionKpis === 'function') loadTabActionKpis(tabId);
  if (typeof loadActiveMeshFlow === 'function') loadActiveMeshFlow(tabId);
  if (tabId === 'mesh' && typeof loadMeshFlowsMatrix === 'function') loadMeshFlowsMatrix();
  applyStaggerToView(tabId);
  lucide.createIcons();
}

/* ---------- Live Mesh Operational Flow Ribbon & Executive Matrix (v2027.58) ---------- */
function toggleMeshFlowDetails() {
  const drawer = document.getElementById('mf-details-drawer');
  const btn = document.getElementById('mf-toggle-btn');
  if (!drawer) return;
  const hidden = drawer.classList.toggle('hidden');
  if (btn) btn.textContent = hidden ? '▸ Checklist' : '▾ Checklist';
}

async function loadActiveMeshFlow(tabId) {
  const bar = document.getElementById('active-mesh-flow-bar');
  if (!bar || !tabId) return;
  try {
    const res = await apiFetch(`/mesh-flows/${encodeURIComponent(tabId)}`);
    if (!res.ok) return;
    const fl = await res.json();
    const layerEl = document.getElementById('mf-layer-badge');
    const titleEl = document.getElementById('mf-title');
    const ownerEl = document.getElementById('mf-owner');
    const statusEl = document.getElementById('mf-status-pill');
    const stagesEl = document.getElementById('mf-stages-row');
    const purposeEl = document.getElementById('mf-purpose');
    const verifyEl = document.getElementById('mf-verify');
    const linksEl = document.getElementById('mf-links');

    if (layerEl) layerEl.textContent = fl.layer;
    if (titleEl) titleEl.textContent = fl.title;
    if (ownerEl) ownerEl.textContent = `• ${fl.owner_role}`;
    if (statusEl) {
      const ok = fl.overall_status === 'healthy';
      statusEl.className = ok
        ? 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
        : 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40';
      statusEl.textContent = ok
        ? `✓ Operacional (${fl.healthy_stages}/${fl.total_stages})`
        : `⚠ Atenção (${fl.healthy_stages}/${fl.total_stages})`;
    }
    if (stagesEl) {
      stagesEl.innerHTML = (fl.stages || []).map((st, idx) => {
        const ok = st.status === 'healthy';
        return `
          <button type="button" onclick="switchTab('${escapeJsAttr(st.target_tab)}')" class="text-left p-2 rounded-xl border ${ok ? 'bg-emerald-500/5 border-emerald-500/25 hover:border-emerald-400' : 'bg-amber-500/10 border-amber-500/35 hover:border-amber-400'} transition flex items-center justify-between gap-2">
            <div class="min-w-0">
              <div class="text-[9.5px] font-mono ${ok ? 'text-emerald-300' : 'text-amber-300'} font-bold">${escapeHtml(st.stage)}. ${escapeHtml(st.label)}</div>
              <div class="text-[9.5px] text-gray-400 truncate">${escapeHtml(st.note || st.target_tab)}</div>
            </div>
            <div class="flex items-center gap-1 shrink-0">
              <span class="font-mono font-extrabold text-xs ${ok ? 'text-white' : 'text-amber-200'}">${escapeHtml(st.live_value)}</span>
              ${idx < 3 ? '<span class="text-gray-600 text-[10px]">→</span>' : ''}
            </div>
          </button>
        `;
      }).join('');
    }
    if (purposeEl) purposeEl.innerHTML = `<b class="text-cyan-300">Propósito no Mesh:</b> ${escapeHtml(fl.purpose)}`;
    if (verifyEl) verifyEl.innerHTML = `<b class="text-amber-300">Verificação Operacional:</b> ${escapeHtml(fl.verify_action)}`;
    if (linksEl) {
      const up = (fl.upstream || []).map(t => `<button type="button" onclick="switchTab('${escapeJsAttr(t)}')" class="px-2 py-0.5 rounded bg-gray-900 hover:bg-gray-800 border border-gray-700 text-gray-300 text-[10px]">← ${escapeHtml(t)}</button>`).join('');
      const dn = (fl.downstream || []).map(t => `<button type="button" onclick="switchTab('${escapeJsAttr(t)}')" class="px-2 py-0.5 rounded bg-cyan-950/60 hover:bg-cyan-900 border border-cyan-500/35 text-cyan-200 text-[10px]">${escapeHtml(t)} →</button>`).join('');
      linksEl.innerHTML = `${up}${dn}<button type="button" onclick="switchTab('mesh')" class="px-2 py-0.5 rounded bg-amber-500/20 hover:bg-amber-500/35 border border-amber-500/40 text-amber-200 text-[10px] font-bold">Mapa do Mesh</button>`;
    }
  } catch (err) {
    console.warn('loadActiveMeshFlow error:', err);
  }
}

async function loadMeshFlowsMatrix() {
  const grid = document.getElementById('mesh-flows-matrix-grid');
  if (!grid) return;
  try {
    const res = await apiFetch('/mesh-flows/');
    if (!res.ok) return;
    const data = await res.json();
    const badge = document.getElementById('mesh-flows-summary-badge');
    if (badge) {
      badge.textContent = `${data.operational_count}/${data.total_capabilities} Operacionais`;
    }
    grid.innerHTML = (data.flows || []).map(fl => {
      const ok = fl.overall_status === 'healthy';
      return `
        <div class="p-3.5 rounded-xl bg-gray-900/90 border ${ok ? 'border-emerald-500/25' : 'border-amber-500/40'} flex flex-col justify-between gap-2">
          <div class="space-y-1.5">
            <div class="flex items-start justify-between gap-2">
              <div class="min-w-0">
                <div class="font-bold text-white text-xs truncate">${escapeHtml(fl.title)}</div>
                <div class="text-[9.5px] text-cyan-300 font-mono">${escapeHtml(fl.layer)}</div>
              </div>
              <span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold shrink-0 ${ok ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'}">${escapeHtml(fl.healthy_stages)}/${escapeHtml(fl.total_stages)}</span>
            </div>
            <div class="text-[10px] text-gray-400 leading-snug">${escapeHtml(fl.purpose)}</div>
            <div class="flex flex-wrap gap-1 pt-1">
              ${(fl.stages || []).map(s => `<span class="px-1.5 py-0.5 rounded text-[9px] font-mono ${s.status === 'healthy' ? 'bg-black/50 text-emerald-300 border border-gray-800' : 'bg-amber-500/15 text-amber-200 border border-amber-500/30'}">${escapeHtml(s.label)}: ${escapeHtml(s.live_value)}</span>`).join('')}
            </div>
          </div>
          <div class="flex items-center justify-between pt-2 border-t border-gray-800">
            <span class="text-[9.5px] text-gray-500 truncate">${escapeHtml(fl.owner_role)}</span>
            <button type="button" onclick="switchTab('${escapeJsAttr(fl.tab_id)}')" class="px-2.5 py-1 rounded bg-cyan-600/25 hover:bg-cyan-600 text-cyan-200 hover:text-white text-[10px] font-bold">Abrir Módulo →</button>
          </div>
        </div>
      `;
    }).join('');
  } catch (err) {
    console.warn('loadMeshFlowsMatrix error:', err);
  }
}

async function changeLanguage(lang) {
  window.pantheraLocale.lang = lang;
  localStorage.setItem('panthera_lang', lang);
  applyTranslations();
  renderRoleSpotlight();
  if (state.charts.radar) {
    state.charts.radar.data.datasets[0].label = t('chartPosture');
    state.charts.radar.update();
  }
  if (state.charts.bar) {
    state.charts.bar.data.datasets[0].label = t('chartCompliance');
    state.charts.bar.update();
  }
  if (state.charts.doughnut) {
    state.charts.doughnut.data.labels = [t('chartAttended'), t('chartInProgress')];
    state.charts.doughnut.update();
  }
  if (state.connectors.length) {
    const hb = document.getElementById('header-connectors-badge');
    if (hb) hb.textContent = `${state.connectors.length} ${t('connectorsActiveSuffix')}`;
  }
  if (typeof loadCopilotSuggestions === 'function') loadCopilotSuggestions();
  if (state.activeTab === 'cockpit') loadDashboardSummary();
  if (state.activeTab === 'orgs') loadOrgsTab();
  if (state.activeTab === 'spatial') loadSpatialTab();
  if (state.activeTab === 'audit') loadAuditLogs();
  if (state.activeTab === 'itsm') loadItsmAndDispatchTab();
  if (state.activeTab === 'agents') loadAgentsTab();
  if (state.activeTab === 'resilience') loadResilienceTab();
  if (state.activeTab === 'academy') loadAcademyTab();
  if (state.activeTab === 'reports') loadReportsTab();
  if (state.online && state.token) {
    await apiFetch('/auth/preferences', { method: 'PUT', body: JSON.stringify({ preferred_language: lang }) });
  }
  showToast(t('prefsSaved'), 'info');
}

async function changeTimezone(tz) {
  window.pantheraLocale.tz = tz;
  localStorage.setItem('panthera_tz', tz);
  if (state.activeTab === 'audit') loadAuditLogs();
  if (state.activeTab === 'itsm') loadItsmAndDispatchTab();
  if (state.activeTab === 'iam') loadIamTab();
  if (state.online && state.token) {
    await apiFetch('/auth/preferences', { method: 'PUT', body: JSON.stringify({ timezone: tz }) });
  }
  showToast(`${t('prefsSaved')} (${tz})`, 'info');
}

function setDashboardLens(lens) {
  state.dashboardLens = lens;
  document.querySelectorAll('.lens-btn').forEach(btn => {
    btn.className = 'lens-btn px-2.5 py-1 rounded-full bg-gray-800 text-gray-300 hover:bg-gray-700';
  });
  const active = document.getElementById(`lens-${lens}`);
  if (active) active.className = 'lens-btn px-2.5 py-1 rounded-full bg-amber-500 text-black font-bold';
  renderRoleSpotlight();
}

function renderRoleSpotlight() {
  const el = document.getElementById('role-spotlight-panel');
  if (!el || !state.lastSummary) return;
  const s = state.lastSummary;
  const c = state.lastCriteria || {};
  const l = s.csma_layers || {};
  const cardsByLens = {
    ciso: [
      ['Postura Executiva', `${s.overall_security_posture_score}%`, s.ciso_risk_index, 'cockpit', 'amber'],
      ['Critérios Atendidos', `${c.criteria_attended || 0}/${c.criteria_total || 9}`, `Média ${c.overall_criteria_score || 0}%`, 'grc', 'emerald'],
      ['LGPD & Frameworks', `LGPD ${s.framework_compliance?.LGPD || 0}%`, `NIST ${s.framework_compliance?.['NIST CSF 2.0'] || 0}% | ISO ${s.framework_compliance?.['ISO/IEC 27001'] || 0}%`, 'grc', 'blue'],
    ],
    blue: [
      ['Incidentes Ativos', `${l.layer4_operations_soar?.active_incidents ?? 0}`, `Auto-contenção ${l.layer4_operations_soar?.auto_contained_rate_pct ?? 0}%`, 'blue', 'red'],
      ['Eventos OCSF', `${Number(s.total_ocsf_events_synced || 0).toLocaleString()}`, `${s.events_per_second || 0} EPS`, 'csma', 'blue'],
      ['Sessões CAEP Revogadas', `${l.layer1_identity_fabric?.caep_revoked_sessions ?? 0}`, `Latência ${l.layer1_identity_fabric?.avg_caep_latency_ms ?? 0}ms`, 'csma', 'emerald'],
    ],
    red: [
      ['Cobertura MITRE v20', `${s.mitre_attack_coverage}%`, 'Adversary Emulation', 'red', 'emerald'],
      ['Exposições KEV / EPSS', `${l.layer3_policy_posture?.cisa_kev_active_exploits ?? 0}`, `${l.layer3_policy_posture?.ctem_vulns_tracked ?? 0} CVEs monitoradas`, 'red', 'amber'],
      ['Shift-Left DevSecOps', 'SAST/SBOM/IaC', 'SARIF & CycloneDX ativos', 'sase', 'purple'],
    ],
    arch: [
      ['Zero Trust Readiness', `${s.zero_trust_readiness}%`, 'FIDO2 + Microsegmentação', 'arch', 'emerald'],
      ['Prontidão PQC (FIPS)', `${s.pqc_migration_progress}%`, 'ML-KEM / ML-DSA', 'arch', 'purple'],
      ['Políticas OPA / Rego', `${l.layer3_policy_posture?.enforced_rules ?? 0}/${l.layer3_policy_posture?.compiled_rego_rules ?? 0}`, `Drift: ${l.layer3_policy_posture?.drift_detected ?? 0}`, 'csma', 'blue'],
    ],
    auditor: [
      ['Segregação de Funções', '8 Papéis RBAC', 'Verificação de conflitos SoD', 'iam', 'indigo'],
      ['Trilha SHA-256', 'Audit Chain', 'Verificação anti-adulteração', 'audit', 'cyan'],
      ['LGPD Art. 46 / 48', `${s.framework_compliance?.LGPD || 0}%`, 'Prontidão ANPD & RIPD', 'grc', 'emerald'],
    ],
    peers: [
      ['Tickets ITSM', 'ServiceNow / Jira / GLPI', 'Sincronização bidirecional', 'itsm', 'pink'],
      ['Canais de Disparo', 'Teams / Slack / Email', 'Alertas & briefings executivos', 'itsm', 'amber'],
      ['Panthera Academy', '10 Cursos & Phishing', 'Certificados por papel', 'academy', 'amber'],
    ],
  };
  const cards = cardsByLens[state.dashboardLens] || cardsByLens.ciso;
  el.innerHTML = cards.map(([title, val, sub, target, color]) => `
    <button onclick="switchTab('${target}')" class="text-left p-3 rounded-xl bg-gray-950/90 border border-gray-800 hover:border-${color}-500/50 transition space-y-1">
      <div class="text-[10px] text-gray-400 uppercase font-semibold">${escapeHtml(title)}</div>
      <div class="text-lg font-extrabold text-${color}-400">${escapeHtml(val)}</div>
      <div class="text-[11px] text-gray-300">${escapeHtml(sub)}</div>
    </button>
  `).join('');
}

function switchRole(role) {
  if (role === 'ciso') switchTab('cockpit');
  else if (role === 'blue') switchTab('blue');
  else if (role === 'red') switchTab('red');
  else if (role === 'arch') switchTab('mesh');
}

async function checkHealthAndProfile() {
  try {
    const res = await fetch(HEALTH_URL);
    if (!res.ok) throw new Error('unhealthy');
    const health = await res.json();
    updateApiBadge(true, health.demo_mode && !state.token);

    if (state.token || health.demo_mode) {
      const meRes = await apiFetch('/auth/me');
      if (meRes.ok) {
        const me = await meRes.json();
        state.user = me.user;
        document.getElementById('current-user-name').textContent = me.user.username || me.user.sub || 'Operator';
        document.getElementById('current-user-role').textContent = `${me.user.role}${me.demo_mode ? ' (demo)' : ' (JWT)'}`;
      }
    }
  } catch {
    updateApiBadge(false);
  }
}

async function submitLogin(e) {
  e.preventDefault();
  const username_or_email = document.getElementById('login-user').value.trim();
  const password = document.getElementById('login-pass').value;
  try {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username_or_email, password })
    });
    const data = await res.json();
    if (!res.ok) {
      triggerShake('login-pass');
      triggerShake(document.querySelector('#modal-login .glass-card'));
      showToast(data.detail || 'Credenciais inválidas', 'error');
      return;
    }
    state.token = data.access_token;
    sessionStorage.setItem('panthera_jwt', state.token);
    document.getElementById('current-user-name').textContent = data.full_name;
    document.getElementById('current-user-role').textContent = `${data.role} (JWT)`;
    updateApiBadge(true, false);
    closeModal('modal-login');
    showToast(`Bem-vindo, ${data.full_name} [${data.role}]`, 'success');
    loadDashboardSummary();
  } catch {
    showToast('Erro de conexão com o servidor de autenticação.', 'error');
  }
}

async function passkeyLogin() {
  try {
    const res = await fetch(`${API_BASE}/auth/passkey-login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        credential_id: 'FIDO2-BROWSER-WEBAUTHN',
        client_data_json: 'eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0=',
        authenticator_data: 'webauthn-assertion',
        signature: 'sig-verified',
        username_or_email: document.getElementById('login-user').value.trim() || undefined
      })
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.detail || 'Falha na autenticação Passkey', 'error');
      return;
    }
    state.token = data.access_token;
    sessionStorage.setItem('panthera_jwt', state.token);
    document.getElementById('current-user-name').textContent = data.full_name;
    document.getElementById('current-user-role').textContent = `${data.role} (Passkey)`;
    updateApiBadge(true, false);
    closeModal('modal-login');
    showToast(`Passkey FIDO2 verificada para ${data.username}`, 'success');
  } catch {
    showToast('Falha ao conectar ao endpoint Passkey.', 'error');
  }
}

async function logoutSession() {
  try { await apiFetch('/auth/logout', { method: 'POST' }); } catch {}
  state.token = null;
  sessionStorage.removeItem('panthera_jwt');
  closeModal('modal-login');
  showToast('Sessão encerrada.', 'info');
  checkHealthAndProfile();
}

/* ---------- Global Search ---------- */
let searchTimer = null;
function handleGlobalSearch(query) {
  clearTimeout(searchTimer);
  const box = document.getElementById('global-search-results');
  if (!query || query.trim().length < 2) {
    box.classList.add('hidden');
    return;
  }
  searchTimer = setTimeout(async () => {
    try {
      const res = await apiFetch(`/dashboard/search?q=${encodeURIComponent(query.trim())}`);
      if (!res.ok) return;
      const data = await res.json();
      if (!data.results.length) {
        box.innerHTML = `<div class="p-3 text-xs text-gray-400">Nenhum resultado para "${escapeHtml(query)}"</div>`;
      } else {
        box.innerHTML = data.results.map(r => `
          <button onclick="document.getElementById('global-search-results').classList.add('hidden'); navigateToProducedItem('${escapeJsAttr(r.tab)}', '${escapeJsAttr(r.id)}', '${escapeJsAttr(r.type)}')"
            class="w-full text-left p-2.5 hover:bg-gray-800/80 transition flex items-center justify-between gap-2 text-xs">
            <div class="truncate">
              <div class="font-semibold text-white truncate">${escapeHtml(r.title)}</div>
              <div class="text-[10px] text-gray-400">${escapeHtml(r.type)} • <span class="font-mono text-amber-400">${escapeHtml(r.id)}</span></div>
            </div>
            <span class="text-[10px] text-gray-300 whitespace-nowrap">${escapeHtml(r.meta)}</span>
          </button>
        `).join('');
      }
      box.classList.remove('hidden');
    } catch {}
  }, 200);
}

document.addEventListener('click', (ev) => {
  const box = document.getElementById('global-search-results');
  const input = document.getElementById('global-search-input');
  if (box && input && !box.contains(ev.target) && ev.target !== input) {
    box.classList.add('hidden');
  }
});

/* ---------- Tab 1: Dashboard Cockpit ---------- */
async function loadDashboardSummary() {
  try {
    const res = await apiFetch('/dashboard/summary');
    if (!res.ok) return;
    const data = await res.json();

    animateNumber(document.getElementById('overall-score-display'), data.overall_security_posture_score, { decimals: 1, suffix: '%' });
    document.getElementById('ciso-risk-display').textContent = `CISO Risk Tier: ${data.ciso_risk_index}`;
    animateNumber(document.getElementById('total-tools-display'), data.connected_tools_count, { suffix: ' Ativos' });
    document.getElementById('header-connectors-badge').textContent = `${data.connected_tools_count} ${t('connectorsActiveSuffix')}`;
    const federalCount = Number(data.federal_feeds_count ?? data.csma_layers?.layer4_operations_soar?.federal_feeds ?? 0);
    document.getElementById('tools-breakdown-display').innerHTML =
      `<span><b class="text-emerald-400">${data.open_source_tools_count}</b> Open-Source</span><span><b class="text-amber-400">${data.enterprise_tools_count}</b> Enterprise</span>` +
      (federalCount > 0 ? `<span><b class="text-cyan-400">${federalCount}</b> Federal</span>` : '');
    animateNumber(document.getElementById('eps-display'), data.events_per_second || 0, { decimals: 1, suffix: ' EPS', formatLocale: true });
    document.getElementById('ocsf-total-display').textContent = `${Number(data.total_ocsf_events_synced || 0).toLocaleString()} eventos normalizados`;
    animateNumber(document.getElementById('mitre-kpi-display'), data.mitre_attack_coverage, { decimals: 1, suffix: '%' });
    document.getElementById('zt-pqc-kpi-display').innerHTML =
      `<span>Zero Trust: <b>${data.zero_trust_readiness}%</b></span><span>PQC: <b>${data.pqc_migration_progress}%</b></span>`;

    // Render CSMA 4 layers
    const layers = data.csma_layers || {};
    const l1 = layers.layer1_identity_fabric || {};
    const l2 = layers.layer2_telemetry_analytics || {};
    const l3 = layers.layer3_policy_posture || {};
    const l4 = layers.layer4_operations_soar || {};
    document.getElementById('cockpit-csma-layers').innerHTML = [
      { n: 1, title: 'Identity Fabric', badge: 'CAEP/SSF', color: 'emerald', rows: [['Identidades', l1.total_identities], ['Sessões Ativas', l1.caep_active_sessions], ['CIEM Alertas', l1.ciem_excessive_privileges]] },
      { n: 2, title: 'Análise & Telemetria', badge: 'OCSF v1.2', color: 'blue', rows: [['Eventos', Number(l2.total_normalized_events || 0).toLocaleString()], ['Correlações', l2.cross_domain_correlations], ['Threat Feeds', l2.active_threat_feeds]] },
      { n: 3, title: 'Políticas & Postura', badge: 'OPA/Rego', color: 'purple', rows: [['Regras Ativas', `${l3.enforced_rules}/${l3.compiled_rego_rules}`], ['Drift', l3.drift_detected], ['CVEs/KEV', `${l3.ctem_vulns_tracked} (${l3.cisa_kev_active_exploits})`]] },
      { n: 4, title: 'Cockpit & SOAR', badge: 'Sub-5s', color: 'amber', rows: [['Incidentes Ativos', l4.active_incidents], ['Auto-Contenção', `${l4.auto_contained_rate_pct}%`], ['MTTR', `${l4.mean_response_time_sec}s`]] }
    ].map(l => `
      <div class="glass-card rounded-2xl p-4 border border-${l.color}-500/30 space-y-2">
        <div class="flex items-center justify-between">
          <div class="text-xs font-bold text-white flex items-center gap-1.5">
            <span class="w-5 h-5 rounded-full bg-${l.color}-500/20 text-${l.color}-400 flex items-center justify-center text-[10px]">${l.n}</span>
            ${l.title}
          </div>
          <span class="px-1.5 py-0.5 rounded bg-${l.color}-500/20 text-${l.color}-300 text-[10px] font-bold">${l.badge}</span>
        </div>
        <div class="p-2 rounded-lg bg-gray-950/70 border border-gray-800 space-y-1 text-[11px]">
          ${l.rows.map(([k, v]) => `<div class="flex justify-between text-gray-400"><span>${k}</span><b class="text-white">${escapeHtml(v)}</b></div>`).join('')}
        </div>
      </div>
    `).join('');

    // Render active triage incidents
    const incContainer = document.getElementById('active-incidents-container');
    if (data.active_incidents_triage && data.active_incidents_triage.length) {
      incContainer.innerHTML = data.active_incidents_triage.map(i => `
        <div class="p-3 rounded-xl bg-gray-900/90 border border-gray-800 flex items-start justify-between gap-3">
          <div class="text-xs space-y-0.5">
            <div class="flex items-center gap-1.5 flex-wrap">
              <span class="px-1.5 py-0.5 rounded text-[10px] font-bold ${severityBadge(i.severity)}">${escapeHtml(i.severity)}</span>
              <span class="font-mono text-gray-400">${escapeHtml(i.incident_number)}</span>
              ${i.mitre_technique ? `<span class="px-1.5 py-0.5 rounded bg-blue-500/15 text-blue-300 font-mono text-[10px]">${escapeHtml(i.mitre_technique)}</span>` : ''}
            </div>
            <div class="font-semibold text-gray-200">${escapeHtml(i.title)}</div>
            <div class="text-[11px] text-gray-400">${escapeHtml(i.asset)} • ${escapeHtml(i.status)}</div>
          </div>
          <button onclick="executePlaybook('${escapeHtml(i.incident_number)}', 'PB-01')" class="px-2 py-1 bg-red-600 hover:bg-red-500 text-white rounded text-[10px] font-bold whitespace-nowrap">Isolar</button>
        </div>
      `).join('');
    } else {
      incContainer.innerHTML = `<div class="text-xs text-gray-500">Nenhum incidente ativo.</div>`;
    }

    // Render Top KEV
    document.getElementById('cockpit-top-kev').innerHTML = (data.top_critical_epss_kev || []).map(v => `
      <div class="p-3 rounded-xl bg-gray-900/90 border border-gray-800 flex items-center justify-between gap-2 text-xs">
        <div>
          <div class="flex items-center gap-1.5">
            <span class="font-mono font-bold text-amber-400">${escapeHtml(v.cve_id)}</span>
            ${v.in_kev ? `<span class="px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 text-[9px] font-bold">CISA KEV</span>` : ''}
          </div>
          <div class="text-gray-200 font-medium">${escapeHtml(v.name)}</div>
          <div class="text-[10px] text-gray-400">${escapeHtml(v.asset)} • ${escapeHtml(v.status)}</div>
        </div>
        <div class="text-right font-mono text-[11px] whitespace-nowrap">
          <div class="text-white">CVSS ${escapeHtml(v.cvss)}</div>
          <div class="text-amber-300">EPSS ${(Number(v.epss) * 100).toFixed(1)}%</div>
        </div>
      </div>
    `).join('');

    state.lastSummary = data;
    updateCharts(data);
    loadNineCriteriaMatrix();
    renderRoleSpotlight();
    loadFullOperationsVisibility();
    renderActiveOrgBanner();
    lucide.createIcons();
  } catch (err) {
    console.error(err);
  }
}

function severityBadge(sev) {
  if (sev === 'Critical') return 'bg-red-500/20 text-red-300';
  if (sev === 'High') return 'bg-amber-500/20 text-amber-300';
  if (sev === 'Medium') return 'bg-blue-500/20 text-blue-300';
  return 'bg-gray-700 text-gray-300';
}

function updateCharts(summary) {
  const radarCtx = document.getElementById('pillarRadarChart')?.getContext('2d');
  if (radarCtx) {
    const labels = (summary.pillars || []).map(p => {
      const base = p.pillar.split(' (')[0].trim();
      const parts = base.split(' ');
      return (base.length > 13 && parts.length >= 2) ? [parts[0], parts.slice(1).join(' ')] : base;
    });
    const values = (summary.pillars || []).map(p => p.score);
    if (state.charts.radar) {
      state.charts.radar.data.labels = labels;
      state.charts.radar.data.datasets[0].data = values;
      state.charts.radar.update();
    } else {
      state.charts.radar = new Chart(radarCtx, {
        type: 'radar',
        data: {
          labels,
          datasets: [{
            label: t('chartPosture'),
            data: values,
            backgroundColor: 'rgba(217, 119, 6, 0.25)',
            borderColor: '#F59E0B',
            pointBackgroundColor: '#F59E0B'
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          layout: { padding: { left: 16, right: 16, top: 6, bottom: 6 } },
          scales: {
            r: {
              min: 0, max: 100,
              grid: { color: 'rgba(75, 85, 99, 0.35)' },
              angleLines: { color: 'rgba(75, 85, 99, 0.35)' },
              pointLabels: { color: '#D1D5DB', font: { size: 10 }, padding: 6 },
              ticks: { display: false }
            }
          },
          plugins: { legend: { display: false } }
        }
      });
    }
  }

  const barCtx = document.getElementById('frameworkBarChart')?.getContext('2d');
  if (barCtx && summary.framework_compliance) {
    const labels = Object.keys(summary.framework_compliance);
    const values = Object.values(summary.framework_compliance);
    if (state.charts.bar) {
      state.charts.bar.data.labels = labels;
      state.charts.bar.data.datasets[0].data = values;
      state.charts.bar.update();
    } else {
      state.charts.bar = new Chart(barCtx, {
        type: 'bar',
        data: {
          labels,
          datasets: [{
            label: t('chartCompliance'),
            data: values,
            backgroundColor: ['#10B981', '#3B82F6', '#8B5CF6', '#F59E0B'],
            borderRadius: 8
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            y: { min: 0, max: 100, grid: { color: 'rgba(75, 85, 99, 0.25)' }, ticks: { color: '#9CA3AF' } },
            x: { grid: { display: false }, ticks: { color: '#D1D5DB' } }
          },
          plugins: { legend: { display: false } }
        }
      });
    }
  }
}

function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, 1500);
}

function openBlobInNewTab(blob, fallbackFilename) {
  const url = URL.createObjectURL(blob);
  const win = window.open(url, '_blank', 'noopener,noreferrer');
  if (!win) {
    triggerBlobDownload(blob, fallbackFilename);
    showToast('Popup bloqueado — relatório baixado como arquivo HTML.', 'info');
  } else {
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }
}

async function exportReport(reportKey, format = 'csv', opts = {}) {
  try {
    const params = new URLSearchParams({ format });
    if (opts.framework) params.set('framework', opts.framework);
    if (opts.search) params.set('search', opts.search);
    if (opts.resource_type) params.set('resource_type', opts.resource_type);
    const res = await apiFetch(`/reports/export/${encodeURIComponent(reportKey)}?${params.toString()}`);
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      return showToast(err.detail || `Falha ao exportar relatório (${reportKey}).`, 'error');
    }
    const blob = await res.blob();
    const ext = format === 'markdown' ? 'md' : format;
    const filename = `panthera_${reportKey}.${ext}`;
    if (format === 'html') {
      openBlobInNewTab(blob, filename);
      showToast(`Relatório HTML/PDF (${reportKey}) aberto em nova aba.`, 'success');
    } else {
      triggerBlobDownload(blob, filename);
      showToast(`Relatório ${filename} exportado com sucesso.`, 'success');
    }
  } catch {
    showToast(`Erro ao exportar ${reportKey}.`, 'error');
  }
}

async function downloadExecutiveReport(format) {
  try {
    const res = await apiFetch(`/dashboard/report?format=${encodeURIComponent(format)}`);
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      return showToast(err.detail || 'Falha ao gerar relatório executivo.', 'error');
    }
    const blob = await res.blob();
    const ext = format === 'markdown' ? 'md' : format;
    const filename = `panthera_ciso_report.${ext}`;
    if (format === 'html') {
      openBlobInNewTab(blob, filename);
      showToast('Relatório Executivo HTML/PDF aberto em nova aba.', 'success');
    } else {
      triggerBlobDownload(blob, filename);
      showToast(`Relatório executivo (${format.toUpperCase()}) exportado.`, 'success');
    }
  } catch {
    showToast('Erro ao exportar relatório.', 'error');
  }
}

/* ---------- Tab: Unified Reports Catalog ---------- */
state.reportsCatalog = [];
async function loadReportsTab() {
  const res = await apiFetch('/reports/catalog');
  if (!res.ok) return showToast('Falha ao carregar catálogo de relatórios.', 'error');
  const data = await res.json();
  state.reportsCatalog = data.reports || [];
  const grpSel = document.getElementById('reports-filter-group');
  if (grpSel && grpSel.options.length <= 1) {
    const groups = [...new Set(state.reportsCatalog.map(r => r.group))];
    groups.forEach(g => {
      const opt = document.createElement('option');
      opt.value = g;
      opt.textContent = g;
      grpSel.appendChild(opt);
    });
  }
  renderReportsCatalog();
}

function renderReportsCatalog() {
  const q = (document.getElementById('reports-filter-search')?.value || '').toLowerCase().trim();
  const grp = document.getElementById('reports-filter-group')?.value || '';
  const list = state.reportsCatalog.filter(r => {
    const mQ = !q || r.title.toLowerCase().includes(q) || r.key.toLowerCase().includes(q) || r.group.toLowerCase().includes(q);
    const mG = !grp || r.group === grp;
    return mQ && mG;
  });
  const badge = document.getElementById('reports-count-badge');
  if (badge) badge.textContent = `${list.length} relatórios`;
  const grid = document.getElementById('reports-catalog-grid');
  if (!grid) return;
  const fmtColor = { csv: 'emerald', json: 'blue', html: 'amber', markdown: 'purple' };
  const fmtLabel = { csv: 'CSV (Excel)', json: 'JSON', html: 'HTML / PDF', markdown: 'Markdown' };
  grid.innerHTML = list.map(r => `
    <div class="glass-card rounded-2xl p-4 border ${r.allowed ? 'border-gray-800 hover:border-amber-500/40' : 'border-red-500/30 opacity-70'} flex flex-col justify-between space-y-3 text-xs transition">
      <div class="space-y-1">
        <div class="flex justify-between items-center gap-2">
          <span class="px-2 py-0.5 rounded bg-gray-800 text-amber-300 text-[10px] font-bold">${escapeHtml(r.group)}</span>
          ${r.allowed ? '<span class="text-[10px] text-emerald-400">✓ Liberado</span>' : `<span class="text-[10px] text-red-400">🔒 ${escapeHtml(r.permission)}</span>`}
        </div>
        <div class="font-bold text-white text-sm">${escapeHtml(r.title)}</div>
        <div class="font-mono text-[10px] text-gray-500">${escapeHtml(r.key)}</div>
      </div>
      <div class="flex flex-wrap gap-1.5 pt-2 border-t border-gray-800">
        ${(r.formats || ['csv', 'json', 'html']).map(f => `
          <button ${r.allowed ? `onclick="exportReport('${escapeJsAttr(r.key)}', '${escapeJsAttr(f)}')"` : 'disabled'}
            class="px-2.5 py-1 rounded-lg bg-${fmtColor[f] || 'gray'}-500/15 hover:bg-${fmtColor[f] || 'gray'}-500/25 border border-${fmtColor[f] || 'gray'}-500/30 text-${fmtColor[f] || 'gray'}-300 font-semibold text-[10px] disabled:opacity-40 disabled:cursor-not-allowed transition">
            ${fmtLabel[f] || f.toUpperCase()}
          </button>
        `).join('')}
      </div>
    </div>
  `).join('') || '<div class="text-xs text-gray-400">Nenhum relatório encontrado para o filtro.</div>';
}

/* ---------- Tab 2: Interactive CSMA Mesh Map ---------- */
state.mesh = {
  topo: null,
  nodes: [],      // { id, label, type, layer, color, connector_key, latency, status, x, y }
  edges: [],      // { from, to }
  layout: 'radial',
  layerFilter: '',
  searchQuery: '',
  selectedId: null,
  showVolume: true,
  totalVolume: 0,
  panX: 0,
  panY: 0,
  zoom: 1,
  initialized: false,
};

function _formatCompactVolume(n) {
  const num = Number(n || 0);
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(1)}M`;
  if (num >= 1_000) return `${(num / 1_000).toFixed(1)}k`;
  return String(num);
}

function toggleMeshVolume() {
  state.mesh.showVolume = !state.mesh.showVolume;
  const btn = document.getElementById('mesh-vol-toggle');
  if (btn) {
    btn.textContent = state.mesh.showVolume ? '📊 Volume: ON' : '📊 Volume: OFF';
    btn.className = state.mesh.showVolume
      ? 'px-2.5 py-1.5 bg-emerald-600/25 border border-emerald-500/40 text-emerald-300 font-bold rounded-lg'
      : 'px-2.5 py-1.5 bg-gray-800 border border-gray-700 text-gray-300 font-semibold rounded-lg';
  }
  renderMeshMap();
}

function renderMeshTelemetryBar() {
  const bar = document.getElementById('mesh-telemetry-bar');
  if (!bar) return;
  const conns = state.connectors || [];
  const totalVol = conns.reduce((acc, c) => acc + Number(c.records_synced_count || 0), 0);
  state.mesh.totalVolume = totalVol;
  const avgLat = conns.length ? conns.reduce((a, c) => a + Number(c.latency_ms || 0), 0) / conns.length : 0;
  const estEps = Math.max(0, totalVol / 3600);
  const top = conns.slice().sort((a, b) => Number(b.records_synced_count || 0) - Number(a.records_synced_count || 0))[0];
  renderKpiActionStrip('mesh-telemetry-bar', [
    { label: 'Total Eventos Trafegados', value: totalVol, formatLocale: true, color: 'amber', sub: `${conns.length} conectores ativos` },
    { label: 'Throughput Estimado', value: estEps, decimals: 1, suffix: ' EPS', color: 'emerald', sub: `${(totalVol * 0.6 / 1024).toFixed(1)} MB estimado` },
    { label: 'Maior Origem (Top Talker)', value: top ? Number(top.records_synced_count || 0) : 0, formatLocale: true, color: 'cyan', sub: top ? top.name : '-' },
    { label: 'Latência Média da Malha', value: avgLat, decimals: 1, suffix: ' ms', color: avgLat > 40 ? 'amber' : 'emerald', sub: 'Handshake CSMA' },
  ]);
}

const MESH_LAYER_META = {
  LAYER_IDENTITY: { label: 'Identity Fabric', sub: 'CAEP / SSF', color: '#10B981' },
  LAYER_ANALYTICS: { label: 'OCSF Telemetry', sub: 'SIEM / XDR', color: '#3B82F6' },
  LAYER_POLICY: { label: 'Policy OPA', sub: 'Rego / CTEM', color: '#A855F7' },
  LAYER_DASHBOARD: { label: 'Cockpit & SOAR', sub: 'Sub-5s Mesh', color: '#F59E0B' },
};

function _connectorStatusColor(conn) {
  const s = (conn?.status || '').toLowerCase();
  if (s.includes('error') || s.includes('offline') || s.includes('fail')) return '#EF4444';
  if (s.includes('degrad') || s.includes('warn') || s.includes('sync')) return '#F59E0B';
  return '#10B981';
}

async function refreshMeshTopology() {
  try {
    const [topoRes] = await Promise.all([
      apiFetch('/connectors/mesh-topology'),
      loadConnectors(),
    ]);
    if (!topoRes.ok) return;
    const topo = await topoRes.json();
    state.mesh.topo = topo;
    document.getElementById('mesh-counts-label').textContent = `${topo.total_nodes} nós / ${topo.total_edges} arestas`;
    renderMeshTelemetryBar();
    computeMeshLayout(state.mesh.layout);
    renderMeshMap();
    if (!state.mesh.initialized) {
      bindMeshInteractions();
      state.mesh.initialized = true;
    }
  } catch (err) {
    console.error('Mesh load error:', err);
  }
}

function computeMeshLayout(mode) {
  const topo = state.mesh.topo;
  if (!topo) return;
  const cx = 580;
  const cy = 350;
  const layerIds = Object.keys(MESH_LAYER_META);
  const byId = Object.fromEntries(topo.nodes.map(n => [n.id, n]));
  const connByKey = Object.fromEntries(state.connectors.map(c => [c.connector_key, c]));

  const nodes = [
    { id: 'HUB_PANTHERA', label: 'Panthera onca', type: 'hub', layer: '', color: '#F59E0B', x: cx, y: cy, r: 44 },
  ];
  const edges = [];

  if (mode === 'hierarchical') {
    const colXs = [150, 435, 725, 1010];
    nodes[0].x = cx;
    nodes[0].y = 66;
    nodes[0].r = 36;

    layerIds.forEach((lid, lIdx) => {
      const lx = colXs[lIdx];
      const ly = 185;
      const meta = MESH_LAYER_META[lid];
      nodes.push({ id: lid, label: meta.label, sub: meta.sub, type: 'layer', layer: lid, color: meta.color, x: lx, y: ly, r: 30 });
      edges.push({ from: 'HUB_PANTHERA', to: lid, color: meta.color });

      const toolIds = topo.edges.filter(e => e.from === lid).map(e => e.to);
      const cols = 2;
      toolIds.forEach((tid, idx) => {
        const tn = byId[tid];
        if (!tn) return;
        const cObj = connByKey[tn.connector_key];
        const col = idx % cols;
        const row = Math.floor(idx / cols);
        nodes.push({
          id: tid,
          label: tn.label,
          connector_key: tn.connector_key,
          latency: tn.latency || (cObj ? `${cObj.latency_ms}ms` : '-'),
          status: cObj?.status || 'Active',
          protocol: cObj?.protocol || '',
          events: cObj?.records_synced_count || 0,
          type: 'tool',
          layer: lid,
          color: _connectorStatusColor(cObj),
          x: lx + (col === 0 ? -68 : 68),
          y: 286 + row * 80,
          r: 17,
        });
        edges.push({ from: lid, to: tid, color: meta.color });
      });
    });
  } else {
    // Proportional full-360° elliptical layout: dense layers automatically receive wider angular sectors!
    const layerCounts = layerIds.map(lid => topo.edges.filter(e => e.from === lid).length);
    const totalTools = Math.max(1, layerCounts.reduce((a, b) => a + b, 0));
    const totalGapDeg = 32; // clean visual gap between adjacent layers
    const usableDeg = 360 - totalGapDeg;
    const gapEach = totalGapDeg / layerIds.length;
    let cursorDeg = -175;

    layerIds.forEach((lid, lIdx) => {
      const count = Math.max(1, layerCounts[lIdx]);
      // Minimum sector 38° so small layers still breathe nicely
      const rawSpan = (count / totalTools) * usableDeg;
      const spanDeg = Math.max(38, rawSpan);
      const midDeg = cursorDeg + spanDeg / 2;
      cursorDeg += spanDeg + gapEach;

      const ang = (midDeg * Math.PI) / 180;
      const lx = cx + Math.cos(ang) * 165;
      const ly = cy + Math.sin(ang) * 108;
      const meta = MESH_LAYER_META[lid];
      nodes.push({ id: lid, label: meta.label, sub: meta.sub, type: 'layer', layer: lid, color: meta.color, x: lx, y: ly, r: 30 });
      edges.push({ from: 'HUB_PANTHERA', to: lid, color: meta.color });

      const toolIds = topo.edges.filter(e => e.from === lid).map(e => e.to);
      toolIds.forEach((tid, idx) => {
        const tn = byId[tid];
        if (!tn) return;
        const cObj = connByKey[tn.connector_key];
        const frac = count === 1 ? 0 : (idx / (count - 1)) - 0.5;
        const tAng = ((midDeg + frac * (spanDeg * 0.92)) * Math.PI) / 180;
        const ringIdx = count >= 8 ? (idx % 3) : (idx % 2);
        const rx = count >= 8 ? [340, 430, 512][ringIdx] : [370, 470][ringIdx];
        const ry = count >= 8 ? [210, 268, 312][ringIdx] : [225, 290][ringIdx];
        const tx = Math.max(58, Math.min(1102, cx + Math.cos(tAng) * rx));
        const ty = Math.max(50, Math.min(646, cy + Math.sin(tAng) * ry));
        nodes.push({
          id: tid,
          label: tn.label,
          connector_key: tn.connector_key,
          latency: tn.latency || (cObj ? `${cObj.latency_ms}ms` : '-'),
          status: cObj?.status || 'Active',
          protocol: cObj?.protocol || '',
          events: cObj?.records_synced_count || 0,
          type: 'tool',
          layer: lid,
          color: _connectorStatusColor(cObj),
          x: tx,
          y: ty,
          r: 15.5,
        });
        edges.push({ from: lid, to: tid, color: meta.color });
      });
    });
  }

  state.mesh.nodes = nodes;
  state.mesh.edges = edges;
}

function updateMeshViewportTransform() {
  const vp = document.getElementById('mesh-viewport');
  if (!vp) return;
  vp.setAttribute('transform', `translate(${state.mesh.panX}, ${state.mesh.panY}) scale(${state.mesh.zoom})`);
  const lbl = document.getElementById('mesh-zoom-label');
  if (lbl) lbl.textContent = `Zoom: ${Math.round(state.mesh.zoom * 100)}%`;
}

function _nodeMatchesFilter(n) {
  if (n.type === 'hub') return true;
  const lf = state.mesh.layerFilter;
  const sq = (state.mesh.searchQuery || '').toLowerCase().trim();
  const matchLayer = !lf || n.layer === lf;
  const matchSearch = !sq || n.type !== 'tool' || (n.label || '').toLowerCase().includes(sq) || (n.connector_key || '').toLowerCase().includes(sq);
  return matchLayer && matchSearch;
}

function _meshEdgePath(a, b) {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const mx = (a.x + b.x) / 2;
  const my = (a.y + b.y) / 2;
  // Gentle perpendicular bend for organic curved telemetry links
  const len = Math.max(1, Math.hypot(dx, dy));
  const bend = Math.min(26, len * 0.085);
  const cx = mx - (dy / len) * bend;
  const cy = my + (dx / len) * bend;
  return { d: `M ${a.x.toFixed(1)} ${a.y.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${b.x.toFixed(1)} ${b.y.toFixed(1)}`, bx: cx * 0.5 + (a.x + b.x) * 0.25, by: cy * 0.5 + (a.y + b.y) * 0.25 };
}

function renderMeshMap() {
  const backdropEl = document.getElementById('mesh-backdrop-layer');
  const edgesEl = document.getElementById('mesh-edges-layer');
  const nodesEl = document.getElementById('mesh-nodes-layer');
  if (!edgesEl || !nodesEl) return;

  const byId = Object.fromEntries(state.mesh.nodes.map(n => [n.id, n]));
  const hub = byId.HUB_PANTHERA;

  // Animated sonar rings, orbital guide ellipses & rotating radar sweep cone
  if (backdropEl && hub) {
    backdropEl.innerHTML = state.mesh.layout === 'radial' ? `
      <ellipse cx="${hub.x}" cy="${hub.y}" rx="188" ry="122" fill="none" stroke="rgba(245,158,11,0.14)" stroke-dasharray="4 8" />
      <ellipse cx="${hub.x}" cy="${hub.y}" rx="382" ry="230" fill="none" stroke="rgba(59,130,246,0.1)" stroke-dasharray="3 10" />
      <ellipse cx="${hub.x}" cy="${hub.y}" rx="488" ry="298" fill="none" stroke="rgba(16,185,129,0.09)" stroke-dasharray="2 12" />
      <g class="mesh-radar-sweep" style="transform-origin:${hub.x}px ${hub.y}px">
        <path d="M ${hub.x} ${hub.y} L ${hub.x + 260} ${hub.y - 95} A 280 280 0 0 1 ${hub.x + 260} ${hub.y + 95} Z" fill="url(#radar-grad)" opacity="0.55" />
      </g>
      <circle class="mesh-sonar-ring" cx="${hub.x}" cy="${hub.y}" r="52" fill="none" stroke="rgba(245,158,11,0.4)" stroke-width="1.5" />
      <circle class="mesh-sonar-ring delay-1" cx="${hub.x}" cy="${hub.y}" r="52" fill="none" stroke="rgba(16,185,129,0.3)" stroke-width="1.2" />
      <circle class="mesh-sonar-ring delay-2" cx="${hub.x}" cy="${hub.y}" r="52" fill="none" stroke="rgba(59,130,246,0.28)" stroke-width="1.1" />
    ` : `
      <circle class="mesh-sonar-ring" cx="${hub.x}" cy="${hub.y}" r="42" fill="none" stroke="rgba(245,158,11,0.38)" stroke-width="1.4" />
      <circle class="mesh-sonar-ring delay-1" cx="${hub.x}" cy="${hub.y}" r="42" fill="none" stroke="rgba(16,185,129,0.28)" stroke-width="1.1" />
    `;
  }

  const maxToolVol = Math.max(1, ...state.mesh.nodes.filter(n => n.type === 'tool').map(n => Number(n.events || 0)));
  edgesEl.innerHTML = state.mesh.edges.map((e, i) => {
    const a = byId[e.from];
    const b = byId[e.to];
    if (!a || !b) return '';
    const dim = !_nodeMatchesFilter(b);
    const vol = b.type === 'tool' ? Number(b.events || 0) : maxToolVol * 0.7;
    const ratio = b.type === 'tool' ? Math.min(1, vol / maxToolVol) : 0.75;
    const strokeW = b.type === 'layer' ? 3 : (1.1 + ratio * 3.6).toFixed(2);
    const flowDur = (2.1 - ratio * 1.1).toFixed(2);
    const pktDur = (b.type === 'layer' ? 2.4 : (4.2 - ratio * 2.1)).toFixed(2);
    const pktBegin = `-${((i * 0.55) % 3).toFixed(2)}s`;
    const { d, bx, by } = _meshEdgePath(a, b);
    const revPath = _meshEdgePath(b, a).d;
    const showBadge = state.mesh.showVolume && b.type === 'tool' && vol > 0 && !dim;
    const pid = `mp-${i}`;
    return `
      <g class="mesh-edge ${dim ? 'is-dimmed' : ''}" data-from="${escapeHtml(e.from)}" data-to="${escapeHtml(e.to)}">
        <path id="${pid}" class="edge-base" d="${d}" fill="none" stroke="${e.color}" stroke-opacity="${(0.2 + ratio * 0.25).toFixed(2)}" stroke-width="${strokeW}" />
        <path class="mesh-edge-flow" d="${d}" fill="none" stroke="${e.color}" stroke-opacity="0.88" stroke-width="${Math.max(1.1, strokeW * 0.65).toFixed(2)}" style="animation-duration:${flowDur}s; animation-delay:${(i % 7) * -0.2}s" />
        ${!dim ? `
          <circle class="mesh-packet" r="${b.type === 'layer' ? 3.8 : (2.2 + ratio * 1.8).toFixed(1)}" fill="${e.color}" color="${e.color}">
            <animateMotion dur="${pktDur}s" begin="${pktBegin}" repeatCount="indefinite" path="${revPath}" />
          </circle>
          ${(b.type === 'layer' || ratio > 0.55) ? `
            <circle class="mesh-packet" r="2.2" fill="#FDE68A" color="#FDE68A">
              <animateMotion dur="${(Number(pktDur) * 1.25).toFixed(2)}s" begin="${pktBegin}" repeatCount="indefinite" path="${d}" />
            </circle>
          ` : ''}
        ` : ''}
        ${showBadge ? `
          <g class="edge-vol-badge" transform="translate(${bx.toFixed(1)},${by.toFixed(1)})">
            <rect x="-20" y="-7.5" width="40" height="14" rx="7" fill="#060A11" stroke="${e.color}" stroke-opacity="0.72" stroke-width="0.9" />
            <text y="2.8" text-anchor="middle" fill="#FDE68A" font-size="7.2" font-family="monospace" font-weight="700">${escapeHtml(_formatCompactVolume(vol))}</text>
          </g>
        ` : ''}
      </g>
    `;
  }).join('');

  nodesEl.innerHTML = state.mesh.nodes.map(n => {
    const dim = !_nodeMatchesFilter(n);
    const isSel = state.mesh.selectedId === n.id;
    const isTopTalker = n.type === 'tool' && Number(n.events || 0) >= maxToolVol * 0.6;
    const shortLbl = n.label.length > 18 ? `${n.label.slice(0, 17)}…` : n.label;
    if (n.type === 'hub') {
      return `
        <g class="mesh-node-g" data-id="${escapeHtml(n.id)}" transform="translate(${n.x},${n.y})">
          <circle class="mesh-layer-ring" r="${n.r + 12}" fill="rgba(245,158,11,0.09)" stroke="rgba(245,158,11,0.45)" stroke-dasharray="5 5" />
          <circle class="mesh-node-ring mesh-hub-core" r="${n.r}" fill="#0F172A" stroke="#F59E0B" stroke-width="3.2" />
          <text y="-3" text-anchor="middle" fill="#FCD34D" font-size="11" font-weight="800">Panthera</text>
          <text y="11" text-anchor="middle" fill="#FFFFFF" font-size="9.5" font-weight="700">CSMA HUB</text>
        </g>
      `;
    }
    if (n.type === 'layer') {
      return `
        <g class="mesh-node-g ${dim ? 'is-dimmed' : ''}" data-id="${escapeHtml(n.id)}" transform="translate(${n.x},${n.y})">
          <circle class="mesh-layer-ring" r="${n.r + 6}" fill="none" stroke="${n.color}" stroke-opacity="0.35" stroke-dasharray="3 5" />
          <circle class="mesh-node-ring" r="${n.r}" fill="#0B1120" stroke="${n.color}" stroke-width="2.6" />
          <text y="-2" text-anchor="middle" fill="#FFFFFF" font-size="8.6" font-weight="700">${escapeHtml(n.label)}</text>
          <text y="10" text-anchor="middle" fill="${n.color}" font-size="7.2" font-family="monospace">${escapeHtml(n.sub || '')}</text>
        </g>
      `;
    }
    return `
      <g class="mesh-node-g ${dim ? 'is-dimmed' : ''}" data-id="${escapeHtml(n.id)}" transform="translate(${n.x},${n.y})">
        ${isTopTalker ? `<circle class="mesh-layer-ring" r="${n.r + 6}" fill="none" stroke="${n.color}" stroke-opacity="0.48" stroke-dasharray="2 4" />` : ''}
        <circle class="mesh-node-ring" r="${n.r}" fill="#111827" stroke="${isSel ? '#F59E0B' : n.color}" stroke-width="${isSel ? 3 : 2}" />
        <circle r="4.5" fill="${n.color}" />
        <text y="${n.r + 12}" text-anchor="middle" fill="#E5E7EB" font-size="8.2" font-weight="600">${escapeHtml(shortLbl)}</text>
      </g>
    `;
  }).join('');

  updateMeshViewportTransform();
}

function _svgPoint(evt) {
  const svg = document.getElementById('mesh-svg');
  const rect = svg.getBoundingClientRect();
  return {
    x: ((evt.clientX - rect.left) / rect.width) * 1160,
    y: ((evt.clientY - rect.top) / rect.height) * 700,
  };
}

function _updateConnectedEdgesForNode(node) {
  const edgesEl = document.getElementById('mesh-edges-layer');
  if (!edgesEl) return;
  const byId = Object.fromEntries(state.mesh.nodes.map(n => [n.id, n]));
  edgesEl.querySelectorAll('.mesh-edge').forEach(g => {
    const fromId = g.getAttribute('data-from');
    const toId = g.getAttribute('data-to');
    if (fromId !== node.id && toId !== node.id) return;
    const a = byId[fromId];
    const b = byId[toId];
    if (!a || !b) return;
    const { d, bx, by } = _meshEdgePath(a, b);
    const revD = _meshEdgePath(b, a).d;
    g.querySelectorAll('path').forEach(p => p.setAttribute('d', d));
    const motions = g.querySelectorAll('animateMotion');
    if (motions[0]) motions[0].setAttribute('path', revD);
    if (motions[1]) motions[1].setAttribute('path', d);
    const badge = g.querySelector('g.edge-vol-badge');
    if (badge) badge.setAttribute('transform', `translate(${bx.toFixed(1)},${by.toFixed(1)})`);
  });
}

function bindMeshInteractions() {
  const wrap = document.getElementById('mesh-map-wrap');
  const svg = document.getElementById('mesh-svg');
  const tooltip = document.getElementById('mesh-tooltip');
  if (!wrap || !svg) return;

  let draggingNode = null;
  let movedNode = false;
  let panning = false;
  let panStart = { x: 0, y: 0, origX: 0, origY: 0 };

  svg.addEventListener('pointerdown', (e) => {
    const g = e.target.closest('.mesh-node-g');
    if (g) {
      const id = g.getAttribute('data-id');
      draggingNode = state.mesh.nodes.find(n => n.id === id) || null;
      movedNode = false;
      svg.setPointerCapture(e.pointerId);
      e.stopPropagation();
    } else {
      panning = true;
      wrap.classList.add('is-panning');
      panStart = { x: e.clientX, y: e.clientY, origX: state.mesh.panX, origY: state.mesh.panY };
      svg.setPointerCapture(e.pointerId);
    }
  });

  svg.addEventListener('pointermove', (e) => {
    if (draggingNode) {
      const pt = _svgPoint(e);
      draggingNode.x = (pt.x - state.mesh.panX) / state.mesh.zoom;
      draggingNode.y = (pt.y - state.mesh.panY) / state.mesh.zoom;
      movedNode = true;
      const g = svg.querySelector(`.mesh-node-g[data-id="${CSS.escape(draggingNode.id)}"]`);
      if (g) g.setAttribute('transform', `translate(${draggingNode.x},${draggingNode.y})`);
      _updateConnectedEdgesForNode(draggingNode);
      return;
    }
    if (panning) {
      const rect = svg.getBoundingClientRect();
      state.mesh.panX = panStart.origX + ((e.clientX - panStart.x) / rect.width) * 1160;
      state.mesh.panY = panStart.origY + ((e.clientY - panStart.y) / rect.height) * 700;
      updateMeshViewportTransform();
      return;
    }
    // Hover tooltip
    const g = e.target.closest('.mesh-node-g');
    if (g && tooltip) {
      const id = g.getAttribute('data-id');
      const n = state.mesh.nodes.find(x => x.id === id);
      if (n) {
        const wRect = wrap.getBoundingClientRect();
        tooltip.innerHTML = n.type === 'tool'
          ? `<div class="font-bold text-amber-300">${escapeHtml(n.label)}</div><div class="text-[10px] text-gray-300">${escapeHtml(n.status)} • ${escapeHtml(n.latency)}</div><div class="text-[10px] text-gray-400 font-mono">${escapeHtml(n.protocol)} • ${Number(n.events || 0).toLocaleString()} evt</div>`
          : `<div class="font-bold text-white">${escapeHtml(n.label)}</div><div class="text-[10px] text-gray-400">${escapeHtml(n.sub || 'Central CSMA Hub')}</div>`;
        tooltip.style.left = `${Math.min(wRect.width - 210, e.clientX - wRect.left + 14)}px`;
        tooltip.style.top = `${Math.max(8, e.clientY - wRect.top - 10)}px`;
        tooltip.classList.remove('hidden');
      }
    } else if (tooltip) {
      tooltip.classList.add('hidden');
    }
  });

  svg.addEventListener('pointerup', (e) => {
    if (draggingNode) {
      if (!movedNode) {
        if (draggingNode.type === 'tool') {
          state.mesh.selectedId = draggingNode.id;
          inspectMeshNode(draggingNode.connector_key);
          renderMeshMap();
        } else if (draggingNode.type === 'layer') {
          filterMeshLayer(state.mesh.layerFilter === draggingNode.id ? '' : draggingNode.id);
        }
      }
      draggingNode = null;
    }
    panning = false;
    wrap.classList.remove('is-panning');
  });

  svg.addEventListener('pointerleave', () => {
    if (tooltip) tooltip.classList.add('hidden');
  });

  wrap.addEventListener('wheel', (e) => {
    e.preventDefault();
    zoomMesh(e.deltaY < 0 ? 1.12 : 0.89);
  }, { passive: false });
}

function zoomMesh(factor) {
  const next = Math.max(0.45, Math.min(2.8, state.mesh.zoom * factor));
  const ratio = next / state.mesh.zoom;
  state.mesh.panX = 580 - (580 - state.mesh.panX) * ratio;
  state.mesh.panY = 350 - (350 - state.mesh.panY) * ratio;
  state.mesh.zoom = next;
  updateMeshViewportTransform();
}

function resetMeshView() {
  state.mesh.panX = 0;
  state.mesh.panY = 0;
  state.mesh.zoom = 1;
  state.mesh.layerFilter = '';
  state.mesh.searchQuery = '';
  const inp = document.getElementById('mesh-search-input');
  if (inp) inp.value = '';
  document.querySelectorAll('.mesh-flt-pill').forEach(p => {
    p.className = p.id === 'mesh-flt-all'
      ? 'mesh-flt-pill px-2.5 py-1 rounded-full bg-amber-500 text-black font-bold'
      : 'mesh-flt-pill px-2.5 py-1 rounded-full bg-gray-800 text-gray-300 hover:bg-gray-700';
  });
  computeMeshLayout(state.mesh.layout);
  renderMeshMap();
}

function setMeshLayout(mode) {
  state.mesh.layout = mode;
  document.getElementById('mesh-layout-radial').className = mode === 'radial'
    ? 'px-2.5 py-1.5 bg-amber-500 text-black font-bold rounded-lg'
    : 'px-2.5 py-1.5 bg-gray-800 hover:bg-gray-700 border border-gray-700 text-gray-200 font-semibold rounded-lg';
  document.getElementById('mesh-layout-hier').className = mode === 'hierarchical'
    ? 'px-2.5 py-1.5 bg-amber-500 text-black font-bold rounded-lg'
    : 'px-2.5 py-1.5 bg-gray-800 hover:bg-gray-700 border border-gray-700 text-gray-200 font-semibold rounded-lg';
  state.mesh.panX = 0;
  state.mesh.panY = 0;
  state.mesh.zoom = 1;
  computeMeshLayout(mode);
  renderMeshMap();
}

function filterMeshLayer(layerId) {
  state.mesh.layerFilter = layerId;
  document.querySelectorAll('.mesh-flt-pill').forEach(p => {
    const isMatch = (!layerId && p.id === 'mesh-flt-all') || p.id === `mesh-flt-${layerId}`;
    p.className = isMatch
      ? 'mesh-flt-pill px-2.5 py-1 rounded-full bg-amber-500 text-black font-bold'
      : 'mesh-flt-pill px-2.5 py-1 rounded-full bg-gray-800 text-gray-300 hover:bg-gray-700';
  });
  renderMeshMap();
}

function searchMeshNode(query) {
  state.mesh.searchQuery = query || '';
  renderMeshMap();
  const q = state.mesh.searchQuery.toLowerCase().trim();
  if (q.length >= 2) {
    const found = state.mesh.nodes.find(n => n.type === 'tool' && (n.label.toLowerCase().includes(q) || (n.connector_key || '').toLowerCase().includes(q)));
    if (found) {
      state.mesh.selectedId = found.id;
      inspectMeshNode(found.connector_key);
    }
  }
}

async function inspectMeshNode(key) {
  if (!state.connectors.length) await loadConnectors();
  const c = state.connectors.find(x => x.connector_key === key);
  if (!c) return;
  const totalVol = Math.max(1, state.connectors.reduce((a, x) => a + Number(x.records_synced_count || 0), 0));
  const share = ((Number(c.records_synced_count || 0) / totalVol) * 100).toFixed(1);
  document.getElementById('mesh-node-inspector').innerHTML = `
    <div class="space-y-2.5">
      <div>
        <div class="text-sm font-bold text-white">${escapeHtml(c.name)}</div>
        <div class="text-[10px] text-amber-400">${escapeHtml(c.pillar)} • ${escapeHtml(c.tool_type)}</div>
      </div>
      <div class="p-2.5 rounded-lg bg-gray-950 border border-gray-800 space-y-1 text-[11px]">
        <div>Endpoint: <span class="font-mono text-gray-300 break-all">${escapeHtml(c.endpoint_url)}</span></div>
        <div>Protocolo: <span class="text-amber-300">${escapeHtml(c.protocol)}</span></div>
        <div>Status: <span class="text-emerald-400 font-bold">${escapeHtml(c.status)}</span></div>
        <div>Latência: <b class="text-emerald-400">${escapeHtml(c.latency_ms)}ms</b></div>
        <div>Volume de Tráfego: <b class="text-amber-300">${Number(c.records_synced_count || 0).toLocaleString()} evt</b></div>
        <div>Participação na Malha: <b class="text-cyan-300">${share}%</b></div>
        <div class="w-full h-1.5 bg-gray-800 rounded-full overflow-hidden mt-1"><div class="h-full bg-amber-500" style="width:${Math.min(100, Number(share))}%"></div></div>
      </div>
      <div class="text-[10px] text-gray-400 break-words">${escapeHtml(c.health_details || '')}</div>
      <div class="grid grid-cols-2 gap-2">
        <button onclick="testConnectorLive('${escapeJsAttr(c.connector_key)}')" class="py-1.5 bg-gray-800 hover:bg-gray-700 text-amber-400 rounded-lg font-bold">Ping Probe</button>
        <button onclick="syncConnectorLive('${escapeJsAttr(c.connector_key)}')" class="py-1.5 bg-amber-500 hover:bg-amber-400 text-black rounded-lg font-bold">Sync Agora</button>
      </div>
      <button onclick="openTicketForConnector('${escapeJsAttr(c.connector_key)}', '${escapeJsAttr(c.name)}')" class="w-full py-1.5 bg-pink-600/20 hover:bg-pink-600/35 border border-pink-500/40 text-pink-200 rounded-lg font-bold">⚡ Abrir Ticket ITSM</button>
      <button onclick="deleteConnectorFromMesh(${c.id}, '${escapeJsAttr(c.name)}')" class="w-full py-1.5 bg-red-950/60 hover:bg-red-700 border border-red-500/40 text-red-300 hover:text-white rounded-lg font-bold">Remover Conector</button>
    </div>
  `;
}

async function deleteConnectorFromMesh(id, name) {
  const res = await apiFetch(`/connectors/${id}`, { method: 'DELETE' });
  if (res.ok) {
    showToast(`Conector [${name}] removido da malha CSMA.`, 'info');
    state.mesh.selectedId = null;
    document.getElementById('mesh-node-inspector').textContent = 'Conector removido. Selecione outro nó no mapa.';
    await refreshMeshTopology();
  } else {
    const err = await res.json().catch(() => ({}));
    showToast(err.detail || 'Erro ao remover conector.', 'error');
  }
}

async function openTicketForConnector(key, name) {
  const intRes = await apiFetch('/itsm/integrations');
  if (!intRes.ok) return showToast('Falha ao consultar integrações ITSM.', 'error');
  const ints = await intRes.json();
  if (!ints.length) return showToast('Configure uma integração ITSM primeiro.', 'error');
  const res = await apiFetch('/itsm/tickets', {
    method: 'POST',
    body: JSON.stringify({
      integration_key: ints[0].integration_key,
      title: `[CSMA Mesh] Verificar conector ${name}`,
      description: `Ticket aberto diretamente a partir do mapa interativo CSMA para o conector ${key}.`,
      priority: 'Medium',
      assigned_team: 'IT Operations',
      linked_resource_type: 'CONNECTOR',
      linked_resource_id: key,
    }),
  });
  if (res.ok) {
    const d = await res.json();
    showToast(`Ticket ${d.ticket_key} aberto para ${name}!`, 'success');
  }
}

/* ---------- Tab 3: CSMA 4 Layers ---------- */
async function loadCSMATab() {
  try {
    const [idRes, ocsfRes, polRes, itdrRes] = await Promise.all([
      apiFetch('/csma/identity-fabric'),
      apiFetch('/csma/telemetry-ocsf'),
      apiFetch('/csma/policy-as-code'),
      apiFetch('/pillars/itdr')
    ]);
    if (itdrRes.ok) {
      const itdr = await itdrRes.json();
      const box = document.getElementById('csma-itdr-list');
      if (box) {
        box.innerHTML = itdr.map(e => `
          <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 text-xs space-y-1.5">
            <div class="flex justify-between items-center">
              <span class="font-mono font-bold text-amber-400">${escapeHtml(e.event_code)}</span>
              <span class="px-1.5 py-0.5 rounded text-[10px] font-bold ${severityBadge(e.severity)}">${escapeHtml(e.severity)}</span>
            </div>
            <div class="font-semibold text-white">${escapeHtml(e.threat_type)} — <span class="text-cyan-300">${escapeHtml(e.identity_type)}</span></div>
            <div class="text-[11px] text-gray-400">${escapeHtml(e.identity_principal)} • MITRE ${escapeHtml(e.mitre_technique)} • Risco ${escapeHtml(e.risk_score)}</div>
            <div class="flex justify-between items-center pt-1 border-t border-gray-800">
              <span class="text-[10px] text-emerald-400 font-bold">${escapeHtml(e.response_status)}</span>
              <button onclick="updateItdrStatus('${escapeHtml(e.event_code)}', 'Resolved')" class="px-2 py-0.5 bg-gray-800 hover:bg-emerald-700 text-gray-200 rounded text-[10px]">Marcar Resolvido</button>
            </div>
          </div>
        `).join('');
      }
    }
    if (idRes.ok) {
      const nodes = await idRes.json();
      document.getElementById('csma-identity-tbody').innerHTML = nodes.map(n => `
        <tr class="hover:bg-gray-900/50">
          <td class="p-2.5">
            <div class="font-bold text-white">${escapeHtml(n.principal_name)}</div>
            <div class="text-[10px] text-gray-400 font-mono">${escapeHtml(n.node_id)}</div>
          </td>
          <td class="p-2.5 text-gray-300">${escapeHtml(n.principal_type)}<div class="text-[10px] text-gray-400">${escapeHtml(n.source_idp)}</div></td>
          <td class="p-2.5 font-bold ${n.risk_signal_score >= 50 ? 'text-red-400' : 'text-emerald-400'}">${escapeHtml(n.risk_signal_score)}</td>
          <td class="p-2.5"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${n.caep_session_status === 'Token Revoked' ? 'bg-red-500/20 text-red-300' : 'bg-emerald-500/20 text-emerald-300'}">${escapeHtml(n.caep_session_status)}</span></td>
          <td class="p-2.5 text-right whitespace-nowrap">
            ${n.caep_session_status === 'Token Revoked'
              ? `<button onclick="restoreCaepSession('${escapeHtml(n.node_id)}')" class="px-2 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-[10px] font-bold">Restaurar</button>`
              : `<button onclick="revokeCaepSession('${escapeHtml(n.node_id)}')" class="px-2 py-1 bg-red-600 hover:bg-red-500 text-white rounded text-[10px] font-bold">Revogar CAEP</button>`
            }
          </td>
        </tr>
      `).join('');
    }
    if (ocsfRes.ok) {
      const events = await ocsfRes.json();
      document.getElementById('csma-ocsf-list').innerHTML = events.map(e => `
        <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 text-xs space-y-1">
          <div class="flex justify-between">
            <span class="font-mono font-bold text-blue-400">${escapeHtml(e.event_id)}</span>
            <span class="text-[10px] text-gray-400">Sev ${escapeHtml(e.severity_id)} • ${escapeHtml(e.raw_source_tool)}</span>
          </div>
          <div class="text-gray-200 font-semibold">${escapeHtml(e.category_name)} — ${escapeHtml(e.class_name)}</div>
          <div class="text-[11px] text-gray-400">${escapeHtml(e.actor_principal)} → ${escapeHtml(e.target_resource)}</div>
        </div>
      `).join('');
    }
    if (polRes.ok) {
      const policies = await polRes.json();
      document.getElementById('csma-policies-list').innerHTML = policies.map(p => `
        <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 text-xs space-y-2 flex flex-col justify-between">
          <div class="space-y-1">
            <div class="flex justify-between items-center">
              <span class="font-mono text-purple-400 font-bold">${escapeHtml(p.policy_code)}</span>
              <span class="px-1.5 py-0.5 rounded text-[10px] font-bold ${p.enforcement_mode === 'Enforced' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'}">${escapeHtml(p.enforcement_mode)}</span>
            </div>
            <div class="font-bold text-white">${escapeHtml(p.name)}</div>
            <div class="text-[10px] text-gray-400">${escapeHtml(p.compliance_mappings)}</div>
          </div>
          <select onchange="togglePolicyMode('${escapeHtml(p.policy_code)}', this.value)" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-[11px] text-white">
            <option value="Enforced" ${p.enforcement_mode === 'Enforced' ? 'selected' : ''}>Enforced</option>
            <option value="Audit/Monitor" ${p.enforcement_mode === 'Audit/Monitor' ? 'selected' : ''}>Audit/Monitor</option>
            <option value="Disabled" ${p.enforcement_mode === 'Disabled' ? 'selected' : ''}>Disabled</option>
          </select>
        </div>
      `).join('');
    }
    await loadIdentityItdrPanel();
  } catch {}
}

/* ---------- Identity Fabric, OpenID CAEP/SSF 4-Stage Loop & ITDR 4-Vector Hub (v2027.55) ---------- */
let _itdrConnectorsCache = [];
let _itdrConnectorFilter = 'all';

const _itdrVectorAccent = {
  human: 'border-cyan-500/35 bg-cyan-500/5 text-cyan-300',
  nhi: 'border-amber-500/35 bg-amber-500/5 text-amber-300',
  bot: 'border-purple-500/35 bg-purple-500/5 text-purple-300',
  ai_agent: 'border-emerald-500/35 bg-emerald-500/5 text-emerald-300',
};

const _itdrVectorLabel = {
  human: 'Humana',
  nhi: 'API / NHI',
  bot: 'Bots',
  ai_agent: 'Agentes IA',
};

async function loadIdentityItdrPanel() {
  try {
    const res = await apiFetch('/identity-itdr/overview');
    if (!res.ok) return;
    const data = await res.json();
    const s = data.summary || {};

    const badge = document.getElementById('id-itdr-summary-badge');
    if (badge) {
      badge.textContent = `${s.catalog_tools_connected || 0}/${s.catalog_tools_total || 0} ITDR Conectados`;
    }
    const ratioBadge = document.getElementById('nhi-ratio-badge');
    if (ratioBadge) {
      ratioBadge.textContent = `NHI:Humano ${s.nhi_to_human_ratio_live ?? 0}:1 (ref ${s.nhi_to_human_ratio_benchmark || '45:1'})`;
    }

    // 4-Stage CAEP/SSF Flow
    const stagesEl = document.getElementById('caep-four-stages-grid');
    if (stagesEl) {
      stagesEl.innerHTML = (data.four_stages || []).map((st, idx) => `
        <div class="p-3.5 rounded-xl bg-gray-900/90 border border-cyan-500/25 space-y-1.5 relative">
          <div class="flex items-center justify-between">
            <span class="px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-300 font-mono font-bold text-[10px]">Etapa ${escapeHtml(st.stage)}</span>
            ${idx < 3 ? '<span class="text-cyan-400 text-xs font-bold">→</span>' : '<span class="text-emerald-400 text-[10px] font-bold">✓ Fechado</span>'}
          </div>
          <div class="font-bold text-white text-xs">${escapeHtml(st.name)}</div>
          <div class="text-[10.5px] text-cyan-300 font-semibold">${escapeHtml(st.component)}</div>
          <div class="text-[10.5px] text-gray-400 leading-snug">${escapeHtml(st.action)}</div>
        </div>
      `).join('');
    }

    // Simulator selects
    const pSel = document.getElementById('caep-sim-principal');
    if (pSel) {
      const prev = pSel.value;
      pSel.innerHTML = (data.fabric_nodes || []).map(n =>
        `<option value="${escapeHtml(n.node_id)}">${escapeHtml(n.principal_name)} (${escapeHtml(n.principal_type)})</option>`
      ).join('');
      if (prev && [...pSel.options].some(o => o.value === prev)) pSel.value = prev;
    }
    const eSel = document.getElementById('caep-sim-event');
    if (eSel && eSel.options.length === 0) {
      eSel.innerHTML = (data.caep_event_types || []).map(ev =>
        `<option value="${escapeHtml(ev.key)}">${escapeHtml(ev.label_pt)}</option>`
      ).join('');
    }
    const sSel = document.getElementById('caep-sim-source');
    if (sSel && sSel.options.length === 0) {
      sSel.innerHTML = (data.source_tools || []).map(src =>
        `<option value="${escapeHtml(src.key)}">${escapeHtml(src.label)}</option>`
      ).join('');
    }

    // ITDR 4-Vector Cards
    const vecGrid = document.getElementById('itdr-4vectors-grid');
    if (vecGrid) {
      vecGrid.innerHTML = (data.itdr_vectors || []).map(v => {
        const ac = _itdrVectorAccent[v.vector_key] || 'border-gray-700 bg-gray-900 text-gray-200';
        return `
          <div class="p-3.5 rounded-xl border ${ac.split(' ').slice(0, 2).join(' ')} space-y-2 flex flex-col justify-between">
            <div class="space-y-1.5">
              <div class="flex items-center justify-between gap-2">
                <span class="font-bold text-white text-xs">${escapeHtml(v.title)}</span>
                <span class="px-1.5 py-0.5 rounded bg-black/40 font-mono text-[10px] ${ac.split(' ')[2]}">${escapeHtml(v.live_identities_count)} nós / ${escapeHtml(v.live_events_count)} ev.</span>
              </div>
              <div class="text-[10px] text-gray-400 italic">${escapeHtml(v.ratio_note)}</div>
              <ul class="space-y-1 text-[10.5px] text-gray-300 list-disc pl-3.5">
                ${(v.threats || []).map(t => `<li>${escapeHtml(t)}</li>`).join('')}
              </ul>
            </div>
            <div class="pt-2 border-t border-gray-800/80 text-[10px] text-emerald-300">${escapeHtml(v.itdr_focus)}</div>
          </div>
        `;
      }).join('');
    }

    // ITDR Comparison Table
    const tbody = document.getElementById('itdr-comparison-tbody');
    if (tbody) {
      tbody.innerHTML = (data.itdr_vectors || []).map(v => `
        <tr class="hover:bg-gray-900/70">
          <td class="p-2.5 font-bold text-white whitespace-nowrap">${escapeHtml(v.title)}</td>
          <td class="p-2.5 text-amber-200">${escapeHtml(v.common_vector)}</td>
          <td class="p-2.5 text-cyan-200">${escapeHtml(v.telemetry_signal)}</td>
          <td class="p-2.5 text-emerald-300 font-semibold">${escapeHtml(v.automated_response)}</td>
          <td class="p-2.5 text-center font-mono text-gray-300">${escapeHtml(v.live_identities_count)} / ${escapeHtml(v.live_events_count)}</td>
        </tr>
      `).join('');
    }

    // NHI Governance Pillars
    const nhiEl = document.getElementById('nhi-governance-grid');
    if (nhiEl) {
      nhiEl.innerHTML = (data.nhi_governance || []).map(p => `
        <div class="p-2.5 rounded-xl bg-gray-900 border border-amber-500/20 space-y-1">
          <div class="font-mono text-[10px] font-bold text-amber-400">${escapeHtml(p.code)}</div>
          <div class="font-bold text-white text-[11px]">${escapeHtml(p.title)}</div>
          <div class="text-[10px] text-gray-400 leading-snug">${escapeHtml(p.detail)}</div>
        </div>
      `).join('');
    }

    // SIEM / SOAR / OCSF / CAEP Integration Flow
    const flowEl = document.getElementById('itdr-integration-flow');
    if (flowEl) {
      flowEl.innerHTML = (data.integration_flow || []).map((f, i) => `
        <div class="p-2.5 rounded-xl bg-gray-900 border border-cyan-500/20 space-y-1">
          <div class="text-[10px] font-mono font-bold text-cyan-400">${i + 1}. ${escapeHtml(f.standards)}</div>
          <div class="font-bold text-white text-[11px]">${escapeHtml(f.layer)}</div>
          <div class="text-[10px] text-gray-400 leading-snug">${escapeHtml(f.role)}</div>
        </div>
      `).join('');
    }

    _itdrConnectorsCache = data.itdr_connectors || [];
    renderItdrConnectorsGrid();
  } catch {}
}

function filterItdrConnectors(vec) {
  _itdrConnectorFilter = vec;
  document.querySelectorAll('.itdr-vec-pill').forEach(btn => {
    const active = btn.getAttribute('data-vec') === vec;
    btn.className = active
      ? 'itdr-vec-pill px-2.5 py-1 rounded-full bg-emerald-500 text-black font-bold'
      : 'itdr-vec-pill px-2.5 py-1 rounded-full bg-gray-800 hover:bg-gray-700 text-gray-200 font-semibold';
  });
  renderItdrConnectorsGrid();
}

function renderItdrConnectorsGrid() {
  const grid = document.getElementById('itdr-connectors-grid');
  if (!grid) return;
  const list = _itdrConnectorFilter === 'all'
    ? _itdrConnectorsCache
    : _itdrConnectorsCache.filter(c => (c.vectors || []).includes(_itdrConnectorFilter));

  grid.innerHTML = list.map(c => {
    const isSeeded = c.integration_mode === 'seeded_mesh';
    const isProfile = c.integration_mode === 'control_plane_profile';
    const statusBadge = isSeeded
      ? '<span class="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px] font-bold">Conectado ✓</span>'
      : isProfile
        ? '<span class="px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-300 text-[10px] font-bold">Perfil Ativo ✓</span>'
        : '<span class="px-2 py-0.5 rounded bg-gray-800 text-gray-300 text-[10px] font-bold">Disponível</span>';
    const btnLabel = c.connected ? 'Atualizar Vínculo' : 'Conectar à Malha';
    const btnCls = c.connected
      ? 'px-2.5 py-1 rounded-lg bg-gray-800 hover:bg-gray-700 text-emerald-300 text-[10.5px] font-bold border border-emerald-500/30'
      : 'px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-[10.5px] font-bold';
    return `
      <div class="p-3.5 rounded-xl bg-gray-900/90 border ${c.connected ? 'border-emerald-500/35' : 'border-gray-800'} flex flex-col justify-between gap-2.5">
        <div class="space-y-1.5">
          <div class="flex items-start justify-between gap-2">
            <div>
              <div class="font-bold text-white text-xs">${escapeHtml(c.name)}</div>
              <div class="text-[10px] text-gray-400 font-mono">${escapeHtml(c.protocol)}</div>
            </div>
            ${statusBadge}
          </div>
          <div class="text-[10.5px] text-cyan-300 font-semibold">CAEP/SSF: ${escapeHtml(c.caep_support)}</div>
          <div class="text-[10.5px] text-gray-400 leading-snug">${escapeHtml(c.strength)}</div>
          <div class="flex flex-wrap gap-1 pt-0.5">
            ${(c.vectors || []).map(vk => `<span class="px-1.5 py-0.5 rounded bg-black/50 border border-gray-800 text-[9.5px] text-gray-300">${escapeHtml(_itdrVectorLabel[vk] || vk)}</span>`).join('')}
          </div>
        </div>
        <div class="flex items-center justify-between pt-2 border-t border-gray-800">
          <span class="text-[9.5px] text-gray-500">${escapeHtml(c.auth_type)}</span>
          <button type="button" onclick="connectItdrTool('${escapeHtml(c.tool_key)}')" class="${btnCls}">${btnLabel}</button>
        </div>
      </div>
    `;
  }).join('');
}

async function connectItdrTool(toolKey) {
  const res = await apiFetch(`/identity-itdr/connectors/${encodeURIComponent(toolKey)}/connect`, { method: 'POST' });
  if (res.ok) {
    const d = await res.json();
    showToast(`${d.name} ${d.created ? 'registrado' : 'atualizado'} na malha CSMA (${d.status}).`, 'success');
    await loadIdentityItdrPanel();
  } else {
    const err = await res.json().catch(() => ({}));
    showToast(err.detail || 'Erro ao conectar ferramenta ITDR', 'error');
  }
}

async function runCaepSsfLoopSimulation() {
  const principalId = document.getElementById('caep-sim-principal')?.value;
  const eventType = document.getElementById('caep-sim-event')?.value || 'session-revoked';
  const sourceTool = document.getElementById('caep-sim-source')?.value || 'EDR';
  const reason = document.getElementById('caep-sim-reason')?.value.trim() || undefined;
  const out = document.getElementById('caep-sim-result');
  if (!principalId || !out) return;

  const btn = document.getElementById('caep-sim-run-btn');
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch('/identity-itdr/caep/simulate-loop', {
      method: 'POST',
      body: JSON.stringify({ principal_id: principalId, event_type: eventType, source_tool: sourceTool, reason }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      showToast(err.detail || 'Falha ao executar ciclo CAEP/SSF', 'error');
      return;
    }
    const d = await res.json();
    out.classList.remove('hidden');
    out.innerHTML = `
      <div class="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div class="font-bold text-emerald-300">✓ Ciclo CAEP/SSF concluído em ${escapeHtml(d.enforcement_latency_ms)} ms — Decisão: <span class="text-amber-300">${escapeHtml(d.decision.toUpperCase())}</span></div>
        <div class="font-mono text-[10px] text-gray-400">SHA-256: ${escapeHtml(d.integrity_sha256.slice(0, 20))}… • JTI: ${escapeHtml(d.jti)}</div>
      </div>
      <div class="grid grid-cols-1 md:grid-cols-4 gap-2 text-[10.5px]">
        ${(d.stages || []).map(st => `
          <div class="p-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 space-y-0.5">
            <div class="font-bold text-emerald-300">${escapeHtml(st.stage)}. ${escapeHtml(st.title)}</div>
            <div class="text-gray-300 leading-snug">${escapeHtml(st.detail)}</div>
          </div>
        `).join('')}
      </div>
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-2.5 text-[10.5px]">
        <div class="p-2.5 rounded-lg bg-gray-900 border border-gray-800 space-y-1">
          <div class="font-bold text-cyan-300">Ações &amp; Receptores Notificados (${escapeHtml((d.receivers_notified || []).length)})</div>
          <ul class="list-disc pl-4 text-gray-300 space-y-0.5">
            ${(d.actions_executed || []).map(a => `<li>${escapeHtml(a)}</li>`).join('')}
          </ul>
          <div class="text-[9.5px] text-gray-400 pt-1">Receptores: ${escapeHtml((d.receivers_notified || []).join(' • '))}</div>
        </div>
        <pre class="p-2.5 rounded-lg bg-black border border-gray-800 text-[9.5px] font-mono text-emerald-300 overflow-x-auto max-h-40" data-no-i18n>${escapeHtml(JSON.stringify(d.set_payload, null, 2))}</pre>
      </div>
    `;
    showToast(`Ciclo CAEP/SSF (${d.decision}) aplicado em ${d.enforcement_latency_ms}ms`, 'success');
    // Refresh identity table without collapsing the simulation output
    const idRes = await apiFetch('/csma/identity-fabric');
    if (idRes.ok) {
      const nodes = await idRes.json();
      document.getElementById('csma-identity-tbody').innerHTML = nodes.map(n => `
        <tr class="hover:bg-gray-900/50">
          <td class="p-2.5">
            <div class="font-bold text-white">${escapeHtml(n.principal_name)}</div>
            <div class="text-[10px] text-gray-400 font-mono">${escapeHtml(n.node_id)}</div>
          </td>
          <td class="p-2.5 text-gray-300">${escapeHtml(n.principal_type)}<div class="text-[10px] text-gray-400">${escapeHtml(n.source_idp)}</div></td>
          <td class="p-2.5 font-bold ${n.risk_signal_score >= 50 ? 'text-red-400' : 'text-emerald-400'}">${escapeHtml(n.risk_signal_score)}</td>
          <td class="p-2.5"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${n.caep_session_status === 'Token Revoked' || String(n.caep_session_status).includes('Quarantin') ? 'bg-red-500/20 text-red-300' : String(n.caep_session_status).includes('Step-Up') || String(n.caep_session_status).includes('Rotated') ? 'bg-amber-500/20 text-amber-300' : 'bg-emerald-500/20 text-emerald-300'}">${escapeHtml(n.caep_session_status)}</span></td>
          <td class="p-2.5 text-right whitespace-nowrap">
            ${n.caep_session_status === 'Token Revoked' || String(n.caep_session_status).includes('Quarantin') || String(n.caep_session_status).includes('Rotated')
              ? `<button onclick="restoreCaepSession('${escapeHtml(n.node_id)}')" class="px-2 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-[10px] font-bold">Restaurar</button>`
              : `<button onclick="revokeCaepSession('${escapeHtml(n.node_id)}')" class="px-2 py-1 bg-red-600 hover:bg-red-500 text-white rounded text-[10px] font-bold">Revogar CAEP</button>`
            }
          </td>
        </tr>
      `).join('');
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function revokeCaepSession(nodeId) {
  const res = await apiFetch('/csma/caep/dispatch-signal', {
    method: 'POST',
    body: JSON.stringify({ principal_id: nodeId, risk_reason: 'Revogação manual via Cockpit CSMA' })
  });
  if (res.ok) {
    const data = await res.json();
    showToast(`CAEP session-revoked (${data.enforcement_latency_ms}ms) para ${nodeId}`, 'success');
    loadCSMATab();
  }
}

async function restoreCaepSession(nodeId) {
  const res = await apiFetch(`/csma/identity-fabric/${encodeURIComponent(nodeId)}/reset-session`, { method: 'POST' });
  if (res.ok) {
    showToast(`Sessão restaurada após re-atestação Passkey para ${nodeId}`, 'success');
    loadCSMATab();
  } else {
    await showApiError(res, `Erro ao restaurar sessão ${nodeId}`);
  }
}

async function submitNewIdentity(e) {
  e.preventDefault();
  const payload = {
    node_id: document.getElementById('idn-id').value.trim(),
    principal_name: document.getElementById('idn-name').value.trim(),
    principal_type: document.getElementById('idn-type').value,
    assigned_roles: document.getElementById('idn-roles').value.trim(),
    entitlements_graph: document.getElementById('idn-graph').value.trim()
  };
  const res = await apiFetch('/csma/identity-fabric', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-add-identity');
    showToast('Identidade registrada na malha CSMA.', 'success');
    loadCSMATab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao registrar identidade', 'error');
  }
}

async function submitOcsfIngest(e) {
  e.preventDefault();
  const payload = {
    source_tool: document.getElementById('ocsf-tool').value.trim(),
    principal: document.getElementById('ocsf-principal').value.trim(),
    target_service: document.getElementById('ocsf-target').value.trim(),
    severity_id: Number(document.getElementById('ocsf-severity').value)
  };
  const res = await apiFetch('/csma/telemetry-ocsf/ingest', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    const data = await res.json();
    closeModal('modal-ingest-ocsf');
    showToast(`Evento ${data.event_id} normalizado em OCSF v1.2!`, 'success');
    loadCSMATab();
  } else {
    await showApiError(res, 'Erro ao ingerir evento OCSF');
  }
}

async function compileRegoPolicy(persist) {
  const name = document.getElementById('rego-policy-name').value.trim() || 'Custom Zero Trust Rule';
  const code = document.getElementById('rego-code-input').value.trim() || 'package panthera\ndefault allow = false';
  const map = document.getElementById('rego-compliance-map').value.trim() || 'NIST CSF 2.0';
  const res = await apiFetch('/csma/policy-as-code/compile', {
    method: 'POST',
    body: JSON.stringify({ policy_name: name, rego_code: code, persist, compliance_mappings: map })
  });
  if (res.ok) {
    const data = await res.json();
    const out = document.getElementById('rego-compile-output');
    out.classList.remove('hidden');
    out.textContent = JSON.stringify(data, null, 2);
    showToast(persist ? `Política compilada e persistida (${data.persisted_policy_code})!` : 'Política Rego compilada!', 'success');
    if (persist) loadCSMATab();
  }
}

async function togglePolicyMode(code, mode) {
  const res = await apiFetch(`/csma/policy-as-code/${encodeURIComponent(code)}/mode`, {
    method: 'PUT',
    body: JSON.stringify({ enforcement_mode: mode })
  });
  if (res.ok) showToast(`${code} alterado para ${mode}`, 'success');
}

/* ---------- Tab 4: GRC & Risk Register ---------- */
async function loadGRCTab() {
  const [ctrlRes, riskRes, riskSumRes] = await Promise.all([
    apiFetch('/grc/controls'),
    apiFetch('/grc/risks'),
    apiFetch('/grc/risks-summary')
  ]);
  if (ctrlRes.ok) {
    state.grcControls = await ctrlRes.json();
    renderGRCTable();
  }
  if (riskRes.ok) {
    const risks = await riskRes.json();
    document.getElementById('grc-risks-tbody').innerHTML = risks.map(r => `
      <tr class="hover:bg-gray-900/50">
        <td class="p-2.5 font-mono font-bold text-amber-400">${escapeHtml(r.risk_code)}</td>
        <td class="p-2.5"><div class="font-semibold text-white">${escapeHtml(r.title)}</div><div class="text-[10px] text-gray-400">${escapeHtml(r.owner)}</div></td>
        <td class="p-2.5 text-gray-300">${escapeHtml(r.category)}</td>
        <td class="p-2.5 font-mono">${escapeHtml(r.inherent_score)} → <b class="text-white">${escapeHtml(r.residual_score)}</b></td>
        <td class="p-2.5"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${severityBadge(r.risk_tier)}">${escapeHtml(r.risk_tier)}</span></td>
        <td class="p-2.5">
          <select onchange="updateRiskStatus('${escapeJsAttr(r.risk_code)}', this.value)" class="bg-gray-950 border border-gray-700 rounded px-1.5 py-1 text-[10px] text-white">
            ${['Open', 'In Treatment', 'Accepted', 'Closed'].map(st => `<option ${r.status === st ? 'selected' : ''}>${st}</option>`).join('')}
          </select>
        </td>
        <td class="p-2.5 text-right">
          <button onclick="deleteRisk('${escapeHtml(r.risk_code)}')" class="px-2 py-1 bg-gray-800 hover:bg-red-700 text-gray-300 hover:text-white rounded text-[10px]">Remover</button>
        </td>
      </tr>
    `).join('');
  }
  if (riskSumRes.ok) {
    const s = await riskSumRes.json();
    document.getElementById('grc-risk-summary-badge').textContent = `${s.total_risks} riscos • Residual médio: ${s.avg_residual_score}/25`;
  }
}

function filterGRC(fw) {
  state.grcFilter = fw;
  document.querySelectorAll('.grc-pill').forEach(p => {
    if ((p.getAttribute('data-fw') ?? '') === fw) {
      p.className = 'grc-pill px-3 py-1 rounded-full bg-amber-500 text-black font-bold';
    } else {
      p.className = 'grc-pill px-3 py-1 rounded-full bg-gray-800 text-gray-300 hover:bg-gray-700';
    }
  });
  renderGRCTable();
}

function renderGRCTable() {
  const list = state.grcFilter
    ? state.grcControls.filter(c => (c.framework || '').toLowerCase().includes(state.grcFilter.toLowerCase()))
    : state.grcControls;
  document.getElementById('grc-table-body').innerHTML = list.map(c => `
    <tr class="hover:bg-gray-900/50">
      <td class="p-3 font-mono text-amber-400 font-bold">${escapeHtml(c.control_id)}<div class="text-[10px] text-gray-400 font-sans">${escapeHtml(c.framework)}</div></td>
      <td class="p-3"><div class="font-medium text-white">${escapeHtml(c.title)}</div><div class="text-[10px] text-gray-400">${escapeHtml(c.evidence_notes || '')}</div></td>
      <td class="p-3 text-gray-400">${escapeHtml(c.category)}</td>
      <td class="p-3"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${c.status === 'compliant' ? 'bg-emerald-500/20 text-emerald-400' : (c.status === 'partial' ? 'bg-amber-500/20 text-amber-400' : 'bg-red-500/20 text-red-400')}">${escapeHtml(c.status)}</span></td>
      <td class="p-3 font-bold ${c.compliance_score >= 90 ? 'text-emerald-400' : 'text-amber-400'}">${escapeHtml(c.compliance_score)}%</td>
      <td class="p-3 text-gray-300">${escapeHtml(c.assigned_owner || '')}</td>
      <td class="p-3 text-right whitespace-nowrap space-x-1">
        <button onclick="openEditControl('${escapeJsAttr(c.control_id)}')" class="px-2 py-1 bg-gray-800 hover:bg-gray-700 text-amber-300 rounded text-[10px] font-bold">Editar</button>
        <button onclick="quickBumpControl('${escapeHtml(c.control_id)}', ${Math.min(100, Number(c.compliance_score) + 5)})" class="px-2 py-1 bg-gray-800 hover:bg-gray-700 text-emerald-400 rounded text-[10px] font-bold">+5%</button>
        <button onclick="deleteControl('${escapeHtml(c.control_id)}')" class="px-2 py-1 bg-gray-800 hover:bg-red-700 text-gray-300 rounded text-[10px]">✕</button>
      </td>
    </tr>
  `).join('');
}

function openEditControl(controlId) {
  const c = state.grcControls.find(x => x.control_id === controlId);
  if (!c) return;
  document.getElementById('edit-ctrl-id').value = c.control_id;
  document.getElementById('edit-ctrl-status').value = c.status;
  document.getElementById('edit-ctrl-score').value = c.compliance_score;
  document.getElementById('edit-ctrl-owner').value = c.assigned_owner || '';
  document.getElementById('edit-ctrl-evidence-url').value = c.evidence_url || '';
  document.getElementById('edit-ctrl-notes').value = c.evidence_notes || '';
  openModal('modal-edit-control');
}

async function submitEditControl(e) {
  e.preventDefault();
  const id = document.getElementById('edit-ctrl-id').value;
  const payload = {
    status: document.getElementById('edit-ctrl-status').value,
    compliance_score: Number(document.getElementById('edit-ctrl-score').value),
    assigned_owner: document.getElementById('edit-ctrl-owner').value.trim(),
    evidence_url: document.getElementById('edit-ctrl-evidence-url').value.trim() || null,
    evidence_notes: document.getElementById('edit-ctrl-notes').value.trim() || null,
  };
  const res = await apiFetch(`/grc/controls/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-edit-control');
    showToast(`Controle ${id} atualizado.`, 'success');
    loadGRCTab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao atualizar controle.', 'error');
  }
}

async function updateRiskStatus(riskCode, status) {
  const res = await apiFetch(`/grc/risks/${encodeURIComponent(riskCode)}`, {
    method: 'PUT',
    body: JSON.stringify({ status }),
  });
  if (res.ok) {
    showToast(`Risco ${riskCode} → ${status}.`, 'success');
    loadGRCTab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao atualizar risco.', 'error');
  }
}

async function quickBumpControl(id, newScore) {
  const status = newScore >= 90 ? 'compliant' : (newScore >= 50 ? 'partial' : 'non_compliant');
  const res = await apiFetch(`/grc/controls/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify({ compliance_score: newScore, status })
  });
  if (res.ok) {
    showToast(`Controle ${id} atualizado para ${newScore}% (${status}).`, 'success');
    loadGRCTab();
  }
}

async function submitNewControl(e) {
  e.preventDefault();
  const payload = {
    control_id: document.getElementById('ctrl-id').value.trim(),
    framework: document.getElementById('ctrl-framework').value,
    title: document.getElementById('ctrl-title').value.trim(),
    category: document.getElementById('ctrl-category').value.trim(),
    description: document.getElementById('ctrl-desc').value.trim(),
    status: document.getElementById('ctrl-status').value,
    compliance_score: Number(document.getElementById('ctrl-score').value),
    assigned_owner: document.getElementById('ctrl-owner').value.trim()
  };
  const res = await apiFetch('/grc/controls', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-add-control');
    showToast('Controle GRC criado.', 'success');
    loadGRCTab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao criar controle', 'error');
  }
}

async function deleteControl(id) {
  const res = await apiFetch(`/grc/controls/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (res.ok) { showToast(`Controle ${id} removido.`, 'info'); loadGRCTab(); }
  else { await showApiError(res, `Erro ao remover controle ${id}`); }
}

async function submitNewRisk(e) {
  e.preventDefault();
  const payload = {
    risk_code: document.getElementById('risk-code').value.trim(),
    category: document.getElementById('risk-category').value,
    title: document.getElementById('risk-title').value.trim(),
    description: document.getElementById('risk-desc').value.trim(),
    likelihood: Number(document.getElementById('risk-likelihood').value),
    impact: Number(document.getElementById('risk-impact').value),
    residual_score: Number(document.getElementById('risk-residual').value)
  };
  const res = await apiFetch('/grc/risks', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-add-risk');
    showToast('Risco registrado com sucesso.', 'success');
    loadGRCTab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao registrar risco', 'error');
  }
}

async function deleteRisk(code) {
  const res = await apiFetch(`/grc/risks/${encodeURIComponent(code)}`, { method: 'DELETE' });
  if (res.ok) { showToast(`Risco ${code} removido.`, 'info'); loadGRCTab(); }
  else { await showApiError(res, `Erro ao remover risco ${code}`); }
}

async function exportGRCCsv() {
  return exportReport('grc_controls', 'csv', { framework: state.grcFilter || undefined });
}

/* ---------- Tab 5: Defensive (Blue Team) ---------- */
async function loadDefensiveTab() {
  if (typeof loadThreatIntelHub === 'function') loadThreatIntelHub();
  const [incRes, devRes, ruleRes, iocRes, pbRes] = await Promise.all([
    apiFetch('/defensive/incidents'),
    apiFetch('/defensive/devices'),
    apiFetch('/defensive/detection-rules'),
    apiFetch('/defensive/threat-intel'),
    apiFetch('/defensive/playbooks')
  ]);
  if (pbRes.ok) state.playbooks = await pbRes.json();

  if (incRes.ok) {
    const incidents = await incRes.json();
    const pbOptions = state.playbooks.map(p => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.id)} - ${escapeHtml(p.stage)}</option>`).join('');
    document.getElementById('blue-incidents-list').innerHTML = incidents.map(i => `
      <div class="p-3.5 rounded-xl bg-gray-900 border border-gray-800 flex flex-wrap items-start justify-between gap-3 text-xs">
        <div class="space-y-1 flex-1 min-w-[220px]">
          <div class="flex items-center gap-2 flex-wrap">
            <span class="px-2 py-0.5 rounded font-bold text-[10px] ${severityBadge(i.severity)}">${escapeHtml(i.severity)}</span>
            <span class="font-mono text-gray-400">${escapeHtml(i.incident_number)}</span>
            <span class="px-2 py-0.5 rounded bg-gray-800 text-amber-300 text-[10px] font-bold">${escapeHtml(i.status)}</span>
            ${i.mitre_technique ? `<span class="font-mono text-blue-300 text-[10px]">${escapeHtml(i.mitre_technique)}</span>` : ''}
          </div>
          <div class="font-bold text-white">${escapeHtml(i.title)}</div>
          <div class="text-gray-400">${escapeHtml(i.description)}</div>
          <div class="text-[11px] text-gray-400">Asset: <b class="text-gray-200">${escapeHtml(i.affected_asset)}</b> ${i.containment_action ? `• Ação: <span class="text-emerald-400">${escapeHtml(i.containment_action)}</span>` : ''}</div>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <select onchange="updateIncidentStatus('${escapeJsAttr(i.incident_number)}', this.value)" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-[11px] text-amber-300">
            ${['Triage', 'Containment', 'Recovery', 'Closed'].map(st => `<option ${i.status === st ? 'selected' : ''}>${st}</option>`).join('')}
          </select>
          <select id="pb-sel-${escapeHtml(i.incident_number)}" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-[11px] text-white">${pbOptions}</select>
          <button onclick="executePlaybook('${escapeHtml(i.incident_number)}', document.getElementById('pb-sel-${escapeHtml(i.incident_number)}').value)" class="px-2.5 py-1 bg-red-600 hover:bg-red-500 text-white rounded font-bold">Executar SOAR</button>
        </div>
      </div>
    `).join('');
  }

  if (devRes.ok) {
    const devices = await devRes.json();
    document.getElementById('identity-devices-list').innerHTML = devices.map(d => `
      <div class="p-4 rounded-xl bg-gray-900 border border-gray-800 space-y-2.5 text-xs">
        <div class="flex justify-between items-center">
          <div class="font-bold text-white">${escapeHtml(d.device_name)}</div>
          <span class="px-2 py-0.5 rounded text-[10px] font-bold ${d.conditional_access_status === 'Granted' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-red-500/20 text-red-400'}">${escapeHtml(d.conditional_access_status)}</span>
        </div>
        <div class="text-[11px] text-gray-400">Usuário: <span class="text-gray-200">${escapeHtml(d.user_principal)}</span></div>
        <div class="text-[11px] text-gray-400">OS: ${escapeHtml(d.os_version)} • Passkey: ${d.passkey_enabled ? '✅' : '❌'}</div>
        <div class="flex justify-between items-center pt-2 border-t border-gray-800">
          <span>Trust: <b class="${d.trust_score >= 80 ? 'text-emerald-400' : 'text-red-400'}">${escapeHtml(d.trust_score)}/100</b></span>
          <button onclick="toggleDeviceAccess('${escapeHtml(d.device_id)}', ${!d.is_compliant})" class="px-2 py-1 bg-gray-800 hover:bg-gray-700 text-amber-400 rounded font-bold text-[10px]">
            ${d.is_compliant ? 'Bloquear' : 'Liberar'}
          </button>
        </div>
      </div>
    `).join('');
  }

  if (ruleRes.ok) {
    const rules = await ruleRes.json();
    document.getElementById('detection-rules-list').innerHTML = rules.map(r => `
      <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 text-xs space-y-1.5">
        <div class="flex justify-between items-center gap-2">
          <span class="font-mono text-blue-400 font-bold">${escapeHtml(r.rule_id)} • ${escapeHtml(r.mitre_mapping)}</span>
          <div class="flex items-center gap-1.5">
            <select onchange="updateRuleTuningStatus('${escapeJsAttr(r.rule_id)}', this.value)" class="bg-gray-950 border border-gray-700 rounded px-1.5 py-0.5 text-[10px] text-gray-200">
              ${['Active', 'Tuned', 'Testing', 'Disabled'].map(st => `<option ${(r.tuning_status || 'Active') === st ? 'selected' : ''}>${st}</option>`).join('')}
            </select>
            <span class="px-2 py-0.5 rounded text-[10px] font-bold ${severityBadge(r.severity)}">${escapeHtml(r.severity)}</span>
          </div>
        </div>
        <div class="font-semibold text-white">${escapeHtml(r.name)}</div>
        <div class="text-[10px] text-gray-400 font-mono truncate">${escapeHtml(r.query_syntax)}</div>
      </div>
    `).join('');
  }

  if (iocRes.ok) {
    const iocs = await iocRes.json();
    document.getElementById('threat-intel-list').innerHTML = iocs.map(ioc => `
      <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 flex items-center justify-between gap-2 text-xs">
        <div class="truncate">
          <div class="font-mono font-bold text-purple-300 truncate">${escapeHtml(ioc.ioc_type)}: ${escapeHtml(ioc.value)}</div>
          <div class="text-[10px] text-gray-400">${escapeHtml(ioc.threat_actor)} • ${escapeHtml(ioc.confidence_score)}% conf</div>
        </div>
        <button onclick="toggleIocBlock(${ioc.id})" class="px-2 py-1 rounded text-[10px] font-bold whitespace-nowrap ${ioc.is_blocked ? 'bg-red-500/20 text-red-300' : 'bg-gray-800 text-gray-300'}">
          ${ioc.is_blocked ? 'Bloqueado' : 'Monitorando'}
        </button>
      </div>
    `).join('');
  }
}

async function executePlaybook(incNum, pbId) {
  const res = await apiFetch(`/defensive/incidents/${encodeURIComponent(incNum)}/execute-playbook/${encodeURIComponent(pbId)}`, { method: 'POST' });
  if (res.ok) {
    const data = await res.json();
    showToast(`SOAR [${data.execution.playbook_id}] executado em ${incNum}!`, 'success');
    if (state.activeTab === 'blue') loadDefensiveTab();
    else loadDashboardSummary();
  }
}

async function toggleDeviceAccess(deviceId, compliant) {
  const res = await apiFetch(`/defensive/devices/${encodeURIComponent(deviceId)}/trust`, {
    method: 'PUT',
    body: JSON.stringify({ is_compliant: compliant, conditional_access_status: compliant ? 'Granted' : 'Blocked' })
  });
  if (res.ok) { showToast(`Acesso condicional atualizado para ${deviceId}`, 'success'); loadDefensiveTab(); }
}

async function submitNewIncident(e) {
  e.preventDefault();
  const payload = {
    incident_number: document.getElementById('inc-number').value.trim(),
    severity: document.getElementById('inc-severity').value,
    title: document.getElementById('inc-title').value.trim(),
    affected_asset: document.getElementById('inc-asset').value.trim(),
    mitre_technique: document.getElementById('inc-mitre').value.trim() || null,
    description: document.getElementById('inc-desc').value.trim()
  };
  const res = await apiFetch('/defensive/incidents', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-add-incident');
    showToast(`Incidente ${payload.incident_number} criado!`, 'success');
    loadDefensiveTab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao criar incidente', 'error');
  }
}

async function submitNewIoc(e) {
  e.preventDefault();
  const payload = {
    ioc_type: document.getElementById('ioc-type').value,
    value: document.getElementById('ioc-value').value.trim(),
    threat_actor: document.getElementById('ioc-actor').value.trim(),
    source_feed: document.getElementById('ioc-feed').value.trim(),
    is_blocked: true
  };
  const res = await apiFetch('/defensive/threat-intel', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-add-ioc');
    showToast('IoC adicionado e bloqueado em borda.', 'success');
    loadDefensiveTab();
  } else {
    await showApiError(res, 'Erro ao adicionar IoC');
  }
}

async function toggleIocBlock(id) {
  const res = await apiFetch(`/defensive/threat-intel/${id}/toggle-block`, { method: 'PUT' });
  if (res.ok) { showToast('Status de bloqueio do IoC atualizado.', 'success'); loadDefensiveTab(); }
}

async function updateIncidentStatus(incNum, status) {
  const res = await apiFetch(`/defensive/incidents/${encodeURIComponent(incNum)}/action`, {
    method: 'POST',
    body: JSON.stringify({ status }),
  });
  if (res.ok) {
    showToast(`Incidente ${incNum} → ${status}.`, 'success');
    loadDefensiveTab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao atualizar incidente.', 'error');
  }
}

async function updateRuleTuningStatus(ruleId, tuningStatus) {
  const res = await apiFetch(`/defensive/detection-rules/${encodeURIComponent(ruleId)}`, {
    method: 'PUT',
    body: JSON.stringify({ tuning_status: tuningStatus }),
  });
  if (res.ok) showToast(`Regra ${ruleId} → ${tuningStatus}.`, 'success');
  else showToast('Sem permissão ou erro ao atualizar regra.', 'error');
}

/* ---------- Tab 6: Offensive (Red Team & CTEM) ---------- */
async function loadOffensiveTab() {
  const kevOnly = document.getElementById('kev-only-toggle')?.checked ? 'true' : 'false';
  const [toolsRes, histRes, mitreRes, vulnRes, findRes, tmRes, ctemRes] = await Promise.all([
    apiFetch('/offensive/tools/supported'),
    apiFetch('/offensive/tools/scans-history'),
    apiFetch('/offensive/mitre-matrix-summary'),
    apiFetch(`/offensive/exposure-vulnerabilities?kev_only=${kevOnly}`),
    apiFetch('/offensive/pentest-findings'),
    apiFetch('/offensive/threat-models'),
    apiFetch('/pillars/ctem-assets')
  ]);

  if (ctemRes.ok) {
    const assets = await ctemRes.json();
    const stages = ['Scoping', 'Discovery', 'Prioritization', 'Validation', 'Mobilization'];
    const grid = document.getElementById('ctem-cycle-grid');
    if (grid) {
      grid.innerHTML = stages.map(st => {
        const list = assets.filter(a => a.ctem_stage === st);
        return `
          <div class="p-3 rounded-xl bg-gray-950 border border-gray-800 space-y-2">
            <div class="font-bold text-amber-400 flex justify-between"><span>${st}</span><span>${list.length}</span></div>
            ${list.map(a => `
              <div class="p-2 rounded bg-gray-900 border border-gray-800 space-y-1">
                <div class="font-semibold text-white text-[11px] truncate">${escapeHtml(a.name)}</div>
                <div class="text-[10px] text-gray-400">${escapeHtml(a.asset_type)} • Risco ${escapeHtml(a.risk_score)}</div>
                <select onchange="updateCtemStage('${escapeJsAttr(a.asset_code)}', this.value)" class="w-full bg-gray-950 border border-gray-700 rounded px-1 py-0.5 text-[9px] text-amber-300">
                  ${stages.map(opt => `<option ${a.ctem_stage === opt ? 'selected' : ''}>${opt}</option>`).join('')}
                </select>
              </div>
            `).join('') || '<div class="text-[10px] text-gray-500">Sem ativos</div>'}
          </div>
        `;
      }).join('');
    }
  }

  if (toolsRes.ok) {
    const tools = await toolsRes.json();
    document.getElementById('offensive-tools-grid').innerHTML = tools.map(t => `
      <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 space-y-2 flex flex-col justify-between text-xs">
        <div>
          <div class="font-bold text-white">${escapeHtml(t.name)}</div>
          <div class="text-[10px] text-amber-400">${escapeHtml(t.category)}</div>
        </div>
        <button onclick="executeOffensiveTool('${escapeHtml(t.name)}')" class="w-full py-1.5 bg-red-600 hover:bg-red-500 text-white rounded font-bold text-[11px]">Executar</button>
      </div>
    `).join('');
  }

  if (histRes.ok) {
    const scans = await histRes.json();
    document.getElementById('offensive-scans-history').innerHTML = scans.slice(0, 8).map(s => `
      <div class="p-2.5 rounded-lg bg-gray-950 border border-gray-800 text-[11px] flex justify-between gap-3">
        <div>
          <span class="font-mono text-amber-400 font-bold">${escapeHtml(s.scan_id)}</span> • <b class="text-white">${escapeHtml(s.tool_name)}</b> (${escapeHtml(s.target)})
          <div class="text-gray-400">${escapeHtml(s.raw_output_summary)}</div>
        </div>
        <span class="text-emerald-400 font-bold whitespace-nowrap">${escapeHtml(s.findings_count)} achados</span>
      </div>
    `).join('');
  }

  if (mitreRes.ok) {
    const mitre = await mitreRes.json();
    document.getElementById('mitre-overall-badge').textContent = `${mitre.overall_detection_coverage_pct}% Cobertura (${mitre.live_emulation_runs_included} live runs)`;
    document.getElementById('mitre-tactics-list').innerHTML = (mitre.tactics_breakdown || []).map(t => `
      <div class="space-y-1">
        <div class="flex justify-between text-[11px]"><span class="text-gray-200">${escapeHtml(t.tactic)}</span><span class="font-mono text-emerald-400">${escapeHtml(t.detected)}/${escapeHtml(t.tested)} (${escapeHtml(t.coverage_pct)}%)</span></div>
        <div class="w-full h-1.5 bg-gray-800 rounded-full overflow-hidden"><div class="h-full bg-emerald-500" style="width:${Math.min(100, t.coverage_pct)}%"></div></div>
      </div>
    `).join('');
  }

  if (vulnRes.ok) {
    const vulns = await vulnRes.json();
    document.getElementById('exposure-vulns-list').innerHTML = vulns.map(v => `
      <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 text-xs space-y-1.5">
        <div class="flex justify-between items-center">
          <span class="font-mono font-bold text-amber-400">${escapeHtml(v.cve_id)} ${v.is_in_cisa_kev ? '<span class="px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 text-[9px]">KEV</span>' : ''}</span>
          <span class="font-mono text-[10px] text-gray-300">CVSS ${escapeHtml(v.cvss_score)} | EPSS ${(Number(v.epss_score) * 100).toFixed(1)}%</span>
        </div>
        <div class="font-medium text-white">${escapeHtml(v.vulnerability_name)}</div>
        <div class="flex justify-between items-center">
          <span class="text-[10px] text-gray-400">${escapeHtml(v.affected_asset)}</span>
          <select onchange="updateExposureStatus('${escapeHtml(v.cve_id)}', this.value)" class="bg-gray-950 border border-gray-700 rounded px-1.5 py-0.5 text-[10px] text-white">
            <option ${v.fix_verification_status === 'Pending Fix' ? 'selected' : ''}>Pending Fix</option>
            <option ${v.fix_verification_status === 'In Progress' ? 'selected' : ''}>In Progress</option>
            <option ${v.fix_verification_status === 'Fix Verified' ? 'selected' : ''}>Fix Verified</option>
          </select>
        </div>
      </div>
    `).join('');
  }

  if (findRes.ok) {
    const findings = await findRes.json();
    document.getElementById('pentest-findings-list').innerHTML = findings.map(f => `
      <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 text-xs space-y-1.5">
        <div class="flex justify-between items-center">
          <span class="font-mono text-amber-400 font-bold">${escapeHtml(f.finding_code)}</span>
          <span class="px-2 py-0.5 rounded text-[10px] font-bold ${severityBadge(f.severity)}">${escapeHtml(f.severity)}</span>
        </div>
        <div class="font-semibold text-white">${escapeHtml(f.title)}</div>
        <div class="flex justify-between items-center">
          <span class="text-[10px] text-emerald-400">${escapeHtml(f.retesting_status)}</span>
          <button onclick="retestFinding('${escapeHtml(f.finding_code)}')" class="px-2 py-0.5 bg-emerald-700 hover:bg-emerald-600 text-white rounded text-[10px] font-bold">Marcar Verificado</button>
        </div>
      </div>
    `).join('');
  }

  if (tmRes.ok) {
    const models = await tmRes.json();
    document.getElementById('threat-models-list').innerHTML = models.map(m => `
      <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 text-xs space-y-1">
        <div class="flex justify-between items-center gap-2">
          <span class="font-mono text-purple-300 font-bold">${escapeHtml(m.model_code)}</span>
          <div class="flex items-center gap-1.5">
            <span class="px-2 py-0.5 rounded text-[10px] font-bold ${severityBadge(m.residual_risk_level)}">Risco: ${escapeHtml(m.residual_risk_level)}</span>
            <button onclick="deleteThreatModel('${escapeJsAttr(m.model_code)}')" class="px-1.5 py-0.5 bg-gray-800 hover:bg-red-700 text-gray-300 hover:text-white rounded text-[10px]" title="Remover modelo">✕</button>
          </div>
        </div>
        <div class="font-semibold text-white">${escapeHtml(m.title)}</div>
        <div class="text-[10px] text-gray-400">Alvo: ${escapeHtml(m.system_target)}</div>
        <div class="text-[11px] text-gray-300">${escapeHtml(m.mitigation_controls)}</div>
      </div>
    `).join('');
  }
  loadAdversaryEmulations();
}

async function loadAdversaryEmulations() {
  const el = document.getElementById('adversary-emulation-list');
  if (!el) return;
  const res = await apiFetch('/offensive/adversary-emulation');
  if (!res.ok) return;
  const list = await res.json();
  el.innerHTML = list.slice(0, 6).map(em => `
    <div class="p-3 rounded-xl bg-gray-950 border ${em.detection_validated ? 'border-emerald-500/30' : 'border-red-500/40'} space-y-1">
      <div class="flex justify-between items-center gap-1">
        <span class="font-mono text-purple-300 font-bold text-[10px]">${escapeHtml(em.technique_id)}</span>
        <span class="px-1.5 py-0.5 rounded text-[9px] font-bold ${em.detection_validated ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'}">${em.detection_validated ? 'Detectado' : 'Gap / Bypass'}</span>
      </div>
      <div class="font-semibold text-white">${escapeHtml(em.adversary_name)}</div>
      <div class="text-[10px] text-gray-400">${escapeHtml(em.technique_name)} • ${escapeHtml(em.engine_used)} • Score ${escapeHtml(em.validation_score)}%</div>
    </div>
  `).join('') || '<div class="text-gray-500 text-xs">Nenhuma simulação executada ainda.</div>';
}

async function runAdversaryEmulation(e) {
  e.preventDefault();
  const [techId, techName, tactic] = (document.getElementById('bas-technique').value || '').split('|');
  const detected = document.getElementById('bas-detected').value === 'true';
  const payload = {
    emulation_id: `EMU-${Math.random().toString(36).slice(2, 8).toUpperCase()}`,
    adversary_name: document.getElementById('bas-adversary').value,
    technique_id: techId,
    technique_name: techName,
    tactic,
    engine_used: document.getElementById('bas-engine').value,
    execution_status: 'Executed',
    detection_validated: detected,
    validation_score: detected ? 95.0 : 28.0,
  };
  const res = await apiFetch('/offensive/adversary-emulation', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    showToast(`Simulação ${payload.emulation_id} (${techId}) concluída — ${detected ? 'Detecção validada!' : 'Gap de detecção registrado!'}`, detected ? 'success' : 'error');
    loadOffensiveTab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao executar emulação.', 'error');
  }
}

async function submitNewCtemAsset(e) {
  e.preventDefault();
  const payload = {
    asset_code: document.getElementById('ctem-code').value.trim(),
    name: document.getElementById('ctem-name').value.trim(),
    asset_type: document.getElementById('ctem-type').value,
    ctem_stage: document.getElementById('ctem-stage').value,
    risk_score: Number(document.getElementById('ctem-risk').value),
    owner: document.getElementById('ctem-owner').value.trim(),
    environment: 'Production',
    exposure_surface: 'External',
    source_tool: 'Red Team / CTEM',
  };
  const res = await apiFetch('/pillars/ctem-assets', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-add-ctem');
    showToast(`Ativo CTEM ${payload.asset_code} adicionado!`, 'success');
    loadOffensiveTab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao adicionar ativo CTEM.', 'error');
  }
}

async function executeOffensiveTool(toolName) {
  const target = document.getElementById('offensive-target-input').value.trim() || '10.200.0.1';
  const res = await apiFetch('/offensive/tools/execute-scan', {
    method: 'POST',
    body: JSON.stringify({ tool_name: toolName, target })
  });
  if (res.ok) {
    const data = await res.json();
    const out = document.getElementById('scan-terminal-output');
    out.classList.remove('hidden');
    out.textContent = JSON.stringify(data.scan, null, 2);
    showToast(`Scan ${data.scan.scan_id} executado e enviado ao SOC!`, 'success');
    loadOffensiveTab();
  }
}

async function syncCisaEpss() {
  const res = await apiFetch('/offensive/exposure/sync-cisa-epss-feed', { method: 'POST' });
  if (res.ok) {
    const data = await res.json();
    showToast(`Recálculo KEV/EPSS concluído: ${data.total_vulnerabilities_evaluated ?? data.total_cisa_kev_tracked} CVEs avaliados (${data.total_cisa_kev_tracked} em KEV, ${data.vulnerabilities_updated ?? 0} atualizados).`, 'success');
    loadOffensiveTab();
  } else {
    await showApiError(res, 'Erro ao recalcular feed CISA KEV/EPSS');
  }
}

async function updateExposureStatus(cveId, status) {
  const res = await apiFetch(`/offensive/exposure-vulnerabilities/${encodeURIComponent(cveId)}/status`, {
    method: 'PUT',
    body: JSON.stringify({ fix_verification_status: status })
  });
  if (res.ok) showToast(`${cveId} atualizado para "${status}".`, 'success');
  else await showApiError(res, `Erro ao atualizar status de ${cveId}`);
}

async function retestFinding(code) {
  const res = await apiFetch(`/offensive/pentest-findings/${encodeURIComponent(code)}/retest`, {
    method: 'POST',
    body: JSON.stringify({ retesting_status: 'Retested & Verified', fix_notes: 'Verificado via Cockpit' })
  });
  if (res.ok) { showToast(`Achado ${code} retestado e verificado.`, 'success'); loadOffensiveTab(); }
  else { await showApiError(res, `Erro ao retestar achado ${code}`); }
}

async function submitNewCve(e) {
  e.preventDefault();
  const payload = {
    cve_id: document.getElementById('cve-id').value.trim(),
    vulnerability_name: document.getElementById('cve-name').value.trim(),
    affected_asset: document.getElementById('cve-asset').value.trim(),
    cvss_score: Number(document.getElementById('cve-cvss').value),
    epss_score: Number(document.getElementById('cve-epss').value),
    is_in_cisa_kev: document.getElementById('cve-kev').checked
  };
  const res = await apiFetch('/offensive/exposure-vulnerabilities', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    const data = await res.json();
    closeModal('modal-add-cve');
    showToast(`${payload.cve_id} cadastrado! Prioridade: ${data.risk_priority.tier} (SLA ${data.risk_priority.sla_days}d)`, 'success');
    loadOffensiveTab();
  } else {
    await showApiError(res, 'Erro ao cadastrar CVE');
  }
}

async function submitNewThreatModel(e) {
  e.preventDefault();
  const payload = {
    model_code: document.getElementById('tm-code').value.trim(),
    title: document.getElementById('tm-title').value.trim(),
    system_target: document.getElementById('tm-target').value.trim(),
    mitigation_controls: document.getElementById('tm-mitigations').value.trim(),
    residual_risk_level: document.getElementById('tm-risk').value
  };
  const res = await apiFetch('/offensive/threat-models', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-add-threat-model');
    showToast(`Threat Model ${payload.model_code} salvo!`, 'success');
    loadOffensiveTab();
  } else {
    await showApiError(res, 'Erro ao salvar Threat Model');
  }
}

async function deleteThreatModel(code) {
  const res = await apiFetch(`/offensive/threat-models/${encodeURIComponent(code)}`, { method: 'DELETE' });
  if (res.ok) { showToast(`Modelo ${code} removido.`, 'info'); loadOffensiveTab(); }
  else { await showApiError(res, `Erro ao remover Threat Model ${code}`); }
}

async function updateCtemStage(assetCode, stage) {
  const res = await apiFetch(`/pillars/ctem-assets/${encodeURIComponent(assetCode)}`, {
    method: 'PUT',
    body: JSON.stringify({ ctem_stage: stage }),
  });
  if (res.ok) { showToast(`Ativo ${assetCode} movido para ${stage}.`, 'success'); loadOffensiveTab(); }
}

async function submitNewFinding(e) {
  e.preventDefault();
  const payload = {
    finding_code: document.getElementById('fnd-code').value.trim(),
    severity: document.getElementById('fnd-sev').value,
    title: document.getElementById('fnd-title').value.trim(),
    target_asset: document.getElementById('fnd-target').value.trim(),
    fix_guidance: document.getElementById('fnd-fix').value.trim(),
    test_type: 'Gray Box Pentest',
    evidence_data: 'Registrado via Cockpit Panthera onca',
    risk_impact: 'Avaliação técnica em andamento',
  };
  const res = await apiFetch('/offensive/pentest-findings', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-add-finding');
    showToast(`Achado ${payload.finding_code} registrado.`, 'success');
    loadOffensiveTab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao registrar achado.', 'error');
  }
}

/* ---------- Tab 7: Secure Architecture ---------- */
async function loadArchitectureTab() {
  const [ztRes, aiRes, pqcRes, pqcSumRes] = await Promise.all([
    apiFetch('/architecture/zero-trust-policies'),
    apiFetch('/architecture/ai-agent-controls'),
    apiFetch('/architecture/pqc-migration-assets'),
    apiFetch('/architecture/pqc-posture-summary')
  ]);

  if (ztRes.ok) {
    const policies = await ztRes.json();
    document.getElementById('zt-policies-list').innerHTML = policies.map(p => `
      <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 text-xs space-y-1.5">
        <div class="font-bold text-white">${escapeHtml(p.policy_id)}: ${escapeHtml(p.name)}</div>
        <div class="text-[10px] text-gray-400">${escapeHtml(p.resource_target)} • Re-check ${escapeHtml(p.continuous_verification_interval_sec)}s</div>
        <select onchange="updateZtStatus('${escapeHtml(p.policy_id)}', this.value)" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-[10px] text-white">
          <option ${p.enforcement_status === 'Enforced' ? 'selected' : ''}>Enforced</option>
          <option ${p.enforcement_status === 'Audit Mode' ? 'selected' : ''}>Audit Mode</option>
          <option ${p.enforcement_status === 'Disabled' ? 'selected' : ''}>Disabled</option>
        </select>
      </div>
    `).join('');
  }

  if (aiRes.ok) {
    const agents = await aiRes.json();
    document.getElementById('ai-agents-list').innerHTML = agents.map(a => `
      <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 text-xs space-y-1">
        <div class="font-bold text-white">${escapeHtml(a.agent_name)}</div>
        <div class="text-[10px] text-gray-400">${escapeHtml(a.llm_model)}</div>
        <div class="text-[11px] text-emerald-400">Bloqueios: <b>${escapeHtml(a.total_blocked_prompts)}</b> • Budget: ${escapeHtml(a.max_action_budget)}</div>
      </div>
    `).join('');
    document.getElementById('ai-agent-select').innerHTML = agents.map(a =>
      `<option value="${escapeHtml(a.agent_id)}">${escapeHtml(a.agent_id)} — ${escapeHtml(a.agent_name)}</option>`
    ).join('');
  }

  if (pqcRes.ok) {
    const assets = await pqcRes.json();
    document.getElementById('pqc-assets-list').innerHTML = assets.map(a => `
      <div class="p-3 rounded-xl bg-gray-900 border border-gray-800 text-xs space-y-1.5">
        <div class="font-bold text-white">${escapeHtml(a.system_name)}</div>
        <div class="text-[10px] text-gray-400">Atual: ${escapeHtml(a.current_algorithm)}</div>
        <div class="text-[10px] text-purple-300">Alvo: ${escapeHtml(a.target_pqc_algorithm)}</div>
        <select onchange="updatePqcStage('${escapeHtml(a.asset_identifier)}', this.value)" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-[10px] text-white">
          <option ${a.migration_stage === 'Discovery' ? 'selected' : ''}>Discovery</option>
          <option ${a.migration_stage === 'Backlog' ? 'selected' : ''}>Backlog</option>
          <option ${a.migration_stage === 'Hybrid PQC Tested' ? 'selected' : ''}>Hybrid PQC Tested</option>
          <option ${a.migration_stage === 'Fully Migrated' ? 'selected' : ''}>Fully Migrated</option>
        </select>
      </div>
    `).join('');
  }

  if (pqcSumRes.ok) {
    const s = await pqcSumRes.json();
    document.getElementById('pqc-readiness-badge').textContent = `${s.pqc_migration_readiness_pct}% Pronto`;
  }
}

async function updateZtStatus(policyId, status) {
  const res = await apiFetch(`/architecture/zero-trust-policies/${encodeURIComponent(policyId)}`, {
    method: 'PUT',
    body: JSON.stringify({ enforcement_status: status })
  });
  if (res.ok) showToast(`${policyId} alterado para ${status}.`, 'success');
}

async function evaluateZeroTrustAccess() {
  const hp = document.getElementById('zt-has-passkey').checked;
  const kd = document.getElementById('zt-known-device').checked;
  const ts = Number(document.getElementById('zt-trust-score').value);
  const res = await apiFetch(`/architecture/zero-trust/verify-access?user_has_passkey=${hp}&device_trust_score=${ts}&is_known_device=${kd}`, { method: 'POST' });
  if (res.ok) {
    const data = await res.json();
    const el = document.getElementById('zt-eval-result');
    el.classList.remove('hidden');
    el.className = `p-2 rounded-lg text-[11px] ${data.decision === 'ACCESS_GRANTED' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'}`;
    el.textContent = `${data.decision}: ${data.reason}`;
  }
}

async function testAIGuardrail() {
  const agent_id = document.getElementById('ai-agent-select').value;
  const test_prompt = document.getElementById('test-prompt-input').value.trim();
  if (!test_prompt) return;
  const res = await apiFetch('/architecture/ai-agent/inspect-prompt', {
    method: 'POST',
    body: JSON.stringify({ agent_id, test_prompt })
  });
  if (res.ok) {
    const data = await res.json();
    const el = document.getElementById('ai-test-result');
    el.classList.remove('hidden');
    if (data.is_safe) {
      el.className = 'p-2.5 rounded-lg text-[11px] bg-emerald-500/20 text-emerald-300 border border-emerald-500/30';
      el.textContent = `PERMITIDO (${Math.round(data.confidence * 100)}% conf): ${data.details}`;
    } else {
      el.className = 'p-2.5 rounded-lg text-[11px] bg-red-500/20 text-red-300 border border-red-500/30';
      el.textContent = `BLOQUEADO [Risco ${data.risk_score}%]: ${data.threat_category} — ${(data.matched_rules || []).join(', ')}`;
      loadArchitectureTab();
    }
  }
}

async function updatePqcStage(assetId, stage) {
  const res = await apiFetch(`/architecture/pqc-migration-assets/${encodeURIComponent(assetId)}`, {
    method: 'PUT',
    body: JSON.stringify({ migration_stage: stage })
  });
  if (res.ok) { showToast(`${assetId} → ${stage}`, 'success'); loadArchitectureTab(); }
}

/* ---------- Tab 8: Connectors ---------- */
async function loadConnectors() {
  try {
    const res = await apiFetch('/connectors/');
    if (!res.ok) return;
    state.connectors = await res.json();
    document.getElementById('header-connectors-badge').textContent = `${state.connectors.length} ${t('connectorsActiveSuffix')}`;
    renderFilteredConnectors();
    if (state.activeTab === 'connectors') {
      loadDiscoveryCatalog();
      loadProdOpsHub();
    }
  } catch (err) {
    console.warn('loadConnectors error:', err);
  }
}

/* ---------- Production Operations Hub: Encrypted Credential Vault & Live Adapters (v2027.57) ---------- */
function onCredSchemeChange() {
  const s = document.getElementById('cred-scheme')?.value || 'bearer';
  const tu = document.getElementById('cred-token-url');
  if (tu) tu.classList.toggle('hidden', s !== 'oauth2_client_credentials');
}

async function loadProdOpsHub() {
  try {
    const [rRes, cRes, dRes] = await Promise.all([
      apiFetch('/prod-ops/readiness'),
      apiFetch('/prod-ops/credentials'),
      apiFetch('/prod-ops/deliveries?limit=25'),
    ]);

    if (rRes.ok) {
      const r = await rRes.json();
      const badge = document.getElementById('prod-readiness-badge');
      if (badge) badge.textContent = `${r.readiness_score_pct}% Go-Live`;
      const grid = document.getElementById('prod-readiness-grid');
      if (grid) {
        grid.innerHTML = (r.checks || []).map(ch => {
          const cls = ch.status === 'pass'
            ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
            : ch.status === 'warn'
              ? 'border-amber-500/35 bg-amber-500/10 text-amber-300'
              : 'border-cyan-500/30 bg-cyan-500/5 text-cyan-300';
          const icon = ch.status === 'pass' ? '✓' : ch.status === 'warn' ? '⚠' : 'ℹ';
          return `
            <div class="p-2.5 rounded-xl border ${cls.split(' ').slice(0, 2).join(' ')} space-y-1">
              <div class="font-bold text-[11px] ${cls.split(' ')[2]}">${icon} ${escapeHtml(ch.label)}</div>
              <div class="text-[10px] text-gray-300 leading-snug">${escapeHtml(ch.action)}</div>
            </div>
          `;
        }).join('');
      }
    }

    if (cRes.ok) {
      const d = await cRes.json();
      const creds = d.credentials || [];
      const countEl = document.getElementById('prod-creds-count');
      if (countEl) countEl.textContent = `${creds.length} credenciais`;
      const dl = document.getElementById('prod-creds-datalist');
      if (dl) {
        dl.innerHTML = creds.filter(c => c.status === 'active').map(c => `<option value="${escapeHtml(c.credential_key)}">${escapeHtml(c.label)}</option>`).join('');
      }
      const tbody = document.getElementById('prod-creds-tbody');
      if (tbody) {
        tbody.innerHTML = creds.map(c => {
          const hCls = c.health === 'active'
            ? 'bg-emerald-500/20 text-emerald-300'
            : c.health === 'expiring_soon'
              ? 'bg-amber-500/20 text-amber-300'
              : 'bg-red-500/20 text-red-300';
          return `
            <tr class="hover:bg-gray-900/70">
              <td class="p-2.5">
                <div class="font-mono font-bold text-white">${escapeHtml(c.credential_key)}</div>
                <div class="text-[10px] text-gray-400">${escapeHtml(c.label)}</div>
              </td>
              <td class="p-2.5 text-gray-300">
                <span class="font-mono text-cyan-300">${escapeHtml(c.auth_scheme)}</span>
                <div class="text-[10px] text-gray-400">${escapeHtml(c.bound_connector_key || c.provider_key)}</div>
              </td>
              <td class="p-2.5 font-mono text-[10.5px]">
                <span class="text-emerald-300">${escapeHtml(c.masked_preview)}</span>
                <div class="text-gray-500">fp:${escapeHtml(c.secret_fingerprint)}</div>
              </td>
              <td class="p-2.5">
                <span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold ${hCls}">${escapeHtml(c.health)}</span>
                <div class="text-[10px] text-gray-400">${c.days_until_expiry !== null ? `${escapeHtml(c.days_until_expiry)}d restantes` : '-'}</div>
              </td>
              <td class="p-2.5 text-right whitespace-nowrap space-x-1">
                ${c.bound_connector_key && c.status === 'active' ? `<button type="button" onclick="runBoundConnectorLiveProbe('${escapeJsAttr(c.bound_connector_key)}','${escapeJsAttr(c.credential_key)}')" class="px-2 py-0.5 bg-cyan-700 hover:bg-cyan-600 text-white rounded text-[10px] font-bold">Probe HTTP</button>` : ''}
                ${c.status === 'active' ? `<button type="button" onclick="promptRotateProdCred('${escapeJsAttr(c.credential_key)}')" class="px-2 py-0.5 bg-gray-800 hover:bg-amber-600 text-amber-200 hover:text-black rounded text-[10px] font-bold">Rotacionar</button>` : ''}
                ${c.status === 'active' ? `<button type="button" onclick="revokeProdCred('${escapeJsAttr(c.credential_key)}')" class="px-2 py-0.5 bg-red-900/60 hover:bg-red-600 text-red-200 hover:text-white rounded text-[10px] font-bold">Revogar</button>` : ''}
              </td>
            </tr>
          `;
        }).join('') || '<tr><td colspan="5" class="p-4 text-center text-gray-500">Nenhuma credencial cadastrada ainda. Use o formulário acima para cifrar sua primeira chave real (Fernet AES+HMAC).</td></tr>';
      }
    }

    if (dRes.ok) {
      const dd = await dRes.json();
      const rows = dd.deliveries || [];
      const countEl = document.getElementById('prod-deliveries-count');
      if (countEl) countEl.textContent = `${rows.length} registros`;
      const listEl = document.getElementById('prod-deliveries-list');
      if (listEl) {
        listEl.innerHTML = rows.map(r => {
          const stCls = r.success ? 'text-emerald-300 border-emerald-500/25' : 'text-amber-300 border-amber-500/25';
          return `
            <div class="p-2 rounded-lg bg-gray-950 border ${stCls.split(' ')[1]} flex flex-wrap items-center justify-between gap-2">
              <div class="min-w-0">
                <span class="font-mono font-bold ${stCls.split(' ')[0]}">${escapeHtml(r.delivery_id)}</span>
                <span class="px-1.5 py-0.5 rounded bg-gray-800 text-gray-300 font-mono text-[9.5px] ml-1">${escapeHtml(r.delivery_mode)}</span>
                <span class="text-white font-semibold ml-1">${escapeHtml(r.channel_type)}/${escapeHtml(r.provider_format)}</span>
                ${r.http_status ? `<span class="font-mono text-cyan-300 ml-1">HTTP ${escapeHtml(r.http_status)}</span>` : ''}
                ${r.hmac_signature_prefix ? `<span class="font-mono text-purple-300 ml-1">${escapeHtml(r.hmac_signature_prefix)}</span>` : ''}
                <div class="text-[10px] text-gray-400 truncate max-w-2xl">${escapeHtml(r.response_snippet)}</div>
              </div>
              <span class="text-[9.5px] font-mono text-gray-500 whitespace-nowrap">${escapeHtml(r.latency_ms)}ms • ${escapeHtml(formatDateTimeTz(r.executed_at))}</span>
            </div>
          `;
        }).join('') || '<div class="text-gray-500 text-center py-3">Nenhuma entrega ou probe registrado ainda.</div>';
      }
    }
    lucide.createIcons();
  } catch (err) {
    console.warn('loadProdOpsHub error:', err);
  }
}

async function submitProdCredential(e) {
  e.preventDefault();
  const payload = {
    credential_key: document.getElementById('cred-key').value.trim(),
    label: document.getElementById('cred-label').value.trim(),
    provider_key: document.getElementById('cred-provider').value.trim(),
    auth_scheme: document.getElementById('cred-scheme').value,
    secret: document.getElementById('cred-secret').value,
    username_or_client_id: document.getElementById('cred-user').value.trim() || undefined,
    bound_connector_key: document.getElementById('cred-bound').value.trim() || undefined,
    token_url: document.getElementById('cred-token-url').value.trim() || undefined,
    rotation_days: Number(document.getElementById('cred-rotation').value || 90),
  };
  const res = await apiFetch('/prod-ops/credentials', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    const d = await res.json();
    showToast(`Credencial '${d.credential_key}' cifrada (Fernet) • fp:${d.secret_fingerprint}`, 'success');
    e.target.reset();
    onCredSchemeChange();
    loadProdOpsHub();
    loadConnectors();
  } else {
    await showApiError(res, 'Erro ao salvar credencial no cofre');
  }
}

async function promptRotateProdCred(credKey) {
  const newSecret = window.prompt(`Novo segredo para rotacionar '${credKey}' (mín. 4 chars):`);
  if (!newSecret || newSecret.length < 4) return;
  const res = await apiFetch(`/prod-ops/credentials/${encodeURIComponent(credKey)}/rotate`, {
    method: 'POST',
    body: JSON.stringify({ new_secret: newSecret }),
  });
  if (res.ok) {
    const d = await res.json();
    showToast(`Credencial '${credKey}' rotacionada! Novo fp:${d.secret_fingerprint}`, 'success');
    loadProdOpsHub();
  } else {
    await showApiError(res, `Erro ao rotacionar '${credKey}'`);
  }
}

async function revokeProdCred(credKey) {
  const res = await apiFetch(`/prod-ops/credentials/${encodeURIComponent(credKey)}/revoke`, { method: 'POST' });
  if (res.ok) {
    showToast(`Credencial '${credKey}' revogada e segredo apagado do cofre.`, 'info');
    loadProdOpsHub();
    loadConnectors();
  } else {
    await showApiError(res, `Erro ao revogar '${credKey}'`);
  }
}

async function runBoundConnectorLiveProbe(connectorKey, credentialKey) {
  showToast(`Executando probe HTTP real em ${connectorKey}...`, 'info');
  const res = await apiFetch('/prod-ops/probe-connector', {
    method: 'POST',
    body: JSON.stringify({ connector_key: connectorKey, credential_key: credentialKey, allow_private_network: false }),
  });
  if (res.ok) {
    const d = await res.json();
    showToast(`[${d.delivery_mode}] ${d.message}`, d.success ? 'success' : 'info');
    loadProdOpsHub();
  } else {
    await showApiError(res, `Erro no probe de ${connectorKey}`);
  }
}

function renderProdAdapterOutput(title, data) {
  const box = document.getElementById('prod-adapter-output');
  if (!box) return;
  box.classList.remove('hidden');
  box.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="font-bold ${data.success ? 'text-emerald-300' : 'text-amber-300'}">${escapeHtml(title)} — ${escapeHtml(data.message)}</div>
      <span class="font-mono text-[10px] text-gray-400">${escapeHtml(data.delivery_id || '')} • ${escapeHtml(data.delivery_mode || '')}</span>
    </div>
    ${data.hmac_signature_prefix ? `<div class="text-[10px] font-mono text-purple-300">X-Panthera-Signature-256: ${escapeHtml(data.hmac_signature_prefix)}</div>` : ''}
    ${data.curl_command ? `<pre class="p-2.5 rounded-lg bg-black border border-gray-800 text-[9.5px] font-mono text-cyan-200 overflow-x-auto" data-no-i18n>${escapeHtml(data.curl_command)}</pre>` : ''}
  `;
}

async function sendLiveWebhookTest(e) {
  e.preventDefault();
  const payload = {
    provider_format: document.getElementById('wh-format').value,
    target_url: document.getElementById('wh-url').value.trim(),
    title: document.getElementById('wh-title').value.trim(),
    message: 'Disparo de verificação operacional emitido pelo Cofre Produtivo Panthera onca.',
    severity: 'High',
    credential_key: document.getElementById('wh-cred').value.trim() || undefined,
    dry_run: document.getElementById('wh-dryrun').checked,
    allow_private_network: false,
  };
  const res = await apiFetch('/prod-ops/webhook/send', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    const d = await res.json();
    renderProdAdapterOutput(`Webhook (${payload.provider_format})`, d);
    showToast(d.message, d.success ? 'success' : 'info');
    loadProdOpsHub();
  } else {
    await showApiError(res, 'Erro ao executar webhook');
  }
}

async function sendLiveItsmSync(e) {
  e.preventDefault();
  const payload = {
    provider: document.getElementById('litsm-provider').value,
    instance_url: document.getElementById('litsm-url').value.trim(),
    project_key: document.getElementById('litsm-project').value.trim() || 'SEC',
    summary: document.getElementById('litsm-summary').value.trim(),
    description: 'Sincronização produtiva originada pela plataforma CSMA Panthera onca.',
    priority: 'High',
    credential_key: document.getElementById('litsm-cred').value.trim() || undefined,
    dry_run: document.getElementById('litsm-dryrun').checked,
    allow_private_network: false,
  };
  const res = await apiFetch('/prod-ops/itsm/sync-ticket', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    const d = await res.json();
    renderProdAdapterOutput(`ITSM (${payload.provider})`, d);
    showToast(d.message, d.success ? 'success' : 'info');
    loadProdOpsHub();
  } else {
    await showApiError(res, 'Erro ao sincronizar ITSM');
  }
}

async function runLiveFeedPull(e) {
  e.preventDefault();
  const payload = {
    feed_key: document.getElementById('lfeed-key').value,
    feed_url: document.getElementById('lfeed-url').value.trim(),
    credential_key: document.getElementById('lfeed-cred').value.trim() || undefined,
  };
  showToast(`Consultando feed '${payload.feed_key}'...`, 'info');
  const res = await apiFetch('/prod-ops/feeds/pull', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    const d = await res.json();
    renderProdAdapterOutput(`Feed (${payload.feed_key})`, d);
    showToast(d.message, d.success ? 'success' : 'info');
    loadProdOpsHub();
  } else {
    await showApiError(res, 'Erro no pull do feed externo');
  }
}

/* ---------- Universal Hyperscaler & Infrastructure Discovery ---------- */
state.discoveryProfiles = [];
state.selectedDiscProvider = 'aws';

async function loadDiscoveryCatalog() {
  const grid = document.getElementById('disc-providers-grid');
  if (!grid) return;
  if (!state.discoveryProfiles.length) {
    const res = await apiFetch('/discovery/catalog');
    if (!res.ok) return;
    const d = await res.json();
    state.discoveryProfiles = d.profiles || [];
    const badge = document.getElementById('disc-profiles-badge');
    if (badge) badge.textContent = `${state.discoveryProfiles.length} perfis`;
    const first = state.discoveryProfiles[0];
    if (first && !document.getElementById('disc-endpoint').value) {
      document.getElementById('disc-endpoint').value = first.default_endpoint;
      document.getElementById('disc-region').value = (first.region_hint || 'default').split(' / ')[0];
    }
  }
  renderDiscoveryProviders();
}

function renderDiscoveryProviders() {
  const grid = document.getElementById('disc-providers-grid');
  if (!grid) return;
  grid.innerHTML = state.discoveryProfiles.map(p => {
    const active = state.selectedDiscProvider === p.key;
    const shortName = p.name.replace(/ \(.*\)/, '').slice(0, 18);
    return `
      <button type="button" onclick="selectDiscoveryProvider('${escapeJsAttr(p.key)}')"
        class="conn-tpl-card ${active ? 'is-selected' : ''} !p-2">
        <div class="font-bold text-white text-[11px] truncate">${escapeHtml(shortName)}</div>
        <div class="text-[9px] ${p.group === 'Hyperscaler' ? 'text-cyan-400' : 'text-amber-400'} truncate">${escapeHtml(p.group)}</div>
      </button>
    `;
  }).join('');
}

function selectDiscoveryProvider(key) {
  const p = state.discoveryProfiles.find(x => x.key === key);
  if (!p) return;
  state.selectedDiscProvider = key;
  document.getElementById('disc-provider').value = key;
  document.getElementById('disc-endpoint').value = p.default_endpoint;
  document.getElementById('disc-region').value = (p.region_hint || 'default').split(' / ')[0];
  renderDiscoveryProviders();
}

async function submitInfraDiscovery(e) {
  e.preventDefault();
  const providerKey = document.getElementById('disc-provider').value || state.selectedDiscProvider || 'aws';
  const p = state.discoveryProfiles.find(x => x.key === providerKey);
  const payload = {
    provider_key: providerKey,
    endpoint_url: document.getElementById('disc-endpoint').value.trim(),
    region_or_scope: document.getElementById('disc-region').value.trim() || 'default',
    environment: document.getElementById('disc-env').value,
    component_scope: document.getElementById('disc-scope').value,
    auth_method: p?.default_auth || 'IAM Role / OIDC',
  };
  showToast(`Conectando em ${p?.name || providerKey} e executando descoberta...`, 'info');
  const res = await apiFetch('/discovery/run', { method: 'POST', body: JSON.stringify(payload) });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    return showToast(err.detail || 'Erro na descoberta inicial.', 'error');
  }
  const d = await res.json();
  document.getElementById('disc-result-panel').classList.remove('hidden');
  renderKpiActionStrip('disc-kpi-row', [
    { label: 'Componentes Descobertos', value: d.discovered_count, color: 'cyan', sub: `${d.provider_name}` },
    { label: 'Ativos CTEM Criados', value: d.ctem_assets_created, color: 'amber', sub: `Estágio: Discovery` },
    { label: 'Identidades CIEM', value: d.identities_created, color: 'emerald', sub: 'Identity Fabric' },
    { label: 'Ativos PQC / OCSF', value: d.ocsf_events_ingested, formatLocale: true, color: 'purple', sub: `+${d.pqc_assets_created} ativos PQC` },
  ]);
  document.getElementById('disc-items-tbody').innerHTML = (d.items || []).map(it => `
    <tr class="hover:bg-gray-900/50">
      <td class="p-2 font-mono text-amber-400 font-bold">${escapeHtml(it.asset_code)}</td>
      <td class="p-2 font-semibold text-white">${escapeHtml(it.component)} — ${escapeHtml(it.label)}</td>
      <td class="p-2 text-gray-300">${escapeHtml(it.asset_type)}</td>
      <td class="p-2 font-bold ${it.risk_score >= 75 ? 'text-red-400' : 'text-amber-300'}">${escapeHtml(it.risk_score)}</td>
      <td class="p-2 text-gray-300">${escapeHtml(it.finding)}</td>
    </tr>
  `).join('');
  showToast(`Descoberta concluída: ${d.discovered_count} componentes em ${d.provider_name} conectados à malha CSMA!`, 'success');
  await loadConnectors();
}

function renderFilteredConnectors() {
  const q = (document.getElementById('conn-filter-search')?.value || '').toLowerCase();
  const pillar = document.getElementById('conn-filter-pillar')?.value || '';
  const type = document.getElementById('conn-filter-type')?.value || '';

  const filtered = state.connectors.filter(c => {
    const matchQ = !q || c.name.toLowerCase().includes(q) || (c.category || '').toLowerCase().includes(q) || c.connector_key.toLowerCase().includes(q);
    const matchP = !pillar || (c.pillar || '').includes(pillar);
    const matchT = !type || (c.tool_type || '').includes(type);
    return matchQ && matchP && matchT;
  });

  document.getElementById('connectors-grid').innerHTML = filtered.map(c => `
    <div class="glass-card rounded-2xl p-4 flex flex-col justify-between space-y-3 border border-gray-800 hover:border-amber-500/40 transition">
      <div class="flex justify-between items-start gap-2">
        <div>
          <div class="text-sm font-bold text-white">${escapeHtml(c.name)}</div>
          <div class="text-[10px] text-amber-400 font-semibold">${escapeHtml(c.pillar)} • ${escapeHtml(c.tool_type)}</div>
        </div>
        <span class="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/20 text-emerald-400">${escapeHtml(c.status)}</span>
      </div>
      <div class="text-[11px] text-gray-400 space-y-1 bg-gray-950/70 p-2.5 rounded-lg border border-gray-800">
        <div class="truncate">URL: <span class="font-mono text-gray-300 text-[10px]">${escapeHtml(c.endpoint_url)}</span></div>
        <div>Protocolo: <span class="text-amber-300">${escapeHtml(c.protocol)}</span></div>
        <div class="flex justify-between">
          <span>Latência: <b class="text-emerald-400">${escapeHtml(c.latency_ms)}ms</b></span>
          <span>Eventos: <b class="text-white">${Number(c.records_synced_count || 0).toLocaleString()}</b></span>
        </div>
      </div>
      <div class="grid grid-cols-3 gap-1.5 text-[11px]">
        <button onclick="testConnectorLive('${escapeHtml(c.connector_key)}')" class="py-1.5 bg-gray-800 hover:bg-gray-700 text-amber-400 rounded-lg font-semibold">Ping</button>
        <button onclick="syncConnectorLive('${escapeHtml(c.connector_key)}')" class="py-1.5 bg-amber-500 hover:bg-amber-400 text-black rounded-lg font-bold">Sync</button>
        <button onclick="deleteConnector(${c.id})" class="py-1.5 bg-gray-800 hover:bg-red-700 text-gray-300 rounded-lg font-semibold">Remover</button>
      </div>
    </div>
  `).join('');
  lucide.createIcons();
}

/* ---------- Guided 3-Step Connector Onboarding Wizard ---------- */
state.connectorWizardStep = 1;
state.connectorTemplates = [];
state.selectedConnectorTpl = null;
state.ocsfTargetFields = ['time', 'severity_id', 'actor.user.name', 'src_endpoint.ip', 'resources.name', 'class_name'];
state.connectorFieldMapping = {
  'time': 'timestamp',
  'severity_id': 'severity',
  'actor.user.name': 'user',
  'src_endpoint.ip': 'source_ip',
  'resources.name': 'asset',
  'class_name': 'event_type',
};

async function initConnectorWizard() {
  setConnectorWizardStep(1);
  if (!state.connectorTemplates.length) {
    const res = await apiFetch('/connectors/templates');
    if (res.ok) {
      const d = await res.json();
      state.connectorTemplates = d.templates || [];
      if (d.ocsf_fields?.length) state.ocsfTargetFields = d.ocsf_fields;
    }
  }
  renderConnectorTemplates();
  renderConnectorMappingFields();
  updateConnectorMappingPreview();
  const statusEl = document.getElementById('cw-url-status');
  if (statusEl) statusEl.classList.add('hidden');
}

function setConnectorWizardStep(step) {
  state.connectorWizardStep = step;
  [1, 2, 3].forEach(n => {
    const pane = document.getElementById(`cw-step-${n}`);
    const pill = document.getElementById(`cw-pill-${n}`);
    if (pane) pane.classList.toggle('hidden', n !== step);
    if (pill) {
      pill.classList.remove('is-active', 'is-done');
      if (n === step) pill.classList.add('is-active');
      else if (n < step) pill.classList.add('is-done');
    }
  });
  document.getElementById('cw-btn-prev')?.classList.toggle('hidden', step === 1);
  document.getElementById('cw-btn-next')?.classList.toggle('hidden', step === 3);
  document.getElementById('cw-btn-submit')?.classList.toggle('hidden', step !== 3);
  if (step === 3) {
    renderConnectorMappingFields();
    updateConnectorMappingPreview();
  }
}

function renderConnectorTemplates() {
  const grid = document.getElementById('cw-templates-grid');
  if (!grid) return;
  const q = (document.getElementById('cw-tpl-search')?.value || '').toLowerCase().trim();
  const list = state.connectorTemplates.filter(tpl =>
    !q || tpl.name.toLowerCase().includes(q) || tpl.category.toLowerCase().includes(q) || tpl.pillar.toLowerCase().includes(q)
  );
  grid.innerHTML = list.map(tpl => `
    <button type="button" onclick="selectConnectorTemplate('${escapeJsAttr(tpl.key)}')"
      class="conn-tpl-card ${state.selectedConnectorTpl === tpl.key ? 'is-selected' : ''}">
      <div class="font-bold text-white text-xs">${escapeHtml(tpl.name)}</div>
      <div class="text-[10px] text-amber-400 mt-0.5">${escapeHtml(tpl.category)}</div>
      <div class="text-[9.5px] text-gray-400 mt-1">${escapeHtml(tpl.pillar)} • ${escapeHtml(tpl.protocol)}</div>
    </button>
  `).join('');
}

function selectConnectorTemplate(key) {
  const tpl = state.connectorTemplates.find(x => x.key === key);
  if (!tpl) return;
  state.selectedConnectorTpl = key;
  document.getElementById('conn-name').value = tpl.name;
  document.getElementById('conn-category').value = tpl.category;
  document.getElementById('conn-pillar').value = tpl.pillar;
  document.getElementById('conn-tool-type').value = tpl.tool_type;
  document.getElementById('conn-url').value = tpl.endpoint_url;
  document.getElementById('conn-protocol').value = tpl.protocol;
  document.getElementById('conn-auth').value = tpl.auth_type;
  state.connectorFieldMapping = { ...(tpl.mapping || {}) };
  renderConnectorTemplates();
  renderConnectorMappingFields();
  updateConnectorMappingPreview();
  setConnectorWizardStep(2);
  showToast(`Template ${tpl.name} aplicado! Ajuste a URL ou avance para o mapeamento.`, 'info');
}

function validateConnectorEndpointPreview() {
  const raw = (document.getElementById('conn-url')?.value || '').trim();
  const el = document.getElementById('cw-url-status');
  if (!el) return;
  el.classList.remove('hidden');
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('protocol');
    const isHttps = u.protocol === 'https:';
    el.className = `mt-1 text-[11px] ${isHttps ? 'text-emerald-400' : 'text-amber-300'}`;
    el.textContent = isHttps
      ? `✅ URL HTTPS válida (${u.host}) — pronta para handshake TLS.`
      : `⚠️ URL HTTP válida (${u.host}) — recomendamos HTTPS em produção.`;
  } catch {
    el.className = 'mt-1 text-[11px] text-red-400';
    el.textContent = '❌ URL inválida. Informe um endereço completo com https:// ou http://.';
  }
}

function renderConnectorMappingFields() {
  const box = document.getElementById('cw-mapping-fields');
  if (!box) return;
  box.innerHTML = state.ocsfTargetFields.map(field => {
    const val = state.connectorFieldMapping[field] || '';
    return `
      <div class="flex items-center gap-2">
        <span class="w-36 font-mono text-[10px] text-cyan-300 truncate" title="${escapeHtml(field)}">${escapeHtml(field)}</span>
        <span class="text-gray-500">←</span>
        <input type="text" value="${escapeHtml(val)}"
          oninput="state.connectorFieldMapping['${escapeJsAttr(field)}'] = this.value.trim(); updateConnectorMappingPreview();"
          placeholder="campo_origem"
          class="flex-1 bg-gray-950 border border-gray-700 rounded-lg px-2 py-1 text-[11px] text-white font-mono" />
      </div>
    `;
  }).join('');
}

function updateConnectorMappingPreview() {
  const pre = document.getElementById('cw-mapping-preview');
  if (!pre) return;
  const name = document.getElementById('conn-name')?.value.trim() || 'Custom Connector';
  const m = state.connectorFieldMapping;
  const sample = {
    schema: 'OCSF v1.2',
    raw_source_tool: name,
    category_name: document.getElementById('conn-pillar')?.value || 'Defensive Security',
    class_name: `<from ${m['class_name'] || 'event_type'}>`,
    severity_id: `<from ${m['severity_id'] || 'severity'}>`,
    time: `<from ${m['time'] || 'timestamp'}>`,
    actor: { user: { name: `<from ${m['actor.user.name'] || 'user'}>` } },
    src_endpoint: { ip: `<from ${m['src_endpoint.ip'] || 'source_ip'}>` },
    resources: [{ name: `<from ${m['resources.name'] || 'asset'}>` }],
  };
  pre.textContent = JSON.stringify(sample, null, 2);
}

async function submitNewConnector(e) {
  e.preventDefault();
  const name = document.getElementById('conn-name').value.trim();
  if (!name) {
    setConnectorWizardStep(2);
    return showToast('Informe o nome da integração.', 'error');
  }
  const suffix = Math.random().toString(36).slice(2, 5);
  const baseKey = name.toLowerCase().replace(/[^a-z0-9]/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '') || 'connector';
  const exists = state.connectors.some(c => c.connector_key === baseKey);
  const payload = {
    connector_key: exists ? `${baseKey}_${suffix}` : baseKey,
    name,
    pillar: document.getElementById('conn-pillar').value,
    category: document.getElementById('conn-category')?.value.trim() || document.getElementById('conn-pillar').value,
    tool_type: document.getElementById('conn-tool-type').value,
    endpoint_url: document.getElementById('conn-url').value.trim(),
    protocol: document.getElementById('conn-protocol').value,
    auth_type: document.getElementById('conn-auth').value,
    sync_frequency_minutes: Number(document.getElementById('conn-sync-freq')?.value || 15),
    api_key: document.getElementById('conn-secret').value || null,
    field_mapping: { ...state.connectorFieldMapping },
  };
  const res = await apiFetch('/connectors/', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-add-connector');
    document.getElementById('add-connector-form').reset();
    state.selectedConnectorTpl = null;
    showToast(`Conector [${name}] integrado com mapeamento OCSF v1.2!`, 'success');
    await loadConnectors();
    if (state.activeTab === 'mesh') await refreshMeshTopology();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao adicionar conector', 'error');
  }
}

/* ---------- Per-Tab Role Action KPI Strips (Live Data + Direct Agent Triggers) ---------- */
async function triggerAgentFromStrip(agentCode) {
  showToast(`Acionando agente ${agentCode}...`, 'info');
  const res = await apiFetch(`/agents/${encodeURIComponent(agentCode)}/run`, { method: 'POST' });
  if (res.ok) {
    const d = await res.json();
    showToast(d.summary, d.outcome === 'attention' ? 'info' : 'success');
    loadTabActionKpis(state.activeTab);
    if (state.activeTab === 'blue') loadDefensiveTab();
    if (state.activeTab === 'red') loadOffensiveTab();
    if (state.activeTab === 'grc') loadGRCTab();
    if (state.activeTab === 'csma') loadCSMATab();
    if (state.activeTab === 'arch') loadArchitectureTab();
    if (state.activeTab === 'sase') loadSaseAndDevSecOpsTab();
    if (state.activeTab === 'itsm') loadItsmAndDispatchTab();
    if (state.activeTab === 'iam') loadIamTab();
  } else {
    const err = await res.json().catch(() => ({}));
    showToast(err.detail || 'Falha ao acionar agente.', 'error');
  }
}

async function loadTabActionKpis(tabId) {
  try {
    if (tabId === 'csma') {
      const [idnR, itdrR, polR] = await Promise.all([apiFetch('/csma/identity-fabric'), apiFetch('/pillars/itdr'), apiFetch('/csma/policy-as-code')]);
      const idns = idnR.ok ? await idnR.json() : [];
      const itdr = itdrR.ok ? await itdrR.json() : [];
      const pols = polR.ok ? await polR.json() : [];
      const excessive = idns.filter(n => n.excessive_privilege_flag).length;
      const openItdr = itdr.filter(e => e.response_status === 'Detected').length;
      const drift = pols.filter(p => p.drift_detected).length;
      renderKpiActionStrip('kpi-strip-csma', [
        { label: 'Identidades CIEM', value: idns.length, color: 'emerald', sub: `${excessive} privilégio excessivo`, alert: excessive > 0 ? 'warning' : null, actionLabel: 'Acionar Agente ITDR', onClick: "triggerAgentFromStrip('AGT-ITDR-01')" },
        { label: 'ITDR Pendentes', value: openItdr, color: openItdr > 0 ? 'red' : 'emerald', sub: 'Aguardando contenção', alert: openItdr > 0 ? 'danger' : null, actionLabel: 'Acionar Agente ITDR', onClick: "triggerAgentFromStrip('AGT-ITDR-01')" },
        { label: 'Políticas OPA/Rego', value: pols.length, color: 'purple', sub: `${pols.filter(p => p.enforcement_mode === 'Enforced').length} enforced`, actionLabel: 'Exportar CSV', onClick: "exportReport('csma_policies','csv')" },
        { label: 'Drift Detectado', value: drift, color: drift > 0 ? 'amber' : 'emerald', sub: 'Consistência de política', alert: drift > 0 ? 'warning' : null, actionLabel: 'Acionar Agente SASE', onClick: "triggerAgentFromStrip('AGT-SASE-01')" },
      ]);
    } else if (tabId === 'grc') {
      const [cR, rR] = await Promise.all([apiFetch('/grc/controls'), apiFetch('/grc/risks')]);
      const ctrls = cR.ok ? await cR.json() : [];
      const risks = rR.ok ? await rR.json() : [];
      const below = ctrls.filter(c => c.compliance_score < 85).length;
      const avg = ctrls.length ? ctrls.reduce((a, c) => a + Number(c.compliance_score || 0), 0) / ctrls.length : 0;
      const crit = risks.filter(r => r.risk_tier === 'Critical' && r.status !== 'Closed').length;
      renderKpiActionStrip('kpi-strip-grc', [
        { label: 'Score Médio GRC', value: avg, decimals: 1, suffix: '%', color: avg >= 85 ? 'emerald' : 'amber', sub: `${ctrls.length} controles mapeados`, actionLabel: 'HTML / PDF', onClick: "exportReport('grc_controls','html')" },
        { label: 'Controles < 85%', value: below, color: below > 0 ? 'amber' : 'emerald', sub: 'Desvios de compliance', alert: below > 0 ? 'warning' : null, actionLabel: 'Acionar Agente GRC', onClick: "triggerAgentFromStrip('AGT-GRC-01')" },
        { label: 'Riscos Críticos', value: crit, color: crit > 0 ? 'red' : 'emerald', sub: 'Residual >= 16/25', alert: crit > 0 ? 'danger' : null, actionLabel: 'Gerar Tickets Automáticos', onClick: 'autoGenerateItsmTickets()' },
        { label: 'Risk Register', value: risks.length, color: 'blue', sub: `${risks.filter(r => r.status !== 'Closed').length} em aberto`, actionLabel: '+ Novo Risco', onClick: "openModal('modal-add-risk')" },
      ]);
    } else if (tabId === 'blue') {
      const [incR, devR, iocR, rulR] = await Promise.all([apiFetch('/defensive/incidents'), apiFetch('/defensive/devices'), apiFetch('/defensive/threat-intel'), apiFetch('/defensive/detection-rules')]);
      const incs = incR.ok ? await incR.json() : [];
      const devs = devR.ok ? await devR.json() : [];
      const iocs = iocR.ok ? await iocR.json() : [];
      const rules = rulR.ok ? await rulR.json() : [];
      const triage = incs.filter(i => i.status === 'Triage').length;
      const badDev = devs.filter(d => !d.is_compliant && d.conditional_access_status !== 'Blocked').length;
      const unblocked = iocs.filter(i => !i.is_blocked).length;
      renderKpiActionStrip('kpi-strip-blue', [
        { label: 'Incidentes em Triagem', value: triage, color: triage > 0 ? 'red' : 'emerald', sub: `${incs.length} incidentes totais`, alert: triage > 0 ? 'danger' : null, actionLabel: 'Acionar Agente Blue', onClick: "triggerAgentFromStrip('AGT-BLUE-01')" },
        { label: 'Endpoints em Risco', value: badDev, color: badDev > 0 ? 'amber' : 'emerald', sub: 'Acesso ativo não conforme', alert: badDev > 0 ? 'warning' : null, actionLabel: 'Acionar Agente SASE', onClick: "triggerAgentFromStrip('AGT-SASE-01')" },
        { label: 'IoCs Não Bloqueados', value: unblocked, color: unblocked > 0 ? 'amber' : 'emerald', sub: `${iocs.length} indicadores`, alert: unblocked > 0 ? 'warning' : null, actionLabel: 'Acionar Agente Blue', onClick: "triggerAgentFromStrip('AGT-BLUE-01')" },
        { label: 'Regras Sigma/XDR', value: rules.length, color: 'blue', sub: 'Mapeadas ao MITRE', actionLabel: 'Exportar CSV', onClick: "exportReport('detection_rules','csv')" },
      ]);
    } else if (tabId === 'red') {
      const [vR, fR, cR, tR] = await Promise.all([apiFetch('/offensive/exposure-vulnerabilities'), apiFetch('/offensive/pentest-findings'), apiFetch('/pillars/ctem-assets'), apiFetch('/offensive/threat-models')]);
      const vulns = vR.ok ? await vR.json() : [];
      const finds = fR.ok ? await fR.json() : [];
      const ctem = cR.ok ? await cR.json() : [];
      const tms = tR.ok ? await tR.json() : [];
      const kevOpen = vulns.filter(v => v.is_in_cisa_kev && v.fix_verification_status !== 'Fix Verified').length;
      const retest = finds.filter(f => f.retesting_status === 'Pending Retest').length;
      renderKpiActionStrip('kpi-strip-red', [
        { label: 'CISA KEV Abertas', value: kevOpen, color: kevOpen > 0 ? 'red' : 'emerald', sub: 'Exploração ativa', alert: kevOpen > 0 ? 'danger' : null, actionLabel: 'Acionar Agente Red', onClick: "triggerAgentFromStrip('AGT-RED-01')" },
        { label: 'Pentest Reteste', value: retest, color: retest > 0 ? 'amber' : 'emerald', sub: `${finds.length} achados`, alert: retest > 0 ? 'warning' : null, actionLabel: 'Gerar Tickets Automáticos', onClick: 'autoGenerateItsmTickets()' },
        { label: 'Ativos CTEM', value: ctem.length, color: 'purple', sub: `${ctem.filter(a => a.risk_score >= 70).length} alto risco`, actionLabel: 'Acionar Agente Red', onClick: "triggerAgentFromStrip('AGT-RED-01')" },
        { label: 'Modelos STRIDE', value: tms.length, color: 'cyan', sub: 'Ameaças arquiteturais', actionLabel: '+ STRIDE', onClick: "openModal('modal-add-threat-model')" },
      ]);
    } else if (tabId === 'arch') {
      const [ztR, aiR, pqR] = await Promise.all([apiFetch('/architecture/zero-trust-policies'), apiFetch('/architecture/ai-agent-controls'), apiFetch('/architecture/pqc-migration-assets')]);
      const zt = ztR.ok ? await ztR.json() : [];
      const ai = aiR.ok ? await aiR.json() : [];
      const pqc = pqR.ok ? await pqR.json() : [];
      const ztPending = zt.filter(p => p.enforcement_status !== 'Enforced').length;
      const weakAi = ai.filter(a => !a.guardrails_enforced || !a.prompt_injection_shield).length;
      const blocked = ai.reduce((acc, a) => acc + (a.total_blocked_prompts || 0), 0);
      const disc = pqc.filter(p => p.migration_stage === 'Discovery').length;
      renderKpiActionStrip('kpi-strip-arch', [
        { label: 'ZT Não Enforced', value: ztPending, color: ztPending > 0 ? 'amber' : 'emerald', sub: `${zt.length} políticas`, alert: ztPending > 0 ? 'warning' : null, actionLabel: 'Acionar Agente SASE', onClick: "triggerAgentFromStrip('AGT-SASE-01')" },
        { label: 'Guardrails IA Alerta', value: weakAi, color: weakAi > 0 ? 'red' : 'emerald', sub: `${ai.length} agentes LLM`, alert: weakAi > 0 ? 'danger' : null, actionLabel: 'Acionar Agente IA/PQC', onClick: "triggerAgentFromStrip('AGT-ARCH-01')" },
        { label: 'Prompts Bloqueados', value: blocked, formatLocale: true, color: 'cyan', sub: 'Escudo Anti-Injection', actionLabel: 'Exportar CSV', onClick: "exportReport('ai_agents','csv')" },
        { label: 'PQC em Discovery', value: disc, color: disc > 0 ? 'purple' : 'emerald', sub: 'NIST FIPS 203/204', alert: disc > 0 ? 'warning' : null, actionLabel: 'Acionar Agente IA/PQC', onClick: "triggerAgentFromStrip('AGT-ARCH-01')" },
      ]);
    } else if (tabId === 'sase') {
      const [sR, dR] = await Promise.all([apiFetch('/pillars/sase'), apiFetch('/pillars/devsecops')]);
      const sase = sR.ok ? await sR.json() : [];
      const dso = dR.ok ? await dR.json() : [];
      const shadow = sase.reduce((a, p) => a + (p.shadow_it_apps_detected || 0), 0);
      const highLat = sase.filter(p => p.avg_latency_ms > 40).length;
      const blocked = dso.filter(r => r.gate_status === 'Blocked').length;
      renderKpiActionStrip('kpi-strip-sase', [
        { label: 'Apps Shadow IT', value: shadow, color: shadow > 0 ? 'amber' : 'emerald', sub: 'Detectados via CASB', alert: shadow >= 5 ? 'warning' : null, actionLabel: 'Acionar Agente SASE', onClick: "triggerAgentFromStrip('AGT-SASE-01')" },
        { label: 'PoPs Latência > 40ms', value: highLat, color: highLat > 0 ? 'red' : 'emerald', sub: `${sase.length} políticas SASE`, alert: highLat > 0 ? 'danger' : null, actionLabel: 'Gerar Tickets Automáticos', onClick: 'autoGenerateItsmTickets()' },
        { label: 'Gates CI/CD Bloqueados', value: blocked, color: blocked > 0 ? 'red' : 'emerald', sub: `${dso.length} pipelines`, alert: blocked > 0 ? 'danger' : null, actionLabel: 'Acionar Agente DSO', onClick: "triggerAgentFromStrip('AGT-DSO-01')" },
        { label: 'Remediação de Código', value: blocked, color: 'cyan', sub: 'Patch unified-diff', actionLabel: 'Abrir Auto-Fix', onClick: "switchTab('agents')" },
      ]);
    } else if (tabId === 'itsm') {
      const [tR, iR, hR] = await Promise.all([apiFetch('/itsm/tickets'), apiFetch('/itsm/integrations'), apiFetch('/dispatch/history')]);
      const tkts = tR.ok ? await tR.json() : [];
      const ints = iR.ok ? await iR.json() : [];
      const hist = hR.ok ? await hR.json() : [];
      const openT = tkts.filter(t => !['Resolved', 'Closed'].includes(t.status)).length;
      const critT = tkts.filter(t => t.priority === 'Critical' && !['Resolved', 'Closed'].includes(t.status)).length;
      renderKpiActionStrip('kpi-strip-itsm', [
        { label: 'Tickets Abertos', value: openT, color: openT > 0 ? 'amber' : 'emerald', sub: `${tkts.length} sincronizados`, alert: openT > 0 ? 'warning' : null, actionLabel: 'Acionar Triagem N1', onClick: "triggerAgentFromStrip('AGT-ITSM-SD-01')" },
        { label: 'Críticos em Aberto', value: critT, color: critT > 0 ? 'red' : 'emerald', sub: 'SLA <= 4h', alert: critT > 0 ? 'danger' : null, actionLabel: 'Acionar SLA Guardian', onClick: "triggerAgentFromStrip('AGT-ITSM-SLA-06')" },
        { label: 'Provedores ITSM', value: ints.length, color: 'pink', sub: 'ServiceNow / Jira / GLPI', actionLabel: 'Gerar Tickets Automáticos', onClick: 'autoGenerateItsmTickets()' },
        { label: 'Disparos a Pares', value: hist.length, color: 'cyan', sub: 'Email / Teams / Slack', actionLabel: 'CSV Disparos', onClick: "exportReport('dispatch_history','csv')" },
      ]);
    } else if (tabId === 'iam') {
      const [uR, sR] = await Promise.all([apiFetch('/admin/users'), apiFetch('/admin/sod-matrix')]);
      const users = uR.ok ? await uR.json() : [];
      const sod = sR.ok ? await sR.json() : {};
      const noMfa = users.filter(u => u.is_active && !u.mfa_enabled).length;
      const conflicts = sod.total_role_conflicts || 0;
      renderKpiActionStrip('kpi-strip-iam', [
        { label: 'Usuários Ativos', value: users.filter(u => u.is_active).length, color: 'indigo', sub: `${users.length} totais`, actionLabel: 'Exportar CSV', onClick: "exportReport('iam_users','csv')" },
        { label: 'Ativos sem MFA', value: noMfa, color: noMfa > 0 ? 'amber' : 'emerald', sub: 'Conformidade Passkey', alert: noMfa > 0 ? 'warning' : null, actionLabel: 'Acionar Agente IAM', onClick: "triggerAgentFromStrip('AGT-ITSM-IAM-02')" },
        { label: 'Conflitos SoD', value: conflicts, color: conflicts > 0 ? 'red' : 'emerald', sub: 'Segregação de Funções', alert: conflicts > 0 ? 'danger' : null, actionLabel: 'HTML/PDF SoD', onClick: "exportReport('sod_matrix','html')" },
        { label: 'Verificação Contínua', value: 8, color: 'cyan', sub: 'Papéis RBAC', actionLabel: 'Acionar Agente GRC', onClick: "triggerAgentFromStrip('AGT-RES-01')" },
      ]);
    } else if (tabId === 'audit') {
      const [lR, vR] = await Promise.all([apiFetch('/audit/stats'), apiFetch('/audit/verify-integrity')]);
      const st = lR.ok ? await lR.json() : {};
      const ver = vR.ok ? await vR.json() : { valid: true };
      renderKpiActionStrip('kpi-strip-audit', [
        { label: 'Eventos Auditados', value: st.total_events || 0, formatLocale: true, color: 'cyan', sub: 'Trilha SHA-256 imutável', actionLabel: 'Exportar CSV', onClick: "exportAuditCsv('csv')" },
        { label: 'Tipos de Recurso', value: Object.keys(st.by_resource_type || {}).length, color: 'blue', sub: 'Cobertura transversal', actionLabel: 'JSON', onClick: "exportAuditCsv('json')" },
        { label: 'Integridade da Cadeia', value: ver.valid ? 100 : 0, suffix: '%', color: ver.valid ? 'emerald' : 'red', sub: ver.valid ? 'Anti-adulteração OK' : 'Falha detectada!', alert: ver.valid ? null : 'danger', actionLabel: 'Verificar SHA-256', onClick: 'verifyAuditIntegrity()' },
        { label: 'Auditoria Autônoma', value: 1, color: 'amber', sub: 'Agente independente SoD', actionLabel: 'Acionar Agente GRC', onClick: "triggerAgentFromStrip('AGT-RES-01')" },
      ]);
    }
  } catch (err) {
    console.warn('KPI strip load skipped:', tabId, err);
  }
}

async function testConnectorLive(key) {
  const res = await apiFetch(`/connectors/${encodeURIComponent(key)}/test-connection`, { method: 'POST' });
  if (res.ok) {
    const d = await res.json();
    const msg = d.reachable
      ? `[TCP OK] ${d.name}: ${d.latency_ms}ms | ${d.tls_version}`
      : `[${d.probe_mode || 'check'}] ${d.message || d.tls_version}`;
    showToast(msg, d.reachable ? 'success' : 'info');
    loadConnectors();
  } else {
    await showApiError(res, `Erro ao testar conector ${key}`);
  }
}

async function syncConnectorLive(key) {
  const res = await apiFetch(`/connectors/${encodeURIComponent(key)}/sync`, { method: 'POST' });
  if (res.ok) {
    const d = await res.json();
    showToast(d.message, 'success');
    loadConnectors();
  } else {
    await showApiError(res, `Erro ao sincronizar conector ${key}`);
  }
}

async function deleteConnector(id) {
  const res = await apiFetch(`/connectors/${id}`, { method: 'DELETE' });
  if (res.ok) { showToast('Conector removido.', 'info'); loadConnectors(); }
  else { await showApiError(res, 'Erro ao remover conector'); }
}

async function triggerGlobalSync() {
  showToast('Sincronizando toda a malha CSMA...', 'info');
  const res = await apiFetch('/connectors/sync-all', { method: 'POST' });
  if (res.ok) {
    const d = await res.json();
    showToast(d.message, 'success');
    if (state.activeTab === 'cockpit') loadDashboardSummary();
    if (state.activeTab === 'orgs') loadOrgsTab();
    if (state.activeTab === 'spatial') loadSpatialTab();
    if (state.activeTab === 'connectors') loadConnectors();
  } else {
    await showApiError(res, 'Erro na sincronização global');
  }
}

/* ---------- Tab: ITSM & Stakeholder Dispatch ---------- */
async function loadItsmAndDispatchTab() {
  const [intRes, tktRes, chRes, tplRes, histRes] = await Promise.all([
    apiFetch('/itsm/integrations'),
    apiFetch('/itsm/tickets'),
    apiFetch('/dispatch/channels'),
    apiFetch('/dispatch/templates'),
    apiFetch('/dispatch/history'),
  ]);
  if (intRes.ok) {
    const ints = await intRes.json();
    document.getElementById('itsm-integrations-grid').innerHTML = ints.map(i => `
      <div class="glass-card rounded-2xl p-4 border border-gray-800 space-y-2 text-xs">
        <div class="flex justify-between items-center">
          <span class="px-2 py-0.5 rounded bg-pink-500/20 text-pink-300 font-bold text-[10px]">${escapeHtml(i.provider)}</span>
          <span class="text-emerald-400 font-bold text-[10px]">${escapeHtml(i.status)}</span>
        </div>
        <div class="font-bold text-white">${escapeHtml(i.name)}</div>
        <div class="text-[10px] text-gray-400 font-mono truncate">${escapeHtml(i.instance_url)} (${escapeHtml(i.project_or_queue)})</div>
        <div class="flex justify-between items-center pt-1 border-t border-gray-800">
          <span class="text-gray-300">${escapeHtml(i.tickets_synced_count)} tickets</span>
          <button onclick="testItsmIntegration('${escapeHtml(i.integration_key)}')" class="px-2 py-1 bg-gray-800 hover:bg-gray-700 text-amber-400 rounded text-[10px] font-bold">Testar Sync</button>
        </div>
      </div>
    `).join('');
    const sel = document.getElementById('tkt-integ');
    if (sel) sel.innerHTML = ints.map(i => `<option value="${escapeHtml(i.integration_key)}">${escapeHtml(i.provider)} — ${escapeHtml(i.project_or_queue)}</option>`).join('');
  }
  if (tktRes.ok) {
    const tkts = await tktRes.json();
    document.getElementById('itsm-tickets-tbody').innerHTML = tkts.map(tk => `
      <tr class="hover:bg-gray-900/50">
        <td class="p-2.5"><div class="font-mono font-bold text-pink-300">${escapeHtml(tk.ticket_key)}</div><div class="text-[10px] text-gray-400">${escapeHtml(tk.external_id || '')}</div></td>
        <td class="p-2.5 text-gray-300">${escapeHtml(tk.provider)}</td>
        <td class="p-2.5"><div class="font-semibold text-white">${escapeHtml(tk.title)}</div><div class="text-[10px] text-gray-400">${escapeHtml(tk.assigned_team)} • SLA ${escapeHtml(tk.sla_target)}</div></td>
        <td class="p-2.5"><span class="px-1.5 py-0.5 rounded text-[10px] font-bold ${severityBadge(tk.priority)}">${escapeHtml(tk.priority)}</span></td>
        <td class="p-2.5">
          <select onchange="updateItsmTicketStatus('${escapeHtml(tk.ticket_key)}', this.value)" class="bg-gray-950 border border-gray-700 rounded px-1.5 py-1 text-[10px] text-white">
            ${['Open', 'In Progress', 'Pending Peer', 'Resolved', 'Closed'].map(st => `<option ${tk.status === st ? 'selected' : ''}>${st}</option>`).join('')}
          </select>
        </td>
        <td class="p-2.5 text-[10px] font-mono text-gray-400 whitespace-nowrap">${escapeHtml(formatDateTimeTz(tk.synced_at))}</td>
        <td class="p-2.5 text-right whitespace-nowrap">
          <button onclick="suggestTicketResolution('${escapeJsAttr(tk.ticket_key)}')" class="px-2 py-1 bg-amber-500/15 hover:bg-amber-500/30 border border-amber-500/40 text-amber-300 rounded text-[10px] font-bold">💡 Sugerir Resolução</button>
        </td>
      </tr>
    `).join('');
  }
  if (chRes.ok) {
    const chs = await chRes.json();
    document.getElementById('dispatch-channels-list').innerHTML = chs.map(c =>
      `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-gray-800 border border-gray-700 text-gray-200">${escapeHtml(c.channel_type)}: ${escapeHtml(c.target_audience)} (${c.total_dispatched}) <button onclick="deleteDispatchChannel('${escapeJsAttr(c.channel_key)}')" class="text-gray-400 hover:text-red-400 ml-0.5" title="Remover canal">✕</button></span>`
    ).join('');
  }
  if (tplRes.ok) {
    const data = await tplRes.json();
    state.dispatchTemplates = data.templates || [];
    const sel = document.getElementById('dsp-template');
    if (sel && sel.options.length <= 1) {
      state.dispatchTemplates.forEach(tp => {
        const opt = document.createElement('option');
        opt.value = tp.key;
        opt.textContent = `${tp.key} (${tp.audience})`;
        sel.appendChild(opt);
      });
    }
  }
  if (histRes.ok) {
    const hist = await histRes.json();
    document.getElementById('dispatch-history-list').innerHTML = hist.map(m => `
      <div class="p-2.5 rounded-lg bg-gray-950 border border-gray-800 space-y-0.5">
        <div class="flex justify-between items-center">
          <span class="font-mono font-bold text-amber-400">${escapeHtml(m.dispatch_code)}</span>
          <span class="text-[10px] text-gray-400">${escapeHtml(formatDateTimeTz(m.sent_at))}</span>
        </div>
        <div class="font-semibold text-white">${escapeHtml(m.subject)}</div>
        <div class="text-[10px] text-gray-400">${escapeHtml(m.target_audience)} • ${escapeHtml(m.channels_sent)}</div>
      </div>
    `).join('');
  }
}

function applyDispatchTemplate(key) {
  const tp = state.dispatchTemplates.find(x => x.key === key);
  if (!tp) return;
  const lang = window.pantheraLocale.lang || 'pt-BR';
  document.getElementById('dsp-audience').value = tp.audience;
  document.getElementById('dsp-severity').value = tp.severity;
  document.getElementById('dsp-subject').value = tp.subject[lang] || tp.subject['pt-BR'];
  document.getElementById('dsp-body').value = tp.body[lang] || tp.body['pt-BR'];
}

async function submitStakeholderDispatch(e) {
  e.preventDefault();
  const payload = {
    template_key: document.getElementById('dsp-template').value,
    target_audience: document.getElementById('dsp-audience').value,
    severity: document.getElementById('dsp-severity').value,
    subject: document.getElementById('dsp-subject').value.trim(),
    body: document.getElementById('dsp-body').value.trim(),
    language: window.pantheraLocale.lang || 'pt-BR',
  };
  const res = await apiFetch('/dispatch/send', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    const d = await res.json();
    showToast(`Comunicado ${d.dispatch_code} disparado para ${d.target_audience}!`, 'success');
    loadItsmAndDispatchTab();
  } else {
    await showApiError(res, 'Erro ao disparar comunicado');
  }
}

async function testItsmIntegration(key) {
  const res = await apiFetch(`/itsm/integrations/${encodeURIComponent(key)}/test`, { method: 'POST' });
  if (res.ok) { const d = await res.json(); showToast(d.message, 'success'); }
  else { await showApiError(res, `Erro ao testar ITSM ${key}`); }
}

async function updateItsmTicketStatus(key, status) {
  const res = await apiFetch(`/itsm/tickets/${encodeURIComponent(key)}`, { method: 'PUT', body: JSON.stringify({ status }) });
  if (res.ok) { showToast(`Ticket ${key} → ${status}`, 'success'); loadItsmAndDispatchTab(); }
  else { await showApiError(res, `Erro ao atualizar ticket ${key}`); }
}

async function submitNewItsmIntegration(e) {
  e.preventDefault();
  const name = document.getElementById('itsm-name').value.trim();
  const payload = {
    integration_key: name.toLowerCase().replace(/[^a-z0-9]/g, '_'),
    provider: document.getElementById('itsm-provider').value,
    name,
    instance_url: document.getElementById('itsm-url').value.trim(),
    project_or_queue: document.getElementById('itsm-queue').value.trim(),
  };
  const res = await apiFetch('/itsm/integrations', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) { closeModal('modal-add-itsm'); showToast(`ITSM [${name}] conectado!`, 'success'); loadItsmAndDispatchTab(); }
  else { await showApiError(res, `Erro ao conectar ITSM ${name}`); }
}

async function submitNewTicket(e) {
  e.preventDefault();
  const payload = {
    integration_key: document.getElementById('tkt-integ').value,
    title: document.getElementById('tkt-title').value.trim(),
    priority: document.getElementById('tkt-priority').value,
    assigned_team: document.getElementById('tkt-team').value.trim(),
    description: document.getElementById('tkt-desc').value.trim(),
  };
  const res = await apiFetch('/itsm/tickets', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    const d = await res.json();
    closeModal('modal-add-ticket');
    showToast(`Ticket ${d.ticket_key} (${d.external_id}) aberto!`, 'success');
    loadItsmAndDispatchTab();
  } else {
    await showApiError(res, 'Erro ao abrir ticket ITSM');
  }
}

async function submitNewDispatchChannel(e) {
  e.preventDefault();
  const name = document.getElementById('dch-name').value.trim();
  const payload = {
    channel_key: name.toLowerCase().replace(/[^a-z0-9]/g, '_'),
    name,
    channel_type: document.getElementById('dch-type').value,
    target_audience: document.getElementById('dch-aud').value,
    endpoint_or_address: document.getElementById('dch-endpoint').value.trim(),
  };
  const res = await apiFetch('/dispatch/channels', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-add-dispatch-channel');
    showToast(`Canal [${name}] adicionado!`, 'success');
    loadItsmAndDispatchTab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao adicionar canal.', 'error');
  }
}

async function deleteDispatchChannel(key) {
  const res = await apiFetch(`/dispatch/channels/${encodeURIComponent(key)}`, { method: 'DELETE' });
  if (res.ok) { showToast(`Canal ${key} removido.`, 'info'); loadItsmAndDispatchTab(); }
}

async function autoGenerateItsmTickets() {
  showToast('Analisando incidentes, CVEs KEV, ITDR, DevSecOps, DR e SASE...', 'info');
  const res = await apiFetch('/itsm/auto-generate', { method: 'POST', body: JSON.stringify({}) });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    return showToast(err.detail || 'Erro na geração automática de tickets.', 'error');
  }
  const d = await res.json();
  showToast(d.message, d.created_count > 0 ? 'success' : 'info');
  loadItsmAndDispatchTab();
}

state.lastResolution = null;
async function suggestTicketResolution(ticketKey) {
  const res = await apiFetch(`/itsm/tickets/${encodeURIComponent(ticketKey)}/suggest-resolution`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    return showToast(err.detail || 'Não foi possível gerar sugestão.', 'error');
  }
  const r = await res.json();
  state.lastResolution = r;
  document.getElementById('res-ticket-key').textContent = `${r.ticket_key} • ${r.category} • ~${r.estimated_effort_minutes} min • Confiança ${r.confidence_pct}%`;
  document.getElementById('res-modal-body').innerHTML = `
    <div class="p-3.5 rounded-xl bg-gray-950 border border-amber-500/25 space-y-1">
      <div class="text-[10px] uppercase font-bold text-amber-400">Hipótese de Causa Raiz</div>
      <div class="text-gray-200">${escapeHtml(r.root_cause_hypothesis)}</div>
      <div class="text-[11px] text-cyan-300 pt-1">Equipe recomendada: <b>${escapeHtml(r.target_team)}</b></div>
    </div>
    <div class="space-y-2">
      <div class="text-[11px] uppercase font-bold text-emerald-400">Passos de Resolução Recomendados</div>
      <ol class="space-y-1.5 list-decimal list-inside text-gray-200 bg-gray-950/70 border border-gray-800 rounded-xl p-3.5">
        ${(r.steps || []).map(st => `<li>${escapeHtml(st)}</li>`).join('')}
      </ol>
    </div>
    <div class="space-y-1.5">
      <div class="flex items-center justify-between">
        <span class="text-[11px] uppercase font-bold text-blue-300">Runbook / Comando Sugerido</span>
        <button type="button" onclick="copyResolutionCli()" class="px-2 py-0.5 bg-gray-800 hover:bg-gray-700 text-white rounded text-[10px] font-semibold">Copiar</button>
      </div>
      <pre class="p-3 rounded-xl bg-black border border-gray-800 text-[11px] text-emerald-300 overflow-x-auto font-mono" data-no-i18n>${escapeHtml(r.cli_snippet || '')}</pre>
    </div>
    <div class="space-y-1.5">
      <div class="text-[11px] uppercase font-bold text-purple-300">Checklist de Validação</div>
      <ul class="space-y-1 text-gray-300 bg-gray-950/70 border border-gray-800 rounded-xl p-3">
        ${(r.validation_checks || []).map(vc => `<li>✓ ${escapeHtml(vc)}</li>`).join('')}
      </ul>
    </div>
    <div class="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-gray-800">
      <button type="button" onclick="closeModal('modal-ticket-resolution'); navigateToProducedItem('${escapeJsAttr(r.related_tab || 'itsm')}', '${escapeJsAttr(r.ticket_key)}', 'Ticket')" class="px-3 py-2 bg-gray-800 hover:bg-gray-700 border border-gray-700 text-cyan-300 rounded-lg font-semibold">Abrir Aba Relacionada →</button>
      <button type="button" onclick="applyTicketResolution('${escapeJsAttr(r.ticket_key)}')" class="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg font-bold">Marcar como Resolvido</button>
    </div>
  `;
  openModal('modal-ticket-resolution');
}

async function copyResolutionCli() {
  const txt = state.lastResolution?.cli_snippet || '';
  if (!txt) return;
  try {
    await navigator.clipboard.writeText(txt);
    showToast('Comando copiado!', 'success');
  } catch {
    showToast('Não foi possível copiar o comando.', 'error');
  }
}

async function applyTicketResolution(ticketKey) {
  const notes = state.lastResolution?.category ? `Resolvido com playbook: ${state.lastResolution.category}` : 'Resolvido via sugestão ITSM';
  const res = await apiFetch(`/itsm/tickets/${encodeURIComponent(ticketKey)}/apply-resolution`, {
    method: 'POST',
    body: JSON.stringify({ resolution_notes: notes, new_status: 'Resolved' }),
  });
  if (res.ok) {
    closeModal('modal-ticket-resolution');
    showToast(`Ticket ${ticketKey} marcado como Resolved!`, 'success');
    loadItsmAndDispatchTab();
  }
}

/* ---------- Tab: Autonomous Agents (Security, ITSM & Dev Code Auto-Fix) ---------- */
state.agentGroupFilter = 'all';
state.codeSamples = {};
state.lastCodeReview = null;

/* ---------- Active Defense & Human-Agent Autonomy Control Plane ---------- */
async function loadActiveDefensePanel() {
  const badge = document.getElementById('ad-posture-badge');
  if (!badge) return;
  const res = await apiFetch('/active-defense/status');
  if (!res.ok) return;
  const d = await res.json();
  const lvl = d.defense_posture?.level || 'NORMAL';
  const lvlCls = lvl === 'LOCKDOWN'
    ? 'bg-red-600/30 border-red-500 text-red-200'
    : (lvl === 'CONTAINMENT' ? 'bg-red-500/20 border-red-500/50 text-red-300' : (lvl === 'ELEVATED' ? 'bg-amber-500/20 border-amber-500/45 text-amber-300' : 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300'));
  badge.textContent = `POSTURA: ${lvl} • ${d.autonomy_by_mode?.autonomous || 0} Auto / ${d.autonomy_by_mode?.co_pilot || 0} Co-Pilot`;
  badge.className = `px-3 py-1 rounded-full border text-xs font-extrabold ${lvlCls}`;

  const cov = document.getElementById('ad-env-coverage-lbl');
  if (cov) cov.textContent = `${d.protected_environments_pct}% protegidos`;

  const envsGrid = document.getElementById('ad-complex-envs-grid');
  if (envsGrid) {
    envsGrid.innerHTML = (d.complex_environments || []).map(e => `
      <div class="p-2.5 rounded-lg bg-gray-950 border ${e.status === 'Protected' ? 'border-emerald-500/35' : 'border-gray-800'} space-y-0.5">
        <div class="flex justify-between items-center gap-1">
          <span class="font-bold text-gray-100 text-[11px] truncate">${escapeHtml(e.name)}</span>
          <span class="text-[9.5px] font-bold ${e.status === 'Protected' ? 'text-emerald-400' : 'text-amber-300'}">${e.status === 'Protected' ? '✓' : '○'}</span>
        </div>
        <div class="text-[10px] font-mono text-gray-400">${e.assets} ativo(s) • ${escapeHtml(e.operator)}</div>
      </div>
    `).join('');
  }

  const gStrip = document.getElementById('ad-guardrails-strip');
  if (gStrip) {
    gStrip.innerHTML = (d.guardrails || []).map(g => `
      <span class="px-2 py-1 rounded-full bg-gray-950 border border-gray-800 text-gray-300" title="${escapeHtml(g.detail)}">${g.active ? '✅' : '⚠️'} ${escapeHtml(g.name)}</span>
    `).join('');
  }
}

async function setAutonomyPolicy(mode) {
  const grp = state.agentGroupFilter || 'all';
  const res = await apiFetch('/active-defense/autonomy-policy', {
    method: 'POST',
    body: JSON.stringify({ mode, group: grp, reason: `Ajuste via painel Defesa Ativa (${grp} -> ${mode})` }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Sem permissão para alterar política de autonomia.', 'error');
  showToast(`Autonomia atualizada: ${d.affected_count} operador(es) [${d.group}] → ${d.mode}.`, 'success');
  loadAgentsTab();
}

async function runActiveDefenseSweep(dryRun) {
  const grp = state.agentGroupFilter || 'all';
  const res = await apiFetch('/active-defense/execute-sweep', {
    method: 'POST',
    body: JSON.stringify({ target_scope: grp, dry_run: dryRun }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao executar varredura.', 'error');
  const box = document.getElementById('ad-sweep-result');
  if (box) {
    box.classList.remove('hidden');
    box.innerHTML = `
      <div class="flex flex-wrap justify-between items-center gap-2">
        <span class="font-bold text-emerald-300">${dryRun ? '🧪 Dry-Run' : '⚡ Varredura Ativa'} [${escapeHtml(d.target_scope)}] • Precisão: <b>${d.precision_score_pct}%</b></span>
        <span class="font-mono text-amber-300">${d.executed_actions.length} executadas • ${d.awaiting_human_approval.length} aguardando humano • ${d.blocked_iocs_now} IoC(s) bloqueados</span>
      </div>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-2 text-[10.5px] pt-1">
        <div class="text-emerald-200">${(d.executed_actions || []).slice(0, 4).map(x => `<div>✓ ${escapeHtml(x)}</div>`).join('') || '<div class="text-gray-500">Nenhuma ação autônoma neste modo.</div>'}</div>
        <div class="text-amber-200">${(d.awaiting_human_approval || []).slice(0, 4).map(x => `<div>👤 ${escapeHtml(x)}</div>`).join('') || '<div class="text-gray-500">Nenhuma pendência humana.</div>'}</div>
      </div>
    `;
  }
  showToast(dryRun ? 'Simulação de defesa ativa concluída!' : 'Varredura de defesa ativa executada!', 'success');
  loadActiveDefensePanel();
}

function filterAgentsGroup(group) {
  state.agentGroupFilter = group;
  document.querySelectorAll('.agt-pill').forEach(b => {
    b.className = 'agt-pill px-3 py-1.5 rounded-full bg-gray-800 text-gray-300 hover:bg-gray-700';
  });
  const active = document.getElementById(`agt-pill-${group}`);
  if (active) active.className = 'agt-pill px-3 py-1.5 rounded-full bg-amber-500 text-black font-bold';
  const lbl = document.getElementById('agents-orchestrate-label');
  if (lbl) {
    const map = { all: 'Orquestrar Todos (22)', security: 'Orquestrar Segurança (8)', itsm: 'Orquestrar ITSM (6)', dev: 'Orquestrar Dev (4)', ops: 'Orquestrar Cloud/Infra (4)' };
    lbl.textContent = map[group] || 'Orquestrar Todos';
  }
  loadAgentsTab();
}

async function loadAgentsTab() {
  loadActiveDefensePanel();
  if (typeof loadAiProvidersPanel === 'function') loadAiProvidersPanel();
  const grp = state.agentGroupFilter || 'all';
  const grpQuery = grp === 'all' ? '' : `?group=${encodeURIComponent(grp)}`;
  const [agRes, logRes, sampRes] = await Promise.all([
    apiFetch(`/agents/${grpQuery}`),
    apiFetch(`/agents/logs?limit=40${grp === 'all' ? '' : `&group=${encodeURIComponent(grp)}`}`),
    Object.keys(state.codeSamples || {}).length ? Promise.resolve(null) : apiFetch('/agents/code-samples'),
  ]);
  if (sampRes && sampRes.ok) {
    const sd = await sampRes.json();
    state.codeSamples = sd.samples || {};
    const area = document.getElementById('cr-code-input');
    if (area && !area.value.trim() && state.codeSamples.python) {
      area.value = state.codeSamples.python.code;
    }
  }
  if (agRes.ok) {
    const agents = await agRes.json();
    const autoCount = agents.filter(a => a.mode === 'autonomous').length;
    const secCount = agents.filter(a => a.group === 'security').length;
    const itsmCount = agents.filter(a => a.group === 'itsm').length;
    const devCount = agents.filter(a => a.group === 'dev').length;
    const totalActions = agents.reduce((acc, a) => acc + (a.total_actions_executed || 0), 0);
    const totalFindings = agents.reduce((acc, a) => acc + (a.total_findings || 0), 0);
    document.getElementById('agents-kpi-bar').innerHTML = [
      ['Agentes Visíveis', `${agents.length} (${autoCount} auto)`, 'amber'],
      ['Segurança / ITSM / Dev', `${secCount} / ${itsmCount} / ${devCount}`, 'cyan'],
      ['Achados Totais', totalFindings, 'purple'],
      ['Ações Executadas', totalActions, 'emerald'],
    ].map(([label, val, color]) => `
      <div class="glass-card rounded-xl p-3 border border-gray-800">
        <div class="text-[10px] text-gray-400 uppercase font-semibold">${escapeHtml(label)}</div>
        <div class="text-xl font-extrabold text-${color}-400">${escapeHtml(val)}</div>
      </div>
    `).join('');

    const grpBadge = {
      security: ['SEGURANÇA', 'bg-amber-500/15 text-amber-300 border-amber-500/30'],
      itsm: ['ITSM / TI', 'bg-pink-500/15 text-pink-300 border-pink-500/30'],
      dev: ['DEV & CODE', 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'],
    };

    document.getElementById('agents-cards-grid').innerHTML = agents.map(a => {
      const [gLbl, gCls] = grpBadge[a.group] || grpBadge.security;
      return `
      <div class="glass-card rounded-2xl p-4 border ${a.mode === 'autonomous' ? 'border-emerald-500/30' : (a.mode === 'paused' ? 'border-gray-800 opacity-75' : 'border-blue-500/30')} flex flex-col justify-between space-y-3 text-xs">
        <div class="space-y-1.5">
          <div class="flex justify-between items-center gap-1 flex-wrap">
            <span class="font-mono text-[10px] font-bold text-amber-400">${escapeHtml(a.agent_code)}</span>
            <div class="flex items-center gap-1">
              <span class="px-1.5 py-0.5 rounded border text-[9px] font-bold ${gCls}">${gLbl}</span>
              <span class="px-1.5 py-0.5 rounded text-[9px] font-bold ${a.mode === 'autonomous' ? 'bg-emerald-500/20 text-emerald-300' : (a.mode === 'paused' ? 'bg-gray-700 text-gray-300' : 'bg-blue-500/20 text-blue-300')}">${escapeHtml(a.mode)}</span>
            </div>
          </div>
          <div class="font-bold text-white leading-snug">${escapeHtml(a.name)}</div>
          <div class="text-[10px] text-cyan-300">${escapeHtml(a.security_function)} • <span class="font-mono">${escapeHtml(a.bound_role)}</span></div>
          <p class="text-[11px] text-gray-400">${escapeHtml(a.description)}</p>
        </div>

        <div class="space-y-2 pt-2 border-t border-gray-800">
          <div class="flex justify-between text-[10px] text-gray-300">
            <span>Ciclos: <b>${a.total_runs}</b></span>
            <span>Achados: <b class="text-amber-300">${a.total_findings}</b></span>
            <span>Ações: <b class="text-emerald-400">${a.total_actions_executed}</b></span>
          </div>
          <div class="text-[9px] text-gray-500 font-mono">Último: ${a.last_run_at ? escapeHtml(formatDateTimeTz(a.last_run_at)) : 'nunca'}</div>
          <div class="grid grid-cols-2 gap-1.5">
            <select onchange="updateAgentMode('${escapeHtml(a.agent_code)}', this.value)" class="bg-gray-950 border border-gray-700 rounded px-1.5 py-1 text-[10px] text-white">
              <option value="autonomous" ${a.mode === 'autonomous' ? 'selected' : ''}>Autônomo</option>
              <option value="co_pilot" ${a.mode === 'co_pilot' ? 'selected' : ''}>Co-Pilot</option>
              <option value="paused" ${a.mode === 'paused' ? 'selected' : ''}>Pausado</option>
            </select>
            <button onclick="runSingleAgent('${escapeHtml(a.agent_code)}')" class="py-1 bg-amber-500 hover:bg-amber-400 text-black rounded font-bold text-[10px]">Executar</button>
          </div>
        </div>
      </div>`;
    }).join('');
  }
  if (logRes.ok) {
    const logs = await logRes.json();
    document.getElementById('agents-logs-list').innerHTML = logs.map(l => `
      <div class="p-3 rounded-xl bg-gray-950 border border-gray-800 space-y-1">
        <div class="flex flex-wrap justify-between items-center gap-2">
          <div>
            <span class="font-mono font-bold text-amber-400">${escapeHtml(l.execution_id)}</span>
            <span class="text-white font-semibold ml-1">${escapeHtml(l.agent_name)}</span>
            <span class="px-1.5 py-0.5 rounded text-[9px] font-bold ml-1 ${l.outcome === 'completed' ? 'bg-emerald-500/20 text-emerald-300' : (l.outcome === 'skipped_paused' ? 'bg-gray-700 text-gray-300' : 'bg-amber-500/20 text-amber-300')}">${escapeHtml(l.outcome)}</span>
          </div>
          <span class="text-[10px] font-mono text-gray-400">${escapeHtml(formatDateTimeTz(l.executed_at))}</span>
        </div>
        <div class="text-[11px] text-gray-300">${escapeHtml(l.summary)}</div>
        ${(l.details?.actions || []).length ? `<div class="text-[10px] text-emerald-400">⚡ ${escapeHtml(l.details.actions.join(' | '))}</div>` : ''}
        ${(l.details?.findings || []).length ? `<div class="text-[10px] text-amber-300">• ${escapeHtml(l.details.findings.slice(0, 3).join(' | '))}</div>` : ''}
      </div>
    `).join('') || '<div class="text-gray-500">Nenhum ciclo executado ainda. Clique em "Orquestrar Todos".</div>';
  }
  lucide.createIcons();
}

async function updateAgentMode(agentCode, mode) {
  const res = await apiFetch(`/agents/${encodeURIComponent(agentCode)}`, {
    method: 'PUT',
    body: JSON.stringify({ mode })
  });
  if (res.ok) { showToast(`Agente ${agentCode} → ${mode}.`, 'success'); loadAgentsTab(); }
  else { await showApiError(res, `Erro ao alterar modo do agente ${agentCode}`); }
}

async function runSingleAgent(agentCode) {
  const res = await apiFetch(`/agents/${encodeURIComponent(agentCode)}/run`, { method: 'POST' });
  if (res.ok) {
    const d = await res.json();
    showToast(d.summary, d.outcome === 'attention' ? 'info' : 'success');
    loadAgentsTab();
  } else {
    await showApiError(res, `Erro ao executar agente ${agentCode}`);
  }
}

async function orchestrateAllAgents(group = 'all') {
  const label = group === 'all' ? 'todos os 27 agentes' : `agentes do grupo [${group}]`;
  showToast(`Orquestrando ${label}...`, 'info');
  const q = group && group !== 'all' ? `?group=${encodeURIComponent(group)}` : '';
  const res = await apiFetch(`/agents/orchestrate${q}`, { method: 'POST' });
  if (res.ok) {
    const d = await res.json();
    showToast(`Ciclo concluído: ${d.active_agents_run}/${d.orchestrated_agents} agentes, ${d.total_findings} achados, ${d.total_actions_executed} ações!`, 'success');
    loadAgentsTab();
  } else {
    await showApiError(res, 'Erro ao orquestrar agentes');
  }
}

function loadCodeSample(key) {
  const s = state.codeSamples?.[key];
  if (!s) return showToast('Exemplo indisponível.', 'error');
  document.getElementById('cr-language').value = s.language;
  document.getElementById('cr-filename').value = s.filename;
  document.getElementById('cr-code-input').value = s.code;
  showToast(`Carregado: ${s.label}`, 'info');
}

async function runCodeReviewAutofix() {
  const code = document.getElementById('cr-code-input')?.value || '';
  if (!code.trim()) return showToast('Cole um código ou selecione um exemplo.', 'error');
  const payload = {
    code,
    language: document.getElementById('cr-language')?.value || 'auto',
    filename: document.getElementById('cr-filename')?.value.trim() || 'snippet.py',
    repository: document.getElementById('cr-repo')?.value.trim() || 'panthera/app',
    auto_fix: !!document.getElementById('cr-autofix')?.checked,
    persist_to_devsecops: !!document.getElementById('cr-persist')?.checked,
    open_ticket_on_critical: !!document.getElementById('cr-ticket')?.checked,
  };
  const res = await apiFetch('/agents/code-review', { method: 'POST', body: JSON.stringify(payload) });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    return showToast(err.detail || 'Erro na avaliação de código.', 'error');
  }
  const d = await res.json();
  state.lastCodeReview = d;
  document.getElementById('cr-results-panel').classList.remove('hidden');
  document.getElementById('cr-kpi-row').innerHTML = [
    ['Score Inicial → Pós-Fix', `${d.security_score}% → ${d.post_fix_score}%`, 'emerald'],
    ['Gate CI/CD', d.gate_status, d.gate_status === 'Blocked' ? 'red' : (d.gate_status === 'Warning' ? 'amber' : 'emerald')],
    ['Falhas Detectadas', `${d.findings_count} (${d.auto_fixable_count} auto-fix)`, 'amber'],
    ['Correções Aplicadas', d.applied_fixes_count, 'cyan'],
  ].map(([lbl, val, col]) => `
    <div class="p-3 rounded-xl bg-gray-950 border border-gray-800">
      <div class="text-[10px] text-gray-400 uppercase font-semibold">${escapeHtml(lbl)}</div>
      <div class="text-base font-extrabold text-${col}-400">${escapeHtml(val)}</div>
    </div>
  `).join('');

  document.getElementById('cr-findings-list').innerHTML = (d.findings || []).map(f => `
    <div class="p-2.5 rounded-xl bg-gray-950 border border-gray-800 space-y-1">
      <div class="flex flex-wrap justify-between items-center gap-1">
        <span class="font-mono font-bold text-amber-400">L${f.line} • ${escapeHtml(f.cwe)}</span>
        <span class="px-1.5 py-0.5 rounded text-[9px] font-bold ${severityBadge(f.severity)}">${escapeHtml(f.severity)}</span>
      </div>
      <div class="font-semibold text-white">${escapeHtml(f.title)}</div>
      <div class="text-[11px] text-gray-400">${escapeHtml(f.message)}</div>
      <div class="text-[10px] text-emerald-400">💡 ${escapeHtml(f.remediation)} ${f.auto_fixable ? '<b>(Auto-fix aplicado)</b>' : ''}</div>
    </div>
  `).join('') || '<div class="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs">✅ Nenhuma vulnerabilidade encontrada!</div>';

  document.getElementById('cr-fixed-output').textContent = d.fixed_code || '';
  document.getElementById('cr-diff-output').textContent = d.unified_diff || '(Sem alterações de diff)';
  const extra = d.devsecops_run_id ? ` | Run ${d.devsecops_run_id}` : '';
  const tkt = d.itsm_ticket_created ? ' | Ticket Jira aberto!' : '';
  showToast(`Análise concluída: ${d.findings_count} achados, ${d.applied_fixes_count} correções${extra}${tkt}`, 'success');
}

function toggleCodeOutputView(view) {
  const fixedEl = document.getElementById('cr-fixed-output');
  const diffEl = document.getElementById('cr-diff-output');
  const btnFixed = document.getElementById('cr-tab-fixed');
  const btnDiff = document.getElementById('cr-tab-diff');
  if (view === 'diff') {
    fixedEl.classList.add('hidden');
    diffEl.classList.remove('hidden');
    btnDiff.className = 'px-2.5 py-1 rounded bg-amber-500/20 border border-amber-500/40 text-amber-300 font-bold';
    btnFixed.className = 'px-2.5 py-1 rounded bg-gray-800 border border-gray-700 text-gray-300 font-semibold';
  } else {
    diffEl.classList.add('hidden');
    fixedEl.classList.remove('hidden');
    btnFixed.className = 'px-2.5 py-1 rounded bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 font-bold';
    btnDiff.className = 'px-2.5 py-1 rounded bg-gray-800 border border-gray-700 text-gray-300 font-semibold';
  }
}

async function copyFixedCode() {
  const txt = state.lastCodeReview?.fixed_code || '';
  if (!txt) return showToast('Nenhum código corrigido para copiar.', 'info');
  try {
    await navigator.clipboard.writeText(txt);
    showToast('Código corrigido copiado!', 'success');
  } catch {
    showToast('Não foi possível acessar a área de transferência.', 'error');
  }
}

function downloadDiffPatch() {
  const diff = state.lastCodeReview?.unified_diff;
  if (!diff) return showToast('Nenhum diff gerado ainda.', 'info');
  const name = (state.lastCodeReview?.filename || 'patch').replace(/[^a-zA-Z0-9._-]/g, '_');
  triggerBlobDownload(new Blob([diff], { type: 'text/plain; charset=utf-8' }), `${name}.autofix.diff`);
  showToast('Patch .diff baixado!', 'success');
}

/* ---------- Tab: IAM, Users & SoD ---------- */
async function loadIamTab() {
  const [uRes, sodRes] = await Promise.all([
    apiFetch('/admin/users'),
    apiFetch('/admin/sod-matrix'),
  ]);
  if (uRes.ok) {
    const users = await uRes.json();
    document.getElementById('iam-users-tbody').innerHTML = users.map(u => `
      <tr class="hover:bg-gray-900/50">
        <td class="p-2.5"><div class="font-bold text-white">${escapeHtml(u.full_name)}</div><div class="text-[10px] text-gray-400 font-mono">${escapeHtml(u.username)} • ${escapeHtml(u.email)}</div></td>
        <td class="p-2.5 text-gray-300">${escapeHtml(u.department || 'Security')}</td>
        <td class="p-2.5">
          <select onchange="updateUserRole(${u.id}, this.value)" class="bg-gray-950 border border-gray-700 rounded px-1.5 py-1 text-[10px] text-amber-300 font-semibold">
            ${['admin', 'ciso_grc', 'grc_auditor', 'blue_team_soc', 'red_team_offensive', 'security_architect', 'it_ops_peer', 'viewer'].map(r => `<option value="${r}" ${u.role === r ? 'selected' : ''}>${r}</option>`).join('')}
          </select>
        </td>
        <td class="p-2.5 text-[10px] text-gray-300 font-mono">${escapeHtml(u.preferred_language || 'pt-BR')} / ${escapeHtml(u.timezone || 'America/Sao_Paulo')}</td>
        <td class="p-2.5"><span class="px-1.5 py-0.5 rounded text-[10px] font-bold ${u.is_active ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'}">${u.is_active ? 'Ativo' : 'Inativo'}</span> ${u.passkey_registered ? '🔑' : ''}</td>
        <td class="p-2.5 text-[10px] font-mono text-gray-400 whitespace-nowrap">${escapeHtml(formatDateTimeTz(u.last_login))}</td>
        <td class="p-2.5 text-right whitespace-nowrap space-x-1">
          <button onclick="unlockUserAccount(${u.id})" class="px-2 py-0.5 bg-gray-800 hover:bg-gray-700 text-cyan-300 rounded text-[10px]" title="Desbloquear conta">🔓</button>
          <button onclick="toggleUserActive(${u.id}, ${!u.is_active})" class="px-2 py-0.5 bg-gray-800 hover:bg-red-700 text-gray-200 rounded text-[10px] font-semibold">${u.is_active ? 'Desativar' : 'Reativar'}</button>
        </td>
      </tr>
    `).join('');
  }
  if (sodRes.ok) {
    const m = await sodRes.json();
    const badge = document.getElementById('sod-status-badge');
    badge.className = `text-xs font-bold ${m.sod_enforced ? 'text-emerald-400' : 'text-red-400'}`;
    badge.textContent = m.sod_enforced ? `✅ SoD Conforme (0 conflitos • ${m.active_admin_accounts} Admin)` : `⚠️ ${m.total_role_conflicts} conflito(s) SoD detectado(s)`;
    document.getElementById('sod-roles-grid').innerHTML = (m.roles_audit || []).map(r => `
      <div class="p-3 rounded-xl bg-gray-900 border ${r.sod_compliant ? 'border-gray-800' : 'border-red-500/50'} space-y-1">
        <div class="flex justify-between items-center">
          <span class="font-bold text-white">${escapeHtml(r.display_name)}</span>
          <span class="text-[10px] ${r.sod_compliant ? 'text-emerald-400' : 'text-red-400'}">${r.sod_compliant ? 'OK' : 'Conflito'}</span>
        </div>
        <div class="text-[10px] font-mono text-amber-300">${escapeHtml(r.role_key)} • ${r.active_users_count} usuário(s)</div>
        <div class="text-[10px] text-gray-400">${escapeHtml((r.permissions || []).slice(0, 4).join(', '))}${r.permissions.length > 4 ? '...' : ''}</div>
      </div>
    `).join('');
  }
}

async function updateUserRole(userId, role) {
  const res = await apiFetch(`/admin/users/${userId}`, { method: 'PUT', body: JSON.stringify({ role }) });
  if (res.ok) { showToast(`Papel atualizado para ${role}.`, 'success'); loadIamTab(); }
}

async function toggleUserActive(userId, active) {
  const res = await apiFetch(`/admin/users/${userId}`, { method: 'PUT', body: JSON.stringify({ is_active: active }) });
  if (res.ok) { showToast(active ? 'Usuário reativado.' : 'Usuário desativado.', 'info'); loadIamTab(); }
  else { const d = await res.json().catch(() => ({})); showToast(d.detail || 'Erro ao alterar status.', 'error'); }
}

async function unlockUserAccount(userId) {
  const res = await apiFetch(`/admin/users/${userId}`, { method: 'PUT', body: JSON.stringify({ unlock_account: true }) });
  if (res.ok) { showToast('Conta desbloqueada com sucesso.', 'success'); loadIamTab(); }
}

async function submitNewUser(e) {
  e.preventDefault();
  const payload = {
    full_name: document.getElementById('usr-fullname').value.trim(),
    username: document.getElementById('usr-username').value.trim(),
    email: document.getElementById('usr-email').value.trim(),
    role: document.getElementById('usr-role').value,
    password: document.getElementById('usr-password').value,
  };
  const res = await apiFetch('/admin/users', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) { closeModal('modal-add-user'); showToast(`Usuário ${payload.username} criado!`, 'success'); loadIamTab(); }
  else { const d = await res.json().catch(() => ({})); showToast(d.detail || 'Erro ao criar usuário', 'error'); }
}

async function verifyAuditIntegrity() {
  const res = await apiFetch('/audit/verify-integrity');
  if (res.ok) {
    const d = await res.json();
    showToast(d.valid ? `✅ ${d.message}` : `⚠️ ${d.message}`, d.valid ? 'success' : 'error');
  }
}

/* ---------- Tab 9: Audit Logs ---------- */
async function loadAuditLogs() {
  const search = document.getElementById('audit-search-input')?.value.trim() || '';
  const resource = document.getElementById('audit-resource-filter')?.value || '';
  const params = new URLSearchParams({ limit: '100' });
  if (search) params.set('search', search);
  if (resource) params.set('resource_type', resource);
  const res = await apiFetch(`/audit/logs?${params.toString()}`);
  if (!res.ok) return;
  const logs = await res.json();
  document.getElementById('audit-total-badge').textContent = `${logs.length} eventos`;
  document.getElementById('audit-logs-tbody').innerHTML = logs.map(l => `
    <tr class="hover:bg-gray-900/50">
      <td class="p-2.5 font-mono text-[10px] text-gray-400 whitespace-nowrap">${escapeHtml(formatDateTimeTz(l.created_at))}</td>
      <td class="p-2.5"><div class="text-amber-300 font-medium">${escapeHtml(l.actor_username)}</div><div class="text-[9px] text-gray-500 font-mono">${escapeHtml(l.actor_role || '')} • ${escapeHtml(l.ip_address || '')}</div></td>
      <td class="p-2.5 font-mono text-cyan-300 text-[11px]">${escapeHtml(l.action)}${l.status_code ? ` <span class="text-gray-500">[${l.status_code}]</span>` : ''}</td>
      <td class="p-2.5 text-gray-300">${escapeHtml(l.resource_type)} <span class="text-gray-500 font-mono">${escapeHtml(l.resource_id || '')}</span></td>
      <td class="p-2.5 text-gray-300">${escapeHtml(l.details || '')}${l.event_hash ? `<div class="text-[9px] font-mono text-emerald-500/70">sha256:${escapeHtml(l.event_hash.slice(0, 14))}…</div>` : ''}</td>
    </tr>
  `).join('');
}

async function exportAuditCsv(format = 'csv') {
  const search = document.getElementById('audit-search-input')?.value.trim() || undefined;
  const resource_type = document.getElementById('audit-resource-filter')?.value || undefined;
  return exportReport('audit_logs', format, { search, resource_type });
}

/* ---------- 9-Criteria Matrix ---------- */
async function loadNineCriteriaMatrix() {
  try {
    const res = await apiFetch('/dashboard/pillars-compliance');
    if (!res.ok) return;
    const data = await res.json();
    state.lastCriteria = data;
    renderRoleSpotlight();
    const dCtx = document.getElementById('criteriaDoughnutChart')?.getContext('2d');
    if (dCtx) {
      const attended = data.criteria_attended || 0;
      const pending = Math.max(0, (data.criteria_total || 9) - attended);
      if (state.charts.doughnut) {
        state.charts.doughnut.data.labels = [t('chartAttended'), t('chartInProgress')];
        state.charts.doughnut.data.datasets[0].data = [attended, pending];
        state.charts.doughnut.update();
      } else {
        state.charts.doughnut = new Chart(dCtx, {
          type: 'doughnut',
          data: {
            labels: [t('chartAttended'), t('chartInProgress')],
            datasets: [{ data: [attended, pending], backgroundColor: ['#10B981', '#F59E0B'], borderWidth: 0 }]
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '68%',
            plugins: { legend: { position: 'bottom', labels: { color: '#D1D5DB', font: { size: 11 } } } }
          }
        });
      }
    }
    const badge = document.getElementById('nine-criteria-badge');
    if (badge) badge.textContent = `${data.criteria_attended}/${data.criteria_total} Atendidos • Média ${data.overall_criteria_score}%`;
    const grid = document.getElementById('nine-criteria-grid');
    if (!grid) return;
    grid.innerHTML = (data.criteria || []).map(c => `
      <button onclick="switchTab('${escapeHtml(c.tab)}')" class="text-left glass-card rounded-xl p-3.5 border border-gray-800 hover:border-amber-500/50 transition space-y-1.5">
        <div class="flex justify-between items-center gap-2">
          <span class="text-[10px] text-gray-400">${escapeHtml(c.group)}</span>
          <span class="px-1.5 py-0.5 rounded text-[10px] font-bold ${c.status === 'Attended' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'}">${escapeHtml(c.score)}%</span>
        </div>
        <div class="text-xs font-bold text-white">${escapeHtml(c.name)}</div>
        <div class="w-full h-1.5 bg-gray-800 rounded-full overflow-hidden"><div class="h-full ${c.score >= 70 ? 'bg-emerald-500' : 'bg-amber-500'}" style="width:${Math.min(100, c.score)}%"></div></div>
      </button>
    `).join('');
  } catch {}
}

async function updateItdrStatus(eventCode, status) {
  const res = await apiFetch(`/pillars/itdr/${encodeURIComponent(eventCode)}`, {
    method: 'PUT',
    body: JSON.stringify({ response_status: status })
  });
  if (res.ok) { showToast(`ITDR ${eventCode} → ${status}`, 'success'); loadCSMATab(); }
}

/* ---------- Tab: SASE/SSE & DevSecOps ---------- */
async function loadSaseAndDevSecOpsTab() {
  const [saseRes, dsoRes] = await Promise.all([
    apiFetch('/pillars/sase'),
    apiFetch('/pillars/devsecops')
  ]);
  if (saseRes.ok) {
    const policies = await saseRes.json();
    document.getElementById('sase-policies-grid').innerHTML = policies.map(p => `
      <div class="p-4 rounded-xl bg-gray-900 border border-gray-800 space-y-2 text-xs">
        <div class="flex justify-between items-center">
          <span class="px-2 py-0.5 rounded bg-sky-500/20 text-sky-300 font-bold text-[10px]">${escapeHtml(p.component)}</span>
          <span class="text-emerald-400 font-mono text-[10px]">${escapeHtml(p.avg_latency_ms)}ms</span>
        </div>
        <div class="font-bold text-white">${escapeHtml(p.name)}</div>
        <div class="text-[10px] text-gray-400">${escapeHtml(p.region_or_pop)} • TLS ${escapeHtml(p.encrypted_inspection_pct)}%</div>
        <div class="flex justify-between text-[11px] text-gray-300 pt-1 border-t border-gray-800">
          <span>Bloqueios 24h: <b>${escapeHtml(p.blocked_threats_24h)}</b></span>
          <span>Shadow IT: <b>${escapeHtml(p.shadow_it_apps_detected)}</b></span>
        </div>
        <select onchange="updateSaseMode('${escapeHtml(p.policy_code)}', this.value)" class="w-full bg-gray-950 border border-gray-700 rounded px-2 py-1 text-[10px] text-white">
          <option ${p.enforcement_mode === 'Enforced' ? 'selected' : ''}>Enforced</option>
          <option ${p.enforcement_mode === 'Monitor' ? 'selected' : ''}>Monitor</option>
          <option ${p.enforcement_mode === 'Disabled' ? 'selected' : ''}>Disabled</option>
        </select>
      </div>
    `).join('');
  }
  if (dsoRes.ok) {
    const runs = await dsoRes.json();
    document.getElementById('devsecops-runs-tbody').innerHTML = runs.map(r => `
      <tr class="hover:bg-gray-900/50">
        <td class="p-2.5"><div class="font-bold text-white">${escapeHtml(r.repository)}</div><div class="text-[10px] font-mono text-gray-400">${escapeHtml(r.run_id)} • ${escapeHtml(r.branch)}</div></td>
        <td class="p-2.5 text-sky-300 font-semibold">${escapeHtml(r.pipeline_stage)}</td>
        <td class="p-2.5 text-gray-300">${escapeHtml(r.tool_name)}</td>
        <td class="p-2.5 font-mono">${r.findings_critical}/${r.findings_high}/${r.findings_medium}/${r.findings_low}</td>
        <td class="p-2.5">${r.sbom_components_count ? `${r.sbom_components_count} pkgs` : '-'}</td>
        <td class="p-2.5 text-right"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${r.gate_status === 'Passed' ? 'bg-emerald-500/20 text-emerald-300' : (r.gate_status === 'Warning' ? 'bg-amber-500/20 text-amber-300' : 'bg-red-500/20 text-red-300')}">${escapeHtml(r.gate_status)}</span></td>
      </tr>
    `).join('');
  }
}

async function updateSaseMode(code, mode) {
  const res = await apiFetch(`/pillars/sase/${encodeURIComponent(code)}`, {
    method: 'PUT',
    body: JSON.stringify({ enforcement_mode: mode })
  });
  if (res.ok) showToast(`SASE ${code} → ${mode}`, 'success');
}

async function submitNewSasePolicy(e) {
  e.preventDefault();
  const payload = {
    policy_code: document.getElementById('sase-code').value.trim(),
    component: document.getElementById('sase-comp').value,
    name: document.getElementById('sase-name').value.trim(),
    region_or_pop: document.getElementById('sase-pop').value.trim(),
    enforcement_mode: document.getElementById('sase-mode').value,
    target_scope: document.getElementById('sase-scope').value.trim(),
  };
  const res = await apiFetch('/pillars/sase', { method: 'POST', body: JSON.stringify(payload) });
  if (res.ok) {
    closeModal('modal-add-sase');
    showToast(`Política SASE ${payload.policy_code} criada!`, 'success');
    loadSaseAndDevSecOpsTab();
  } else {
    const d = await res.json().catch(() => ({}));
    showToast(d.detail || 'Erro ao criar política SASE.', 'error');
  }
}

/* ---------- Tab: Security Resilience, Vault & DR ---------- */
async function loadResilienceTab() {
  loadSecurityVaultPanel();
  loadArchitecturePosturePanel();
  const resRes = await apiFetch('/pillars/resilience');
  if (resRes.ok) {
    const tests = await resRes.json();
    const grid = document.getElementById('resilience-tests-grid');
    if (grid) {
      grid.innerHTML = tests.map(t => `
        <div class="p-4 rounded-xl bg-gray-900 border border-gray-800 space-y-2 text-xs">
          <div class="flex justify-between"><span class="text-cyan-300 font-bold text-[10px]">${escapeHtml(t.test_type)}</span><span class="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px] font-bold">${escapeHtml(t.result)}</span></div>
          <div class="font-bold text-white">${escapeHtml(t.title)}</div>
          <div class="text-[10px] text-gray-400">${escapeHtml(t.target_system)}</div>
          <div class="text-[11px] text-gray-300">Imutável: <b>${t.backup_immutable ? 'Sim' : 'Não'}</b> • Air-Gap: <b>${t.air_gapped ? 'Sim' : 'Não'}</b></div>
          <div class="text-[11px] font-mono text-emerald-400">RTO ${t.rto_actual_minutes}m/${t.rto_target_minutes}m • RPO ${t.rpo_actual_minutes}m/${t.rpo_target_minutes}m</div>
        </div>
      `).join('');
    }
  }
  lucide.createIcons();
}

/* ---------- Tab: Panthera Academy & Security Culture ---------- */
state.academyFilter = '';
state.activeCourse = null;
state.activeLessonIdx = 0;

async function loadAcademyTab() {
  const params = new URLSearchParams();
  if (state.academyFilter === 'recommended') params.set('recommended_only', 'true');
  else if (state.academyFilter) params.set('category', state.academyFilter);

  const [crsRes, progRes, awrRes] = await Promise.all([
    apiFetch(`/academy/courses?${params.toString()}`),
    apiFetch('/academy/my-progress'),
    apiFetch('/pillars/awareness')
  ]);

  if (progRes.ok) {
    const p = await progRes.json();
    if (document.getElementById('academy-kpi-bar')) {
      renderKpiActionStrip('academy-kpi-bar', [
        { label: 'Cursos Concluídos', value: p.completed_count, suffix: `/${p.total_courses}`, color: 'emerald', sub: `${Math.round((p.completed_count / Math.max(1, p.total_courses)) * 100)}% da trilha` },
        { label: 'Aulas Finalizadas', value: p.lessons_completed, color: 'amber', sub: 'Conteúdo interativo' },
        { label: 'Certificados Emitidos', value: p.certificates_count, color: 'purple', sub: 'Verificáveis em PDF', actionLabel: 'CSV Progresso', onClick: "exportReport('academy_progress','csv')" },
        { label: 'Média nos Quizzes', value: p.avg_quiz_score_pct, decimals: 1, suffix: '%', color: 'blue', sub: 'Correção no servidor' },
      ]);
    }
  }

  if (crsRes.ok) {
    const courses = await crsRes.json();
    const grid = document.getElementById('academy-courses-grid');
    if (grid) {
      grid.innerHTML = courses.map(c => {
        const statusCls = c.status === 'completed'
          ? 'bg-emerald-500/20 text-emerald-300'
          : (c.status === 'in_progress' ? 'bg-amber-500/20 text-amber-300' : 'bg-gray-800 text-gray-300');
        const statusLbl = c.status === 'completed' ? 'Concluído' : (c.status === 'in_progress' ? 'Em andamento' : 'Novo');
        const btnLbl = c.status === 'completed' ? 'Revisar / Certificado' : (c.status === 'in_progress' ? 'Continuar Curso' : 'Iniciar Curso');
        return `
          <div class="p-4 rounded-xl bg-gray-950/85 border ${c.status === 'completed' ? 'border-emerald-500/40' : 'border-gray-800 hover:border-amber-500/50'} flex flex-col justify-between space-y-3 text-xs transition">
            <div class="space-y-1.5">
              <div class="flex flex-wrap justify-between items-center gap-1">
                <span class="px-2 py-0.5 rounded bg-gray-800 text-amber-300 text-[10px] font-bold">${escapeHtml(c.category)}</span>
                <span class="px-2 py-0.5 rounded text-[10px] font-bold ${statusCls}">${statusLbl}</span>
              </div>
              <div class="font-bold text-white text-sm leading-snug">${escapeHtml(c.title)}</div>
              <p class="text-[11px] text-gray-400 leading-relaxed">${escapeHtml(c.summary)}</p>
              <div class="flex flex-wrap gap-2 text-[10px] text-gray-300 pt-1">
                <span>⏱ ${escapeHtml(c.duration_minutes)} min</span>
                <span>📚 ${escapeHtml(c.lessons_count)} aulas</span>
                <span>✅ ${escapeHtml(c.quiz_count)} quiz</span>
                <span class="text-cyan-300">${escapeHtml(c.difficulty)}</span>
              </div>
            </div>
            <div class="space-y-2 pt-2 border-t border-gray-800">
              <div class="flex justify-between text-[10px] text-gray-400">
                <span>Progresso</span>
                <span class="font-mono text-white">${escapeHtml(c.progress_pct)}%</span>
              </div>
              <div class="w-full h-1.5 bg-gray-800 rounded-full overflow-hidden">
                <div class="h-full ${c.status === 'completed' ? 'bg-emerald-500' : 'bg-amber-500'}" style="width:${Math.min(100, c.progress_pct)}%"></div>
              </div>
              ${c.certificate_code ? `<div class="flex items-center justify-between gap-2 text-[10px]"><span class="font-mono text-emerald-400">🏆 ${escapeHtml(c.certificate_code)}</span><button onclick="openCourseCertificate('${escapeJsAttr(c.course_code)}')" class="text-amber-300 hover:underline font-bold">Baixar PDF</button></div>` : ''}
              <button onclick="openCoursePlayer('${escapeJsAttr(c.course_code)}')" class="w-full py-1.5 bg-amber-500 hover:bg-amber-400 text-black font-bold rounded-lg transition">${btnLbl}</button>
            </div>
          </div>
        `;
      }).join('') || '<div class="text-xs text-gray-400">Nenhum curso encontrado para este filtro.</div>';
    }
  }

  if (awrRes.ok) {
    const camps = await awrRes.json();
    const awrGrid = document.getElementById('awareness-campaigns-grid');
    if (awrGrid) {
      awrGrid.innerHTML = camps.map(c => `
        <div class="p-4 rounded-xl bg-gray-900 border border-gray-800 space-y-2 text-xs">
          <div class="flex justify-between"><span class="text-amber-400 font-bold text-[10px]">${escapeHtml(c.campaign_type)}</span><span class="text-emerald-400 text-[10px]">${escapeHtml(c.status)}</span></div>
          <div class="font-bold text-white">${escapeHtml(c.title)}</div>
          <div class="text-[11px] text-gray-400">${escapeHtml(c.target_department)} • Adesão ${escapeHtml(c.completion_pct)}%</div>
          <div class="flex justify-between text-[11px] pt-1 border-t border-gray-800">
            <span>Clique: <b class="text-amber-300">${escapeHtml(c.click_rate_pct)}%</b></span>
            <span>Reporte: <b class="text-emerald-400">${escapeHtml(c.report_rate_pct)}%</b></span>
          </div>
        </div>
      `).join('');
    }
  }
  lucide.createIcons();
}

/* ---------- High-Volume Data Architecture & Retention Panel ---------- */
async function loadArchitecturePosturePanel() {
  const box = document.getElementById('arch-posture-controls');
  if (!box) return;
  const res = await apiFetch('/system/architecture-posture');
  if (!res.ok) return;
  const d = await res.json();
  const badge = document.getElementById('arch-readiness-badge');
  if (badge) badge.textContent = `Prontidão: ${d.readiness_score_pct}%`;

  box.innerHTML = (d.security_controls || []).map(c => `
    <div class="p-2.5 rounded-lg bg-gray-950 border border-gray-800 space-y-0.5">
      <div class="font-bold text-gray-100 text-[11px]">${c.status === 'ok' ? '✅' : '⚠️'} ${escapeHtml(c.name)}</div>
      <div class="text-[10px] font-mono ${c.status === 'ok' ? 'text-emerald-400' : 'text-amber-300'}">${escapeHtml(c.detail)}</div>
    </div>
  `).join('');

  const tiers = document.getElementById('arch-scaling-tiers');
  if (tiers) {
    tiers.innerHTML = (d.scaling_tiers || []).map(t => `
      <div class="p-3 rounded-xl bg-gray-950/90 border ${t.status === 'Active' ? 'border-emerald-500/45' : 'border-gray-800'} space-y-1">
        <div class="flex justify-between items-center gap-2">
          <span class="font-bold text-white text-[11px]">${escapeHtml(t.tier)}</span>
          <span class="px-1.5 py-0.5 rounded text-[9px] font-bold ${t.status === 'Active' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-gray-800 text-cyan-300'}">${escapeHtml(t.status)}</span>
        </div>
        <div class="text-[10.5px] font-mono text-amber-300">${escapeHtml(t.target_eps)}</div>
        <div class="text-[10px] text-gray-400">${escapeHtml(t.stack)}</div>
      </div>
    `).join('');
  }
}

async function previewTelemetryRetention() {
  const out = document.getElementById('arch-retention-output');
  const res = await apiFetch('/system/retention/preview?older_than_days=90', { method: 'POST' });
  if (!res.ok) return showToast('Erro ao consultar preview de retenção.', 'error');
  const d = await res.json();
  if (out) {
    out.classList.remove('hidden');
    out.textContent = `Dry-Run (> ${d.older_than_days}d): ${d.eligible_ocsf_events} evento(s) OCSF e ${d.eligible_agent_logs} log(s) de agente elegíveis. Audit SHA-256 protegido: ${d.audit_logs_protected}.`;
  }
  showToast('Preview de retenção (dry-run) calculado!', 'info');
}

/* ---------- Security Vault, Immutable Encrypted Backups & Break-the-Glass ---------- */
async function loadSecurityVaultPanel() {
  const kpi = document.getElementById('vault-kpi-bar');
  if (!kpi) return;
  const [pRes, bRes, btgRes] = await Promise.all([
    apiFetch('/vault/posture'),
    apiFetch('/vault/backups'),
    apiFetch('/vault/break-glass'),
  ]);
  if (pRes.ok) {
    const p = await pRes.json();
    renderKpiActionStrip('vault-kpi-bar', [
      { label: 'Score de Blindagem', value: p.hardening_score_pct, decimals: 1, suffix: '%', color: p.hardening_score_pct >= 80 ? 'emerald' : 'amber', sub: `${p.db_security?.engine || 'sqlite'} • ${p.db_security?.file_mode_octal || 'ok'}` },
      { label: 'Backups Imutáveis', value: p.backups_total, color: p.backups_total > 0 ? 'emerald' : 'amber', sub: `${p.backups_verified} verificado(s)`, alert: p.backups_total === 0 ? 'warning' : null, actionLabel: 'Criar Snapshot', onClick: 'createVaultBackup()' },
      { label: 'Break-the-Glass Ativos', value: p.active_break_glass_count, color: p.active_break_glass_count > 0 ? 'red' : 'cyan', sub: 'Acesso emergencial TTL', alert: p.active_break_glass_count > 0 ? 'danger' : null },
      { label: 'Modo Lockdown', value: p.lockdown_active ? 100 : 0, suffix: '%', color: p.lockdown_active ? 'red' : 'emerald', sub: p.lockdown_active ? 'Agentes congelados' : 'Operação normal', alert: p.lockdown_active ? 'danger' : null },
    ]);
    document.getElementById('vault-checklist-list').innerHTML = (p.checklist || []).map(item => `
      <div class="p-2 rounded-lg bg-gray-950 border border-gray-800 flex items-center justify-between gap-2">
        <span class="text-gray-200 font-medium">${item.status === 'ok' ? '✅' : (item.status === 'warn' ? '⚠️' : '❌')} ${escapeHtml(item.control)}</span>
        <span class="font-mono text-[10px] ${item.status === 'ok' ? 'text-emerald-400' : (item.status === 'warn' ? 'text-amber-300' : 'text-red-400')}">${escapeHtml(item.detail)}</span>
      </div>
    `).join('');
    document.getElementById('vault-prod-recs').innerHTML = `<div class="font-bold text-gray-300 mb-1">Recomendações de Blindagem em Produção:</div>` +
      (p.production_recommendations || []).map(r => `<div>• ${escapeHtml(r)}</div>`).join('');
  }
  if (bRes.ok) {
    const backups = await bRes.json();
    document.getElementById('vault-backups-list').innerHTML = backups.map(b => `
      <div class="p-3 rounded-xl bg-gray-950 border border-gray-800 space-y-1">
        <div class="flex flex-wrap justify-between items-center gap-2">
          <span class="font-mono font-bold text-emerald-400 text-[11px]">${escapeHtml(b.backup_id)}</span>
          <span class="px-1.5 py-0.5 rounded text-[9px] font-bold ${b.last_verified_status === 'Verified' ? 'bg-emerald-500/20 text-emerald-300' : (b.last_verified_status === 'Failed' ? 'bg-red-500/20 text-red-300' : 'bg-gray-800 text-amber-300')}">${escapeHtml(b.last_verified_status)}</span>
        </div>
        <div class="text-[10px] text-gray-400 font-mono truncate">sha256:${escapeHtml((b.ciphertext_sha256 || '').slice(0, 28))}… • ${(Number(b.size_bytes || 0) / 1024).toFixed(1)} KB • Imutável</div>
        <div class="flex flex-wrap justify-between items-center gap-1.5 pt-1">
          <span class="text-[10px] text-gray-500">${escapeHtml(formatDateTimeTz(b.created_at))}</span>
          <div class="flex flex-wrap gap-1">
            <button type="button" onclick="verifyVaultBackup('${escapeJsAttr(b.backup_id)}')" class="px-2 py-0.5 bg-gray-800 hover:bg-emerald-700 text-emerald-300 hover:text-white rounded text-[10px] font-bold">Verificar Integridade</button>
            <button type="button" onclick="dryRunRestoreVaultBackup('${escapeJsAttr(b.backup_id)}')" class="px-2 py-0.5 bg-cyan-900/60 hover:bg-cyan-700 text-cyan-200 hover:text-white rounded text-[10px] font-bold border border-cyan-500/30">Testar Restauração (RTO)</button>
          </div>
        </div>
      </div>
    `).join('') || '<div class="p-3 rounded-xl bg-gray-950 border border-gray-800 text-gray-500">Nenhum snapshot criado ainda. Clique em "Criar Snapshot Imutável".</div>';
  }
  if (btgRes.ok) {
    const list = await btgRes.json();
    document.getElementById('vault-btg-list').innerHTML = list.map(s => `
      <div class="p-2.5 rounded-xl bg-gray-950 border ${s.status === 'Active' ? 'border-red-500/50' : 'border-gray-800'} flex flex-wrap justify-between items-center gap-2">
        <div>
          <span class="font-mono font-bold text-amber-400">${escapeHtml(s.session_code)}</span>
          <span class="px-1.5 py-0.5 rounded text-[9px] font-bold ml-1 ${s.status === 'Active' ? 'bg-red-500/20 text-red-300' : 'bg-gray-800 text-gray-400'}">${escapeHtml(s.status)}</span>
          <span class="text-white ml-1 font-semibold">${escapeHtml(s.emergency_scope)}</span>
          <span class="text-gray-400 ml-1">(${escapeHtml(s.linked_incident)})</span>
          <div class="text-[10px] text-gray-400">${escapeHtml(s.requested_by)} • ${escapeHtml(s.justification)}</div>
        </div>
        ${s.status === 'Active' ? `<button type="button" onclick="revokeBreakGlass('${escapeJsAttr(s.session_code)}')" class="px-2.5 py-1 bg-red-600 hover:bg-red-500 text-white rounded text-[10px] font-bold">Revogar</button>` : `<span class="text-[10px] text-gray-500 font-mono">Exp: ${escapeHtml(formatDateTimeTz(s.expires_at))}</span>`}
      </div>
    `).join('') || '<div class="text-gray-500 text-[11px]">Nenhuma sessão Break-the-Glass registrada.</div>';
  }
}

async function createVaultBackup() {
  showToast('Gerando snapshot criptografado (Fernet AES + HMAC-SHA256)...', 'info');
  const res = await apiFetch('/vault/backups/create', { method: 'POST' });
  if (!res.ok) {
    const d = await res.json().catch(() => ({}));
    return showToast(d.detail || 'Erro ao criar snapshot.', 'error');
  }
  const d = await res.json();
  showToast(`Snapshot imutável ${d.backup_id} criado e selado com SHA-256!`, 'success');
  loadSecurityVaultPanel();
}

async function verifyVaultBackup(backupId) {
  const res = await apiFetch(`/vault/backups/${encodeURIComponent(backupId)}/verify`, { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  showToast(d.message || (res.ok ? 'Backup verificado!' : 'Falha na verificação!'), d.success ? 'success' : 'error');
  loadSecurityVaultPanel();
}

async function dryRunRestoreVaultBackup(backupId) {
  showToast(`Testando restauração isolada (RTO) de ${backupId}...`, 'info');
  const res = await apiFetch(`/vault/backups/${encodeURIComponent(backupId)}/restore-dry-run`, { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Falha no dry-run de restauração.', 'error');
  const counts = d.key_table_rows
    ? Object.entries(d.key_table_rows).map(([k, v]) => `${k}: ${v}`).join(' • ')
    : '';
  showToast(`${d.message}${counts ? ` | ${counts}` : ''}`, d.success ? 'success' : 'error');
  loadSecurityVaultPanel();
}

async function activateBreakGlass(e) {
  e.preventDefault();
  const payload = {
    emergency_scope: document.getElementById('btg-scope').value,
    linked_incident: document.getElementById('btg-incident').value.trim(),
    justification: document.getElementById('btg-justification').value.trim(),
    ttl_minutes: Number(document.getElementById('btg-ttl').value || 30),
  };
  const res = await apiFetch('/vault/break-glass/activate', { method: 'POST', body: JSON.stringify(payload) });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao ativar Break-the-Glass.', 'error');
  const banner = document.getElementById('btg-token-banner');
  banner.classList.remove('hidden');
  banner.innerHTML = `<div class="font-bold text-amber-300">🔑 ${escapeHtml(d.session_code)} ativado — Alerta executivo enviado!</div><div class="font-mono text-white break-all">Token único: <b>${escapeHtml(d.one_time_emergency_token)}</b></div><div class="text-[10px] text-amber-200">${escapeHtml(d.warning)}</div>`;
  showToast(`Break-the-Glass ${d.session_code} ativado com alerta executivo!`, 'success');
  loadSecurityVaultPanel();
}

async function revokeBreakGlass(code) {
  const res = await apiFetch(`/vault/break-glass/${encodeURIComponent(code)}/revoke`, { method: 'POST' });
  if (res.ok) { showToast(`Sessão ${code} revogada.`, 'info'); loadSecurityVaultPanel(); }
  else { await showApiError(res, `Erro ao revogar sessão ${code}`); }
}

async function togglePanicLockdown(release) {
  const reason = release ? 'Liberação controlada após estabilização.' : 'Acionamento de emergência via Cockpit de Resiliência.';
  const res = await apiFetch('/vault/panic-lockdown', {
    method: 'POST',
    body: JSON.stringify({ reason, release }),
  });
  if (res.ok) {
    const d = await res.json();
    showToast(
      release ? `Lockdown liberado: ${d.agents_affected} agentes em co_pilot.` : `🚨 LOCKDOWN ATIVO: ${d.agents_affected} agentes pausados e ${d.revoked_break_glass_sessions} sessão(ões) BTG revogada(s)!`,
      release ? 'success' : 'error',
    );
    loadSecurityVaultPanel();
  }
}

function filterAcademy(filterVal) {
  state.academyFilter = filterVal;
  document.querySelectorAll('.acad-pill').forEach(b => {
    b.className = 'acad-pill px-3 py-1 rounded-full bg-gray-800 text-gray-300 hover:bg-gray-700';
  });
  const idMap = { '': 'acad-pill-all', 'Conceitos Atuais': 'acad-pill-concepts', 'Uso por Papel': 'acad-pill-roles', recommended: 'acad-pill-rec' };
  const active = document.getElementById(idMap[filterVal]);
  if (active) active.className = 'acad-pill px-3 py-1 rounded-full bg-amber-500 text-black font-bold';
  loadAcademyTab();
}

async function openCoursePlayer(courseCode) {
  const res = await apiFetch(`/academy/courses/${encodeURIComponent(courseCode)}`);
  if (!res.ok) return showToast('Não foi possível abrir o curso.', 'error');
  state.activeCourse = await res.json();
  state.activeLessonIdx = 0;

  document.getElementById('cp-course-code').textContent = state.activeCourse.course_code;
  document.getElementById('cp-course-badge').textContent = `${state.activeCourse.difficulty} • ${state.activeCourse.duration_minutes} min`;
  document.getElementById('cp-course-title').textContent = state.activeCourse.title;

  renderCourseNav();
  renderActiveLesson(0);
  openModal('modal-course-player');
}

function renderCourseNav() {
  const c = state.activeCourse;
  if (!c) return;
  const doneSet = new Set(c.completed_lessons || []);
  document.getElementById('cp-lesson-nav').innerHTML = (c.lessons || []).map((l, idx) => {
    const isDone = doneSet.has(l.number);
    return `
      <button onclick="renderActiveLesson(${idx})" class="w-full text-left px-3 py-2 rounded-lg text-xs border transition flex items-start gap-2 ${idx === state.activeLessonIdx ? 'bg-gray-800 border-amber-500/40 text-white' : 'bg-gray-900/60 border-gray-800 text-gray-300 hover:bg-gray-800/80'}">
        <span class="mt-0.5">${isDone ? '✅' : '○'}</span>
        <span class="leading-snug"><b>${l.number}.</b> ${escapeHtml(l.title)}</span>
      </button>
    `;
  }).join('');
  document.getElementById('cp-quiz-badge').textContent = c.status === 'completed' ? `🏆 ${c.quiz_score_pct}%` : `${c.quiz.length} q.`;
}

function renderActiveLesson(idx) {
  state.activeLessonIdx = idx;
  const c = state.activeCourse;
  const l = c.lessons[idx];
  if (!l) return;
  renderCourseNav();

  const isDone = (c.completed_lessons || []).includes(l.number);
  const takeaways = (l.takeaways || []).map(t => `<li class="flex items-start gap-2"><span class="text-amber-400">▸</span><span>${escapeHtml(t)}</span></li>`).join('');
  const nextIsQuiz = idx === c.lessons.length - 1;

  document.getElementById('cp-content-area').innerHTML = `
    <div class="space-y-4">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <span class="text-xs font-mono text-amber-400">AULA ${l.number} DE ${c.lessons.length} • ${escapeHtml(l.duration_min || 10)} MIN</span>
        ${isDone ? '<span class="px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 text-[11px] font-bold">✓ Concluída</span>' : ''}
      </div>
      <h4 class="text-xl font-bold text-white">${escapeHtml(l.title)}</h4>
      <p class="text-gray-200 leading-relaxed text-[13.5px]">${escapeHtml(l.content)}</p>
      <div class="p-4 rounded-xl bg-gray-950/80 border border-amber-500/25 space-y-2">
        <div class="text-xs font-bold text-amber-400 uppercase tracking-wider">Pontos-Chave</div>
        <ul class="space-y-1.5 text-xs text-gray-200">${takeaways}</ul>
      </div>
      <div class="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-gray-800">
        ${l.practice_tab ? `<button onclick="closeModal('modal-course-player'); switchTab('${escapeJsAttr(l.practice_tab)}')" class="px-3 py-2 rounded-lg bg-gray-800 hover:bg-gray-700 border border-gray-700 text-cyan-300 text-xs font-semibold">${escapeHtml(l.practice_label || 'Praticar na plataforma')} →</button>` : '<span></span>'}
        <button onclick="completeActiveLesson(${l.number}, ${nextIsQuiz})" class="px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-black text-xs font-bold">
          ${nextIsQuiz ? 'Concluir Aula & Ir para Quiz →' : 'Marcar como Concluída & Próxima →'}
        </button>
      </div>
    </div>
  `;
}

async function completeActiveLesson(lessonNum, goQuiz) {
  const c = state.activeCourse;
  const res = await apiFetch(`/academy/courses/${encodeURIComponent(c.course_code)}/lessons/${lessonNum}/complete`, { method: 'POST' });
  if (res.ok) {
    const data = await res.json();
    c.completed_lessons = data.completed_lessons;
    c.progress_pct = data.progress_pct;
    showToast(`Aula ${lessonNum} concluída! Progresso: ${data.progress_pct}%`, 'success');
    loadAcademyTab();
    if (goQuiz) showCourseQuiz();
    else renderActiveLesson(state.activeLessonIdx + 1);
  }
}

function showCourseQuiz() {
  state.activeLessonIdx = -1;
  renderCourseNav();
  const c = state.activeCourse;
  const certBanner = c.certificate_code ? `
    <div class="p-4 rounded-xl bg-emerald-500/15 border border-emerald-500/40 text-xs text-emerald-200 flex flex-wrap items-center justify-between gap-3">
      <div class="space-y-1">
        <div class="font-bold text-sm text-emerald-300">🏆 Curso Aprovado — Certificado Emitido!</div>
        <div>Código de verificação: <span class="font-mono font-bold text-white">${escapeHtml(c.certificate_code)}</span> • Nota: <b>${escapeHtml(c.quiz_score_pct)}%</b></div>
      </div>
      <button type="button" onclick="openCourseCertificate('${escapeJsAttr(c.course_code)}')" class="px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-black font-bold text-xs">Imprimir / PDF</button>
    </div>
  ` : '';

  document.getElementById('cp-content-area').innerHTML = `
    <form onsubmit="submitActiveQuiz(event)" class="space-y-4">
      ${certBanner}
      <div>
        <h4 class="text-lg font-bold text-white">Avaliação Final — ${escapeHtml(c.title)}</h4>
        <p class="text-xs text-gray-400">Nota mínima para certificação: <b>${escapeHtml(c.pass_score_pct)}%</b>. Correção executada no servidor.</p>
      </div>
      ${c.quiz.map((q, qIdx) => `
        <div class="p-4 rounded-xl bg-gray-950/80 border border-gray-800 space-y-2 text-xs">
          <div class="font-bold text-white">${qIdx + 1}. ${escapeHtml(q.question)}</div>
          <div class="space-y-1.5">
            ${q.options.map((opt, oIdx) => `
              <label class="flex items-center gap-2 p-2 rounded-lg bg-gray-900/70 hover:bg-gray-800 cursor-pointer text-gray-200">
                <input type="radio" name="q_${qIdx}" value="${oIdx}" required class="accent-amber-500" />
                <span>${escapeHtml(opt)}</span>
              </label>
            `).join('')}
          </div>
        </div>
      `).join('')}
      <div id="cp-quiz-feedback" class="hidden space-y-2"></div>
      <div class="flex justify-end">
        <button type="submit" class="px-5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold">Enviar Avaliação</button>
      </div>
    </form>
  `;
}

async function submitActiveQuiz(e) {
  e.preventDefault();
  const c = state.activeCourse;
  const answers = c.quiz.map((_, qIdx) => {
    const checked = document.querySelector(`input[name="q_${qIdx}"]:checked`);
    return checked ? Number(checked.value) : -1;
  });
  const res = await apiFetch(`/academy/courses/${encodeURIComponent(c.course_code)}/submit-quiz`, {
    method: 'POST',
    body: JSON.stringify({ answers })
  });
  if (!res.ok) return showToast('Erro ao enviar avaliação.', 'error');
  const d = await res.json();
  const box = document.getElementById('cp-quiz-feedback');
  box.classList.remove('hidden');
  box.innerHTML = `
    <div class="p-4 rounded-xl border ${d.passed ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200' : 'bg-red-500/15 border-red-500/40 text-red-200'} text-xs space-y-2">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="text-sm font-bold">${d.passed ? '🏆 Aprovado!' : 'Tente novamente'} — Nota: ${d.score_pct}% (${d.correct_count}/${d.total_questions})</div>
        ${d.certificate_code ? `<button type="button" onclick="openCourseCertificate('${escapeJsAttr(c.course_code)}')" class="px-3 py-1 rounded-lg bg-amber-500 hover:bg-amber-400 text-black font-bold text-xs">Imprimir Certificado (PDF)</button>` : ''}
      </div>
      ${d.certificate_code ? `<div class="font-mono text-white">Certificado: <b>${escapeHtml(d.certificate_code)}</b></div>` : ''}
      <div class="space-y-1 pt-1 border-t border-white/10">
        ${d.feedback.map(f => `<div>${f.correct ? '✅' : '❌'} Q${f.question_index + 1}: ${escapeHtml(f.explanation)}</div>`).join('')}
      </div>
    </div>
  `;
  if (d.passed) {
    c.status = 'completed';
    c.quiz_score_pct = d.score_pct;
    c.certificate_code = d.certificate_code;
    c.completed_lessons = c.lessons.map(l => l.number);
    renderCourseNav();
    loadAcademyTab();
    showToast(`Parabéns! Certificado ${d.certificate_code} emitido!`, 'success');
  } else {
    showToast(`Nota ${d.score_pct}%. Revise as aulas e tente novamente.`, 'error');
  }
}

/* ---------- Tab: Universal Ingestion Hub ---------- */
function _classificationBadgeHtml(level) {
  const map = {
    Public: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/35',
    Internal: 'bg-sky-500/20 text-sky-300 border-sky-500/35',
    CUI: 'bg-amber-500/20 text-amber-300 border-amber-500/45',
    Restricted: 'bg-red-500/20 text-red-300 border-red-500/45',
  };
  const cls = level || 'Internal';
  return `<span class="px-1.5 py-0.5 rounded border text-[9.5px] font-bold font-mono ml-1 ${map[cls] || map.Internal}">${escapeHtml(cls)}</span>`;
}

function _signatureBadgeHtml(status) {
  if (!status || status === 'not_applicable') return '';
  const map = {
    verified: ['✅ sig:verified', 'bg-emerald-500/20 text-emerald-300 border-emerald-500/35'],
    invalid: ['⛔ sig:INVALID', 'bg-red-500/25 text-red-300 border-red-500/50'],
    unsigned: ['⚠️ unsigned', 'bg-gray-800 text-gray-300 border-gray-700'],
    unverified_missing_key: ['🔑 sig:no-key', 'bg-amber-500/20 text-amber-300 border-amber-500/40'],
    digest_only_unsigned: ['🔎 sha256-only', 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'],
  };
  const [lbl, cls] = map[status] || [`sig:${status}`, 'bg-gray-800 text-gray-300 border-gray-700'];
  return `<span class="px-1.5 py-0.5 rounded border text-[9.5px] font-bold font-mono ml-1 ${cls}">${escapeHtml(lbl)}</span>`;
}

state.ingestSamples = {};
async function loadIngestTab() {
  if (typeof loadGuidedChecklist === 'function') loadGuidedChecklist();
  if (typeof loadHybridOcsfPanel === 'function') loadHybridOcsfPanel();
  const [fmtRes, histRes] = await Promise.all([
    apiFetch('/ingest/formats'),
    apiFetch('/ingest/history')
  ]);
  if (fmtRes.ok) {
    const data = await fmtRes.json();
    state.ingestSamples = data.samples || {};
    const area = document.getElementById('ingest-json-input');
    if (area && !area.value.trim() && state.ingestSamples.xdr) {
      area.value = JSON.stringify(state.ingestSamples.xdr, null, 2);
    }
  }
  if (histRes.ok) {
    const list = await histRes.json();
    document.getElementById('ingest-history-list').innerHTML = list.map(h => `
      <div class="p-3 rounded-lg bg-gray-950 border border-gray-800 flex flex-wrap justify-between gap-2">
        <div>
          <span class="font-mono font-bold text-amber-400">${escapeHtml(h.batch_id)}</span>
          <span class="px-1.5 py-0.5 rounded bg-blue-500/20 text-blue-300 text-[10px] ml-1">${escapeHtml(h.source_type)}</span>
          ${_classificationBadgeHtml(h.data_classification)}
          ${_signatureBadgeHtml(h.signature_status)}
          <span class="text-gray-300 ml-1">${escapeHtml(h.summary)}</span>
        </div>
        <span class="text-[10px] text-gray-400 font-mono">${escapeHtml(h.ingested_by)}${h.artifact_sha256 ? ' • sha256:' + escapeHtml(h.artifact_sha256.slice(0, 10)) : ''}</span>
      </div>
    `).join('') || '<div class="text-gray-500">Nenhum lote ingerido ainda.</div>';
  }
}

function loadIngestSample(key) {
  if (state.ingestSamples[key]) {
    document.getElementById('ingest-json-input').value = JSON.stringify(state.ingestSamples[key], null, 2);
  }
}

async function submitUniversalIngest() {
  const raw = document.getElementById('ingest-json-input').value;
  let parsed;
  try { parsed = JSON.parse(raw); } catch { return showToast('JSON inválido!', 'error'); }
  const selClass = document.getElementById('ingest-classification')?.value;
  if (selClass && !parsed.data_classification) parsed.data_classification = selClass;
  const res = await apiFetch('/ingest/telemetry', { method: 'POST', body: JSON.stringify(parsed) });
  const data = await res.json().catch(() => ({}));
  const out = document.getElementById('ingest-result-output');
  out.classList.remove('hidden');
  out.textContent = JSON.stringify(data, null, 2);
  const st = document.getElementById('ingest-result-status');
  if (res.ok) {
    const sigSt = data.signature_verification?.status || 'n/a';
    if (st) st.textContent = `[${data.data_classification || 'Internal'}] sig=${sigSt}`;
    showToast(`Lote ${data.batch_id} [${data.data_classification || 'Internal'}] ingerido (${data.records_persisted} registros)!`, 'success');
    loadIngestTab();
  } else {
    showToast(data.detail || 'Erro na ingestão', 'error');
  }
}

async function verifyArtifactIntegrity() {
  const raw = document.getElementById('ingest-json-input').value;
  let parsed;
  try { parsed = JSON.parse(raw); } catch { return showToast('JSON inválido!', 'error'); }
  const selClass = document.getElementById('ingest-classification')?.value || parsed.data_classification || undefined;
  const body = {
    payload: parsed.payload !== undefined ? parsed.payload : parsed,
    signature_bundle: parsed.signature_bundle || null,
    data_classification: selClass,
  };
  const res = await apiFetch('/ingest/verify-artifact', { method: 'POST', body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  const out = document.getElementById('ingest-result-output');
  out.classList.remove('hidden');
  out.textContent = JSON.stringify(data, null, 2);
  const st = document.getElementById('ingest-result-status');
  if (st) st.textContent = data.status ? `[${data.data_classification}] sig=${data.status}` : '';
  if (res.ok) {
    showToast(data.verified ? `Assinatura ${data.algorithm} verificada!` : (data.trust_note || `Status: ${data.status}`), data.verified ? 'success' : (data.status === 'invalid' ? 'error' : 'info'));
  } else {
    showToast(data.detail || 'Erro ao verificar assinatura.', 'error');
  }
}

async function openCourseCertificate(courseCode) {
  const res = await apiFetch(`/academy/courses/${encodeURIComponent(courseCode)}/certificate`);
  if (!res.ok) {
    const d = await res.json().catch(() => ({}));
    return showToast(d.detail || 'Certificado indisponível.', 'error');
  }
  const blob = await res.blob();
  openBlobInNewTab(blob, `certificado_${courseCode}.html`);
}

async function downloadCsvTemplate() {
  const src = document.getElementById('csv-source-type')?.value || 'grc_controls';
  const res = await apiFetch(`/reports/csv-template/${encodeURIComponent(src)}`);
  if (!res.ok) return showToast('Modelo CSV não encontrado.', 'error');
  const blob = await res.blob();
  triggerBlobDownload(blob, `panthera_template_${src}.csv`);
  showToast(`Modelo CSV (${src}) baixado!`, 'success');
}

async function submitCsvIngest(e) {
  e.preventDefault();
  const file = document.getElementById('csv-file-input').files[0];
  if (!file) return;
  const form = new FormData();
  form.append('source_type', document.getElementById('csv-source-type').value);
  form.append('source_vendor', document.getElementById('csv-vendor').value);
  form.append('file', file);
  const headers = {};
  if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
  const res = await fetch(`${API_BASE}/ingest/csv`, { method: 'POST', body: form, headers });
  const data = await res.json().catch(() => ({}));
  if (res.ok) {
    showToast(`CSV ingerido: ${data.records_persisted}/${data.records_received} registros!`, 'success');
    loadIngestTab();
  } else {
    showToast(data.detail || 'Erro no upload CSV', 'error');
  }
}

/* ---------- Floating AI Security Copilot Chatbot ---------- */
state.copilotInitialized = false;

function formatBotMarkdown(text) {
  return escapeHtml(text)
    .replace(/\*\*(.+?)\*\*/g, '<strong class="text-white font-semibold">$1</strong>')
    .replace(/`([^`]+)`/g, '<code class="px-1 py-0.5 rounded bg-gray-950 text-amber-300 font-mono text-[11px]">$1</code>')
    .replace(/\n/g, '<br>');
}

function toggleCopilotDrawer(forceState) {
  const drawer = document.getElementById('copilot-drawer');
  if (!drawer) return;
  const show = typeof forceState === 'boolean' ? forceState : drawer.classList.contains('hidden');
  drawer.classList.toggle('hidden', !show);
  if (show) {
    if (!state.copilotInitialized) initCopilotChat();
    setTimeout(() => document.getElementById('copilot-input')?.focus(), 80);
  }
  lucide.createIcons();
}

async function initCopilotChat() {
  state.copilotInitialized = true;
  const box = document.getElementById('copilot-messages');
  const lang = window.pantheraLocale.lang || 'pt-BR';
  const welcome = {
    'pt-BR': '🐾 Olá! Sou o **Panthera Copilot IA**, protegido por guardrails contra prompt injection.\nPergunte sobre postura, incidentes, CVEs/KEV, LGPD, ITSM, auditoria SHA-256 ou peça **"orquestrar agentes"**.',
    'en-US': '🐾 Hi! I am **Panthera AI Copilot**, protected by prompt-injection guardrails.\nAsk about posture, incidents, CVEs/KEV, LGPD, ITSM, SHA-256 audit logs, or say **"orchestrate agents"**.',
    'es-ES': '🐾 ¡Hola! Soy **Panthera Copilot IA**, protegido por guardrails anti-injection.\nPregunta sobre postura, incidentes, CVEs/KEV, LGPD, ITSM, auditoría SHA-256 o di **"orquestar agentes"**.',
  };
  if (box && !box.children.length) {
    appendBotBubble({
      reply: welcome[lang] || welcome['pt-BR'],
      guardrail_status: 'SAFE',
      data_cards: [{ label: 'Guardrail', value: 'ON' }, { label: 'Mode', value: 'Live DB' }],
    });
  }
  await loadCopilotSuggestions();
}

async function loadCopilotSuggestions() {
  const lang = window.pantheraLocale.lang || 'pt-BR';
  try {
    const res = await apiFetch(`/chatbot/suggestions?language=${encodeURIComponent(lang)}`);
    if (!res.ok) return;
    const data = await res.json();
    renderCopilotSuggestions((data.suggestions || []).slice(0, 4));
  } catch {}
}

function renderCopilotSuggestions(items) {
  const el = document.getElementById('copilot-suggestions');
  if (!el) return;
  el.innerHTML = (items || []).map(txt => `
    <button type="button" onclick="sendCopilotQuick('${escapeJsAttr(txt)}')"
      class="px-2 py-1 rounded-full bg-gray-900 hover:bg-amber-500/20 border border-gray-700 hover:border-amber-500/40 text-[10px] text-gray-300 hover:text-amber-200 transition">
      ${escapeHtml(txt)}
    </button>
  `).join('');
}

function clearCopilotChat() {
  const box = document.getElementById('copilot-messages');
  if (box) box.innerHTML = '';
  state.copilotInitialized = false;
  initCopilotChat();
}

function sendCopilotQuick(text) {
  const input = document.getElementById('copilot-input');
  if (input) input.value = text;
  submitCopilotMessage({ preventDefault() {} });
}

function appendUserBubble(text) {
  const box = document.getElementById('copilot-messages');
  const div = document.createElement('div');
  div.className = 'chat-bubble-user';
  div.textContent = text;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

function appendBotBubble(data) {
  const box = document.getElementById('copilot-messages');
  const div = document.createElement('div');
  const blocked = data.guardrail_status === 'BLOCKED';
  div.className = `chat-bubble-bot ${blocked ? 'chat-bubble-blocked' : ''}`;
  const cards = (data.data_cards || []).map(c =>
    `<span class="px-2 py-0.5 rounded-md bg-gray-950/90 border border-gray-700/80 text-[10px] font-mono text-gray-200"><b class="text-amber-400">${escapeHtml(c.label)}:</b> ${escapeHtml(c.value)}</span>`
  ).join('');
  const navBtn = data.navigate_tab
    ? `<button type="button" onclick="switchTab('${escapeJsAttr(data.navigate_tab)}')" class="mt-2 inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-300 text-[10px] font-bold">Abrir aba →</button>`
    : '';
  div.innerHTML = `
    <div>${formatBotMarkdown(data.reply || '')}</div>
    ${cards ? `<div class="mt-2 flex flex-wrap gap-1.5">${cards}</div>` : ''}
    ${navBtn}
  `;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

async function submitCopilotMessage(e) {
  e.preventDefault();
  const input = document.getElementById('copilot-input');
  const text = (input?.value || '').trim();
  if (!text) return;
  input.value = '';
  appendUserBubble(text);

  const box = document.getElementById('copilot-messages');
  const typing = document.createElement('div');
  typing.className = 'chat-bubble-bot flex items-center gap-1.5 py-2.5';
  typing.innerHTML = '<span class="typing-dot"></span><span class="typing-dot"></span><span class="typing-dot"></span>';
  box.appendChild(typing);
  box.scrollTop = box.scrollHeight;

  try {
    const res = await apiFetch('/chatbot/message', {
      method: 'POST',
      body: JSON.stringify({ message: text, language: window.pantheraLocale.lang || 'pt-BR' })
    });
    typing.remove();
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      appendBotBubble({ reply: err.detail || 'Erro ao consultar o Copilot.', guardrail_status: 'SAFE' });
      return;
    }
    const data = await res.json();
    appendBotBubble(data);
    if (data.suggested_actions?.length) renderCopilotSuggestions(data.suggested_actions);
    if (data.intent === 'orchestrate_agents' || data.intent === 'run_single_agent') {
      if (state.activeTab === 'agents') loadAgentsTab();
      loadDashboardSummary();
    }
  } catch {
    typing.remove();
    appendBotBubble({ reply: 'Servidor offline. Verifique se o backend FastAPI está em execução.', guardrail_status: 'SAFE' });
  }
}

/* ---------- Executive Presentation / Showcase Deck (6 Slides + 8 Industries) ---------- */
state.showcaseSlide = 0;
state.showcaseIndustry = 'finance';
state.showcaseLive = null;

const SHOWCASE_INDUSTRIES = {
  finance: {
    name: 'Bancos & Serviços Financeiros',
    icon: '🏦',
    frameworks: 'BACEN CMN 4.893 • PCI-DSS 4.0 • DORA • LGPD',
    risks: 'Fraude Pix/APIs, roubo de credenciais, ransomware em core banking e risco de terceiros.',
    value: 'Visibilidade unificada de postura, ITDR/CAEP sub-500ms, trilha imutável SHA-256 para auditoria regulatória e Break-the-Glass controlado.',
    kpi: 'MTTR sub-5s • Prontidão DORA & LGPD em tempo real',
  },
  health: {
    name: 'Saúde & Hospitais',
    icon: '🏥',
    frameworks: 'LGPD (Dados Sensíveis) • HIPAA • ISO/IEC 27001',
    risks: 'Ransomware paralisando prontuários, vazamento de dados clínicos e dispositivos IoMT expostos.',
    value: 'Backups imutáveis Fernet AES com verificação de integridade, descoberta CTEM contínua e treinamentos anti-phishing na Panthera Academy.',
    kpi: 'RTO/RPO auditáveis • Proteção anti-ransomware WORM',
  },
  retail: {
    name: 'Varejo & E-commerce',
    icon: '🛒',
    frameworks: 'PCI-DSS 4.0 • LGPD • NIST CSF 2.0',
    risks: 'Ataques a APIs de checkout, credential stuffing, bots e indisponibilidade em picos (Black Friday).',
    value: 'SASE/SSE em borda, DevSecOps Shift-Left com Auto-Fix de SQLi/XSS/Secrets e geração automática de tickets ITSM para engenharia.',
    kpi: '0 vazamentos de chaves • Correção de código automatizada',
  },
  industry: {
    name: 'Indústria, Energia & OT/ICS',
    icon: '⚡',
    frameworks: 'IEC 62443 • NIS2 • ISO/IEC 27001',
    risks: 'Propagação lateral TI→OT, falhas em sistemas legados e paradas fabris por ransomware.',
    value: 'Zero Trust com microsegmentação, descoberta híbrida (On-Prem/VMware/Proxmox/Edge) e Panic Lockdown para contenção imediata.',
    kpi: 'Visibilidade TI/OT/Edge em um único mapa orbital',
  },
  gov: {
    name: 'Setor Público & Governo',
    icon: '🏛️',
    frameworks: 'LGPD • NIST CSF 2.0 • PQC FIPS 203/204/205',
    risks: 'Exposição de dados de cidadãos, ataques APT persistentes e obsolescência criptográfica.',
    value: 'Auditoria SHA-256 anti-adulteração, segregação rígida de funções (SoD), software aberto MIT sem lock-in e inventário PQC.',
    kpi: 'Transparência auditável • Independência de fornecedor',
  },
  tech: {
    name: 'Tecnologia & SaaS',
    icon: '💻',
    frameworks: 'SOC 2 Type II • ISO 27001 • OWASP ASVS / LLM Top 10',
    risks: 'Supply-chain (SCA/SBOM), segredos hardcoded, vulnerabilidades em K8s e prompt injection em LLMs.',
    value: 'Estúdio Dev Auto-Fix com Unified Diff, AI Agent Guardrails, descoberta AWS/Azure/GCP/Kubernetes e agentes DevSecOps autônomos.',
    kpi: 'Shift-Left real • 4 agentes dedicados para desenvolvedores',
  },
  telecom: {
    name: 'Telecom & Infraestrutura Crítica',
    icon: '📡',
    frameworks: 'NIS2 • DORA • Zero Trust Architecture',
    risks: 'Ataques DDoS, comprometimento de identidades de máquina/APIs e latência em PoPs distribuídos.',
    value: 'Monitoramento SASE/Edge com roteamento automático de tickets, 30+ conectores OCSF v1.2 e mapa interativo de volume trafegado.',
    kpi: 'Correlação multi-fornecedor • Alertas SLA automáticos',
  },
  agro: {
    name: 'Logística & Agronegócio',
    icon: '🚜',
    frameworks: 'LGPD • ISO 27001 • NIST CSF 2.0',
    risks: 'Ransomware em centros de distribuição, fraudes em ERP/WMS e sites remotos com conectividade híbrida.',
    value: 'SASE para filiais remotas, triagem N1 automatizada via agentes ITSM, simulações de phishing e recuperação de desastres validada.',
    kpi: 'Operação contínua multi-unidade sem sobrecarregar TI',
  },
};

async function openExecutiveShowcase() {
  state.showcaseSlide = 0;
  openModal('modal-executive-showcase');
  const [sumR, vaultR, agR, repR] = await Promise.all([
    apiFetch('/dashboard/summary'),
    apiFetch('/vault/posture'),
    apiFetch('/agents/'),
    apiFetch('/reports/catalog'),
  ]);
  state.showcaseLive = {
    summary: sumR.ok ? await sumR.json() : state.lastSummary,
    vault: vaultR.ok ? await vaultR.json() : null,
    agents: agR.ok ? (await agR.json()).length : 18,
    reports: repR.ok ? (await repR.json()).total : 32,
  };
  renderShowcaseSlide();
}

function stepShowcaseSlide(delta) {
  state.showcaseSlide = Math.max(0, Math.min(5, state.showcaseSlide + delta));
  renderShowcaseSlide();
}

function goShowcaseSlide(idx) {
  state.showcaseSlide = idx;
  renderShowcaseSlide();
}

function selectShowcaseIndustry(key) {
  state.showcaseIndustry = key;
  renderShowcaseSlide();
}

document.addEventListener('keydown', (ev) => {
  const modal = document.getElementById('modal-executive-showcase');
  if (!modal || modal.classList.contains('hidden')) return;
  if (ev.key === 'ArrowRight') stepShowcaseSlide(1);
  if (ev.key === 'ArrowLeft') stepShowcaseSlide(-1);
});

function renderShowcaseSlide() {
  const body = document.getElementById('showcase-body');
  const counter = document.getElementById('showcase-slide-counter');
  const dots = document.getElementById('showcase-dots');
  const prevBtn = document.getElementById('showcase-prev-btn');
  const nextBtn = document.getElementById('showcase-next-btn');
  if (!body) return;

  const s = state.showcaseLive?.summary || state.lastSummary || {};
  const v = state.showcaseLive?.vault || {};
  const agentsCnt = state.showcaseLive?.agents || 18;
  const reportsCnt = state.showcaseLive?.reports || 32;
  const idx = state.showcaseSlide;

  if (counter) counter.textContent = `Slide ${idx + 1} / 6`;
  if (prevBtn) prevBtn.disabled = idx === 0;
  if (nextBtn) nextBtn.textContent = idx === 5 ? 'Concluir ✓' : 'Próximo →';
  if (nextBtn) nextBtn.onclick = idx === 5 ? () => closeModal('modal-executive-showcase') : () => stepShowcaseSlide(1);
  if (dots) {
    dots.innerHTML = [0, 1, 2, 3, 4, 5].map(i => `
      <button type="button" onclick="goShowcaseSlide(${i})" class="h-2 rounded-full transition-all ${i === idx ? 'w-7 bg-amber-400' : 'w-2 bg-gray-700 hover:bg-gray-500'}" aria-label="Slide ${i + 1}"></button>
    `).join('');
  }

  const jumpBtn = (tab, lbl) => `<button type="button" onclick="closeModal('modal-executive-showcase'); switchTab('${tab}')" class="px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/30 border border-amber-500/40 text-amber-300 text-xs font-bold">${lbl}</button>`;

  const slides = [
    // Slide 1: Vision & Live KPIs
    `
      <div class="text-center space-y-3 py-2 motion-pop">
        <span class="px-3 py-1 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-300 text-[11px] font-bold uppercase tracking-wider">Plataforma Operacional de Cibersegurança • MIT License</span>
        <h2 class="text-2xl sm:text-3xl font-extrabold text-white leading-tight">Segurança Unificada, Autônoma e Auditável em <span class="text-amber-400">Um Único Cockpit</span></h2>
        <p class="text-sm text-gray-300 max-w-2xl mx-auto">A <b>Panthera onca</b> substitui silos desconectados por uma malha colaborativa CSMA — unindo prevenção, detecção, resposta automatizada, ITSM, conformidade regulatória e capacitação.</p>
      </div>
      <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-center motion-stagger">
        ${[
          ['Postura CSMA', `${s.overall_security_posture_score ?? '--'}%`, 'amber'],
          ['Conectores', s.connected_tools_count ?? '30', 'blue'],
          ['Agentes IA', agentsCnt, 'emerald'],
          ['Relatórios', reportsCnt, 'purple'],
          ['Academia', '10 cursos', 'cyan'],
          ['Blindagem', `${v.hardening_score_pct ?? '88.9'}%`, 'pink'],
        ].map(([l, val, c]) => `
          <div class="p-3.5 rounded-xl bg-gray-950/90 border border-gray-800">
            <div class="text-2xl font-extrabold text-${c}-400">${escapeHtml(val)}</div>
            <div class="text-[10px] text-gray-400 uppercase font-semibold mt-1">${escapeHtml(l)}</div>
          </div>
        `).join('')}
      </div>
      <div class="flex flex-wrap justify-center gap-2 pt-2">
        ${jumpBtn('cockpit', 'Ver Cockpit Geral →')}
        ${jumpBtn('mesh', 'Explorar Mapa CSMA →')}
        ${jumpBtn('academy', 'Panthera Academy →')}
        ${jumpBtn('resilience', 'Cofre & Resiliência →')}
        ${jumpBtn('reports', 'Ver 32 Relatórios →')}
      </div>
    `,
    // Slide 2: 9 Strategic Criteria
    `
      <div class="space-y-1">
        <span class="text-[11px] font-bold text-emerald-400 uppercase">Arquitetura Moderna</span>
        <h2 class="text-xl font-extrabold text-white">Atendimento Completo aos 9 Critérios de Cibersegurança</h2>
        <p class="text-xs text-gray-400">Cada pilar opera integrado em tempo real com ingestão universal (JSON, SARIF, CycloneDX SBOM, STIX 2.1 e CSV).</p>
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs motion-stagger">
        ${[
          ['Zero Trust', 'Validação contínua de identidade, contexto, Passkey FIDO2 e saúde do dispositivo.', 'arch'],
          ['Malha CSMA', '4 camadas interoperáveis (Identity Fabric, OCSF v1.2, OPA/Rego e SOAR).', 'csma'],
          ['SASE & SSE', 'Convergência SD-WAN, FWaaS, SWG, CASB e ZTNA com monitoramento de latência.', 'sase'],
          ['DevSecOps', 'Shift-Left com SAST, SCA/SBOM, Containers, IaC e gates CI/CD automáticos.', 'sase'],
          ['CTEM (5 Etapas)', 'Scoping → Discovery → Prioritization → Validation → Mobilization (CISA KEV/EPSS).', 'red'],
          ['XDR & SOAR', 'Correlação multi-domínio e playbooks automáticos de contenção sub-5s.', 'blue'],
          ['ITDR', 'Proteção contra roubo de credenciais humanas, APIs, bots e agentes IA.', 'csma'],
          ['NIST / ISO / DORA / LGPD', 'GRC, Risk Register e matriz de conformidade executiva exportável.', 'grc'],
          ['Panthera Academy', '10 cursos executáveis, quizzes no servidor, certificados PDF e campanhas anti-phishing.', 'academy'],
        ].map(([t, d, tab]) => `
          <button type="button" onclick="closeModal('modal-executive-showcase'); switchTab('${tab}')" class="text-left p-3.5 rounded-xl bg-gray-950/90 border border-gray-800 hover:border-amber-500/50 transition space-y-1">
            <div class="font-bold text-amber-300">${t}</div>
            <div class="text-[11px] text-gray-300">${d}</div>
          </button>
        `).join('')}
      </div>
    `,
    // Slide 3: Autonomous Agents, Code Auto-Fix & ITSM
    `
      <div class="space-y-1">
        <span class="text-[11px] font-bold text-amber-400 uppercase">Automação Real</span>
        <h2 class="text-xl font-extrabold text-white">27 Agentes & Operadores Autônomos, Auto-Fix de Código & ITSM Inteligente</h2>
      </div>
      <div class="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs motion-stagger">
        <div class="p-4 rounded-xl bg-gray-950/90 border border-amber-500/30 space-y-2">
          <div class="text-sm font-bold text-amber-400">🛡️ 13 Agentes de Segurança</div>
          <p class="text-gray-300">GRC/LGPD, Blue Team/SOAR, ITDR/CAEP, Red Team/CTEM, Zero Trust/SASE, DevSecOps, AI/PQC, Resiliência, Sentinela Regulatório, SBOM Assinado, CUI/ITAR, Threat Hunt e Auditor Universal de Ativos.</p>
          ${jumpBtn('agents', 'Abrir Agentes →')}
        </div>
        <div class="p-4 rounded-xl bg-gray-950/90 border border-pink-500/30 space-y-2">
          <div class="text-sm font-bold text-pink-400">🎫 6 Agentes ITSM / Time de TI</div>
          <p class="text-gray-300">Triagem N1, IAM/Acessos, Infra/SRE, Redes/SASE, CAB/Patches e SLA Guardian + <b>geração automática de tickets e playbooks de resolução</b>.</p>
          ${jumpBtn('itsm', 'Abrir ITSM →')}
        </div>
        <div class="p-4 rounded-xl bg-gray-950/90 border border-cyan-500/30 space-y-2">
          <div class="text-sm font-bold text-cyan-400">💻 4 Agentes Dev & Auto-Fix</div>
          <p class="text-gray-300">Scanner SAST/OWASP para Python, JS/TS e Dockerfile com <b>correção automática, Unified Diff</b> e abertura de tickets Jira.</p>
          ${jumpBtn('agents', 'Estúdio Auto-Fix →')}
        </div>
      </div>
      <div class="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-200 flex flex-wrap items-center justify-between gap-2">
        <span><b>Copilot IA com Guardrail:</b> consulta dados ao vivo, bloqueia prompt injection e aciona orquestração dos 18 agentes por linguagem natural.</span>
        <button type="button" onclick="closeModal('modal-executive-showcase'); toggleCopilotDrawer(true)" class="px-3 py-1 bg-emerald-600 hover:bg-emerald-500 text-white font-bold rounded-lg">Abrir Copilot</button>
      </div>
    `,
    // Slide 4: Universal Discovery & Interactive Map
    `
      <div class="space-y-1">
        <span class="text-[11px] font-bold text-cyan-400 uppercase">Visibilidade Total</span>
        <h2 class="text-xl font-extrabold text-white">Qualquer Hyperscaler, Qualquer Infraestrutura & Mapa Vivo 360°</h2>
      </div>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs motion-stagger">
        <div class="p-4 rounded-xl bg-gray-950/90 border border-cyan-500/30 space-y-2.5">
          <div class="text-sm font-bold text-cyan-300">☁️ Descoberta Universal (14 Perfis)</div>
          <p class="text-gray-300">AWS, Azure, GCP, OCI, IBM, Alibaba, Kubernetes, Docker/OpenShift, VMware vSphere, Proxmox/KVM, On-Prem/AD, Firewalls/Edge, SaaS/IdP e Databases.</p>
          <p class="text-gray-400">Popula automaticamente CTEM, Identity Fabric (CIEM), inventário PQC e telemetria OCSF v1.2.</p>
          ${jumpBtn('connectors', 'Abrir Descoberta →')}
        </div>
        <div class="p-4 rounded-xl bg-gray-950/90 border border-amber-500/30 space-y-2.5">
          <div class="text-sm font-bold text-amber-300">🕸️ Mapa Orbital Interativo CSMA</div>
          <p class="text-gray-300">Pan, zoom, nós arrastáveis, distribuição proporcional em 360°, ondas de sonar, radar rotativo e pacotes luminosos.</p>
          <p class="text-gray-400">Adicione/remova conectores direto do mapa e monitore volume trafegado, Top Talker e latência em tempo real.</p>
          ${jumpBtn('mesh', 'Abrir Mapa Vivo →')}
        </div>
      </div>
      <div class="p-3.5 rounded-xl bg-gray-950 border border-gray-800 text-xs text-gray-300">
        <b>Assistente de Conectores em 3 Passos:</b> 12 templates prontos (CrowdStrike, Sentinel, Wazuh, Cloudflare, Entra, Splunk, OpenCTI, Trivy, Qualys, ServiceNow...) com mapeamento visual para <b>OCSF v1.2</b>.
      </div>
    `,
    // Slide 5: Hardening, Break-the-Glass & Resilience
    `
      <div class="space-y-1">
        <span class="text-[11px] font-bold text-red-400 uppercase">Defesa em Profundidade</span>
        <h2 class="text-xl font-extrabold text-white">Blindagem, Break-the-Glass & Resiliência Operacional</h2>
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs motion-stagger">
        ${[
          ['Banco Endurecido', 'SQLite WAL, synchronous=FULL, foreign_keys=ON, secure_delete=ON e permissão 0o600 no arquivo.', 'emerald'],
          ['Cofre de Backups Imutáveis', 'Snapshots atômicos criptografados com Fernet (AES-128-CBC + HMAC-SHA256) e verificação real de 1 bit.', 'cyan'],
          ['Break-the-Glass Auditado', 'Acesso emergencial com TTL (5–120 min), justificativa obrigatória, token único SHA-256 e alerta executivo.', 'red'],
          ['Panic Lockdown (Kill-Switch)', 'Pausa imediatamente todos os 18 agentes autônomos e revoga sessões BTG em incidentes extremos.', 'amber'],
          ['Trilha SHA-256 Imutável', 'Encadeamento criptográfico verificável contra adulteração em todas as operações críticas.', 'purple'],
          ['Segregação de Funções (SoD)', '8 papéis RBAC independentes com auditoria automática de conflitos (0 conflitos ativos).', 'blue'],
        ].map(([t, d, c]) => `
          <div class="p-3.5 rounded-xl bg-gray-950/90 border border-${c}-500/30 space-y-1">
            <div class="font-bold text-${c}-400">${t}</div>
            <div class="text-gray-300 text-[11px]">${d}</div>
          </div>
        `).join('')}
      </div>
      <div class="flex flex-wrap gap-2">
        ${jumpBtn('resilience', 'Abrir Cofre & Break-the-Glass →')}
        ${jumpBtn('audit', 'Verificar Cadeia SHA-256 →')}
        ${jumpBtn('iam', 'Matriz SoD →')}
      </div>
    `,
    // Slide 6: Industries & Sectors Value Matrix
    (() => {
      const ind = SHOWCASE_INDUSTRIES[state.showcaseIndustry] || SHOWCASE_INDUSTRIES.finance;
      return `
        <div class="space-y-1">
          <span class="text-[11px] font-bold text-amber-400 uppercase">Versatilidade Multissetorial</span>
          <h2 class="text-xl font-extrabold text-white">Benefícios e Visibilidade para Todo Tipo de Indústria</h2>
        </div>
        <div class="flex flex-wrap gap-1.5 text-xs">
          ${Object.entries(SHOWCASE_INDUSTRIES).map(([k, info]) => `
            <button type="button" onclick="selectShowcaseIndustry('${k}')" class="px-2.5 py-1.5 rounded-full font-semibold transition ${k === state.showcaseIndustry ? 'bg-amber-500 text-black font-bold' : 'bg-gray-800 text-gray-300 hover:bg-gray-700'}">
              ${info.icon} ${escapeHtml(info.name.split(' & ')[0])}
            </button>
          `).join('')}
        </div>
        <div class="p-5 rounded-2xl bg-gray-950/95 border border-amber-500/35 space-y-3 text-xs motion-pop">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="text-lg font-extrabold text-white">${ind.icon} ${escapeHtml(ind.name)}</div>
            <span class="px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[10px] font-bold">${escapeHtml(ind.kpi)}</span>
          </div>
          <div class="text-[11px] font-mono text-amber-300">${escapeHtml(ind.frameworks)}</div>
          <div class="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2">
            <div class="p-3 rounded-xl bg-red-950/25 border border-red-500/25 space-y-1">
              <div class="font-bold text-red-300">Desafios & Riscos Críticos</div>
              <p class="text-gray-300">${escapeHtml(ind.risks)}</p>
            </div>
            <div class="p-3 rounded-xl bg-emerald-950/25 border border-emerald-500/25 space-y-1">
              <div class="font-bold text-emerald-300">Como a Panthera onca Entrega Valor</div>
              <p class="text-gray-200">${escapeHtml(ind.value)}</p>
            </div>
          </div>
        </div>
        <div class="flex flex-wrap items-center justify-between gap-2 text-[11px] text-gray-400">
          <span>🌐 PT-BR / EN-US / ES-ES • Fuso horário dinâmico • 32 relatórios em CSV/JSON/MD/HTML-PDF • 10 cursos Academy</span>
          ${jumpBtn('reports', 'Exportar Relatório Executivo →')}
        </div>
      `;
    })(),
  ];

  body.innerHTML = slides[idx] || slides[0];
  if (typeof applyTranslations === 'function') applyTranslations();
}

/* ---------- Multi-Company Portfolio, Sector Specialization & Full 8-Domain Ops Visibility ---------- */
async function loadOrgContextSelector() {
  const [orgsRes, secRes] = await Promise.all([
    apiFetch('/organizations/'),
    apiFetch('/organizations/sectors'),
  ]);
  if (orgsRes.ok) {
    state.organizations = await orgsRes.json();
    const sel = document.getElementById('org-context-selector');
    if (sel) {
      const current = state.activeOrgCode && state.organizations.some(o => o.org_code === state.activeOrgCode)
        ? state.activeOrgCode
        : '';
      state.activeOrgCode = current;
      sel.innerHTML = `<option value="" class="bg-gray-900 text-white">🌐 Portfólio (${state.organizations.length})</option>` +
        state.organizations.map(o => `<option value="${escapeHtml(o.org_code)}" class="bg-gray-900 text-white">${escapeHtml(o.sector_icon)} ${escapeHtml(o.name)}</option>`).join('');
      sel.value = current;
    }
  }
  if (secRes.ok) {
    const data = await secRes.json();
    state.sectorProfiles = data.sectors || [];
    state.entityCategories = data.categories || [];
  }
  renderActiveOrgBanner();
}

function selectActiveOrganization(orgCode) {
  state.activeOrgCode = orgCode || '';
  localStorage.setItem('panthera_org_code', state.activeOrgCode);
  const sel = document.getElementById('org-context-selector');
  if (sel) sel.value = state.activeOrgCode;
  renderActiveOrgBanner();
  loadFullOperationsVisibility();
  const org = state.organizations.find(o => o.org_code === state.activeOrgCode);
  showToast(
    org ? `Escopo ativo: ${org.name} (${org.sector_name})` : 'Escopo consolidado: Todas as empresas e entidades',
    'info'
  );
  if (state.activeTab === 'orgs') loadOrgsTab();
  if (state.activeTab === 'spatial') loadSpatialTab();
}

function renderActiveOrgBanner() {
  const banner = document.getElementById('active-org-banner');
  if (!banner) return;
  if (!state.activeOrgCode) {
    if (!state.organizations.length) { banner.classList.add('hidden'); return; }
    const cats = new Set(state.organizations.map(o => o.entity_category)).size;
    banner.classList.remove('hidden');
    banner.innerHTML = `
      <div class="flex flex-wrap items-center gap-2">
        <span class="px-2 py-0.5 rounded-full bg-amber-500/20 text-amber-300 font-bold text-[10px]">VISÃO CONSOLIDADA</span>
        <span class="text-white font-semibold">${state.organizations.length} entidades ativas em ${cats} categorias (Corporativo, Governo, ONGs, Universidades, Escolas)</span>
      </div>
      <div class="flex items-center gap-2">
        <button type="button" onclick="switchTab('orgs')" class="px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 font-semibold">Gerenciar Portfólio →</button>
      </div>
    `;
    return;
  }
  const org = state.organizations.find(o => o.org_code === state.activeOrgCode);
  if (!org) { banner.classList.add('hidden'); return; }
  banner.classList.remove('hidden');
  banner.innerHTML = `
    <div class="flex flex-wrap items-center gap-2">
      <span class="text-lg">${escapeHtml(org.sector_icon)}</span>
      <div>
        <div class="flex flex-wrap items-center gap-2">
          <span class="font-bold text-white">${escapeHtml(org.name)}</span>
          <span class="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[10px] font-bold">${escapeHtml(org.entity_category_label)}</span>
          <span class="px-2 py-0.5 rounded bg-gray-800 text-amber-300 text-[10px] font-mono">${escapeHtml(org.adoption_status)}</span>
        </div>
        <div class="text-[11px] text-gray-400">Setor: <b class="text-gray-200">${escapeHtml(org.sector_name)}</b> • Frameworks: ${escapeHtml((org.primary_frameworks || []).join(', '))} • DPO: ${escapeHtml(org.dpo_contact || '—')}</div>
      </div>
    </div>
    <div class="flex flex-wrap gap-1.5">
      <button type="button" onclick="openAdoptionPlan('${escapeJsAttr(org.org_code)}')" class="px-2.5 py-1 rounded-lg bg-emerald-600/25 hover:bg-emerald-600/40 border border-emerald-500/40 text-emerald-200 font-semibold">Plano 90 Dias</button>
      <button type="button" onclick="applyOrgSpecialization('${escapeJsAttr(org.org_code)}')" class="px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/35 border border-amber-500/40 text-amber-200 font-semibold">Especializar</button>
      <button type="button" onclick="selectActiveOrganization('')" class="px-2.5 py-1 rounded-lg bg-gray-800 hover:bg-gray-700 text-gray-300">Ver Todas</button>
    </div>
  `;
}

async function loadFullOperationsVisibility() {
  const panel = document.getElementById('full-ops-visibility-panel');
  if (!panel) return;
  const qs = state.activeOrgCode ? `?org_code=${encodeURIComponent(state.activeOrgCode)}` : '';
  const res = await apiFetch(`/organizations/operations-center${qs}`);
  if (!res.ok) return;
  const d = await res.json();

  const badge = document.getElementById('full-ops-overall-badge');
  if (badge) {
    badge.textContent = `Operação: ${d.overall_operations_score}%`;
    badge.className = `px-2.5 py-1 rounded-full font-bold border ${
      d.overall_operations_score >= 80
        ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300'
        : 'bg-amber-500/15 border-amber-500/35 text-amber-300'
    }`;
  }

  panel.innerHTML = (d.domains || []).map(dom => {
    const stCls = dom.status === 'Healthy'
      ? 'bg-emerald-500/15 text-emerald-300'
      : (dom.status === 'Attention' ? 'bg-amber-500/15 text-amber-300' : 'bg-red-500/20 text-red-300');
    return `
      <button type="button" onclick="switchTab('${escapeJsAttr(dom.tab)}')" class="text-left p-3.5 rounded-xl bg-gray-950/90 border border-gray-800 hover:border-${dom.color}-500/50 transition space-y-2">
        <div class="flex items-center justify-between gap-2">
          <span class="font-bold text-white text-[12px] leading-tight">${escapeHtml(dom.name)}</span>
          <span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold ${stCls}">${escapeHtml(dom.score)}%</span>
        </div>
        <div class="w-full h-1.5 bg-gray-800 rounded-full overflow-hidden">
          <div class="h-full bg-${dom.color}-500" style="width:${Math.min(100, dom.score)}%"></div>
        </div>
        <div class="flex items-center justify-between text-[10.5px]">
          <span class="text-gray-200 font-semibold">${escapeHtml(dom.metric_primary)}</span>
          <span class="font-mono text-gray-500">${escapeHtml(dom.agent)}</span>
        </div>
        <div class="text-[10px] text-gray-400">${escapeHtml(dom.metric_secondary)}</div>
      </button>
    `;
  }).join('');

  const footer = document.getElementById('full-ops-footer-strip');
  if (footer) {
    footer.innerHTML = `
      <div class="flex flex-wrap gap-3">
        <span>${d.audit_chain_valid ? '✅' : '❌'} Cadeia SHA-256: <b class="text-white">${d.audit_records_checked} registros</b></span>
        <span>🔌 Conectores: <b class="text-emerald-400">${d.connectors_online}/${d.connectors_total}</b></span>
        <span>📊 OCSF: <b class="text-blue-300">${d.ocsf_events_count}</b></span>
        <span>⚖️ Conflitos SoD: <b class="${d.sod_conflicts === 0 ? 'text-emerald-400' : 'text-red-400'}">${d.sod_conflicts}</b></span>
      </div>
      <span class="text-amber-300 font-semibold">${d.active_organization ? `Foco: ${escapeHtml(d.active_organization.name)}` : 'Escopo: Portfólio Completo'}</span>
    `;
  }
}

async function loadOrgsTab() {
  if (typeof loadIsicGicsMatrix === 'function') loadIsicGicsMatrix();
  const qs = state.orgFilterCategory ? `?entity_category=${encodeURIComponent(state.orgFilterCategory)}` : '';
  const [portRes, secRes] = await Promise.all([
    apiFetch(`/organizations/portfolio/summary${qs}`),
    apiFetch('/organizations/sectors'),
  ]);

  if (secRes.ok) {
    const sData = await secRes.json();
    state.sectorProfiles = sData.sectors || [];
    state.entityCategories = sData.categories || [];
    const grid = document.getElementById('orgs-sector-catalog-grid');
    if (grid) {
      grid.innerHTML = state.sectorProfiles.map(sp => `
        <div class="p-4 rounded-xl bg-gray-950/90 border border-gray-800 hover:border-amber-500/45 flex flex-col justify-between space-y-2.5 transition">
          <div class="space-y-1.5">
            <div class="flex items-center justify-between gap-2">
              <span class="font-bold text-white text-[13px]">${escapeHtml(sp.icon)} ${escapeHtml(sp.name)}</span>
              <span class="px-1.5 py-0.5 rounded bg-gray-800 text-cyan-300 text-[9.5px] uppercase font-mono">${escapeHtml(sp.entity_category)}</span>
            </div>
            <p class="text-[11px] text-gray-400">${escapeHtml(sp.tagline)}</p>
            <div class="flex flex-wrap gap-1 pt-0.5">
              ${sp.isic_codes ? `<span class="px-1.5 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 text-[9.5px] font-mono font-bold">ISIC ${escapeHtml(sp.isic_codes)}</span>` : ''}
              ${sp.gics_sector ? `<span class="px-1.5 py-0.5 rounded bg-gray-900 border border-gray-700 text-gray-300 text-[9.5px]">${escapeHtml(sp.gics_sector)}</span>` : ''}
              ${(sp.frameworks || []).map(f => `<span class="px-1.5 py-0.5 rounded bg-amber-500/10 border border-amber-500/25 text-amber-300 text-[9.5px] font-semibold">${escapeHtml(f)}</span>`).join('')}
            </div>
            <div class="text-[10.5px] text-gray-400"><b class="text-red-300">Riscos:</b> ${escapeHtml(sp.key_risks)}</div>
            <div class="text-[10px] text-gray-500"><b class="text-emerald-300">Conectores:</b> ${escapeHtml((sp.recommended_connectors || []).join(', '))}</div>
          </div>
          <button type="button" onclick="openAddOrgModal('${escapeJsAttr(sp.sector_key)}')" class="w-full py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500 hover:text-black border border-amber-500/40 text-amber-200 font-bold text-[11px] transition">+ Criar Entidade neste Setor</button>
        </div>
      `).join('');
    }
  }

  if (portRes.ok) {
    const p = await portRes.json();
    const orgs = p.organizations || [];

    if (document.getElementById('orgs-kpi-bar')) {
      renderKpiActionStrip('orgs-kpi-bar', [
        { label: 'Entidades Gerenciadas', value: p.total_organizations, color: 'amber', sub: `${p.categories_covered}/6 categorias • ${p.sectors_covered} setores` },
        { label: 'Postura Média', value: p.avg_posture_score, decimals: 1, suffix: '%', color: p.avg_posture_score >= 78 ? 'emerald' : 'amber', sub: `Compliance ${p.avg_compliance_score}%` },
        { label: 'Endpoints / Usuários', value: p.total_endpoints, color: 'blue', sub: `${Number(p.total_users || 0).toLocaleString()} usuários protegidos` },
        { label: 'Incidentes / CVEs Crít.', value: p.total_active_incidents, color: p.total_active_incidents > 5 ? 'red' : 'emerald', sub: `${p.total_open_critical_cves} CVEs críticas no portfólio`, alert: p.total_open_critical_cves > 10 ? 'warning' : null },
      ]);
    }

    const cntBadge = document.getElementById('orgs-count-badge');
    if (cntBadge) cntBadge.textContent = `${orgs.length} entidade(s) exibida(s)`;

    const hi = document.getElementById('orgs-highlights-panel');
    if (hi) {
      const catRows = Object.values(p.by_category || {}).filter(c => c.count > 0).map(c => `
        <div class="flex items-center justify-between p-2 rounded-lg bg-gray-950 border border-gray-800">
          <span class="text-gray-200">${escapeHtml(c.icon)} ${escapeHtml(c.label)}</span>
          <span class="font-mono text-amber-300 font-bold">${c.count} (${c.avg_posture}%)</span>
        </div>
      `).join('');
      hi.innerHTML = `
        ${p.best_performer ? `<div class="p-3 rounded-xl bg-emerald-950/30 border border-emerald-500/30"><div class="text-[10px] text-emerald-300 uppercase font-bold">Maior Maturidade</div><div class="font-bold text-white mt-0.5">${escapeHtml(p.best_performer.sector_icon)} ${escapeHtml(p.best_performer.name)}</div><div class="text-[11px] text-emerald-400 font-mono">Postura ${p.best_performer.posture_score}% • ${escapeHtml(p.best_performer.adoption_status)}</div></div>` : ''}
        ${p.priority_attention ? `<div class="p-3 rounded-xl bg-amber-950/30 border border-amber-500/30"><div class="text-[10px] text-amber-300 uppercase font-bold">Prioridade de Evolução</div><div class="font-bold text-white mt-0.5">${escapeHtml(p.priority_attention.sector_icon)} ${escapeHtml(p.priority_attention.name)}</div><div class="text-[11px] text-amber-300 font-mono">Postura ${p.priority_attention.posture_score}% • ${p.priority_attention.open_critical_cves} CVEs</div></div>` : ''}
        <div class="space-y-1.5 pt-1">${catRows}</div>
      `;
    }

    const tbody = document.getElementById('orgs-table-body');
    if (tbody) {
      tbody.innerHTML = orgs.map(o => {
        const riskCls = o.risk_level === 'Critical' ? 'bg-red-500/20 text-red-300' : (o.risk_level === 'High' ? 'bg-amber-500/20 text-amber-300' : (o.risk_level === 'Medium' ? 'bg-blue-500/20 text-blue-300' : 'bg-emerald-500/20 text-emerald-300'));
        const isSel = state.activeOrgCode === o.org_code;
        return `
          <tr class="hover:bg-gray-900/60 transition ${isSel ? 'bg-amber-500/5' : ''}">
            <td class="p-2.5">
              <div class="font-bold text-white">${escapeHtml(o.sector_icon)} ${escapeHtml(o.name)}</div>
              <div class="text-[10px] text-gray-400 font-mono">${escapeHtml(o.org_code)} • ${escapeHtml(o.parent_group)}</div>
            </td>
            <td class="p-2.5">
              <div class="text-gray-200 font-medium">${escapeHtml(o.entity_category_label)}</div>
              <div class="text-[10px] text-gray-400">${escapeHtml(o.sector_name)}</div>
              ${o.isic_codes ? `<div class="mt-0.5 inline-flex items-center gap-1"><span class="px-1.5 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/25 text-cyan-300 font-mono text-[9px] font-bold">ISIC ${escapeHtml(o.isic_codes)}</span><span class="text-[9px] text-gray-500 truncate max-w-[140px]" title="${escapeHtml(o.gics_sector || '')}">${escapeHtml(o.gics_sector || '')}</span></div>` : ''}
            </td>
            <td class="p-2.5 min-w-[140px]">
              <div class="flex justify-between text-[10.5px] font-mono"><span class="text-amber-300">${o.posture_score}%</span><span class="text-emerald-400">GRC ${o.compliance_score}%</span></div>
              <div class="w-full h-1.5 bg-gray-800 rounded-full overflow-hidden mt-1">
                <div class="h-full ${o.posture_score >= 80 ? 'bg-emerald-500' : 'bg-amber-500'}" style="width:${Math.min(100, o.posture_score)}%"></div>
              </div>
            </td>
            <td class="p-2.5 font-mono text-[11px]">
              <div>${o.active_incidents_count} inc. / ${o.open_critical_cves} CVEs</div>
              <span class="inline-block mt-0.5 px-1.5 py-0.5 rounded text-[9.5px] font-bold ${riskCls}">${escapeHtml(o.risk_level)}</span>
            </td>
            <td class="p-2.5">
              <span class="px-2 py-0.5 rounded-full bg-gray-800 text-cyan-300 text-[10px] font-bold">${escapeHtml(o.adoption_status)}</span>
              ${o.specialization_applied_count > 0 ? `<div class="text-[9.5px] text-emerald-400 mt-0.5">✓ Especializado (${o.specialization_applied_count}x)</div>` : ''}
            </td>
            <td class="p-2.5 max-w-[180px]">
              <div class="flex flex-wrap gap-1">
                ${(o.primary_frameworks || []).slice(0, 3).map(f => `<span class="px-1.5 py-0.5 rounded bg-gray-900 border border-gray-800 text-[9.5px] text-gray-300">${escapeHtml(f)}</span>`).join('')}
              </div>
            </td>
            <td class="p-2.5 text-right whitespace-nowrap space-x-1">
              <button type="button" onclick="selectActiveOrganization('${escapeJsAttr(o.org_code)}')" class="px-2 py-1 rounded bg-gray-800 hover:bg-gray-700 text-gray-200 text-[10px] font-semibold">${isSel ? 'Ativa' : 'Focar'}</button>
              <button type="button" onclick="applyOrgSpecialization('${escapeJsAttr(o.org_code)}')" class="px-2 py-1 rounded bg-amber-500/20 hover:bg-amber-500 hover:text-black border border-amber-500/40 text-amber-200 text-[10px] font-bold">Especializar</button>
              <button type="button" onclick="openAdoptionPlan('${escapeJsAttr(o.org_code)}')" class="px-2 py-1 rounded bg-emerald-600/25 hover:bg-emerald-600 text-emerald-200 hover:text-white text-[10px] font-semibold">Plano 90d</button>
              <button type="button" onclick="deleteOrganization('${escapeJsAttr(o.org_code)}')" class="px-2 py-1 rounded bg-red-600/15 hover:bg-red-600 text-red-300 hover:text-white text-[10px]" title="Remover entidade">✕</button>
            </td>
          </tr>
        `;
      }).join('') || '<tr><td colspan="7" class="p-4 text-center text-gray-500">Nenhuma entidade encontrada neste filtro.</td></tr>';
    }

    renderOrgsChart(orgs);
  }
  lucide.createIcons();
}

function renderOrgsChart(orgs) {
  const ctx = document.getElementById('orgsPostureChart')?.getContext('2d');
  if (!ctx || typeof Chart === 'undefined') return;
  if (state.charts.orgs) state.charts.orgs.destroy();
  state.charts.orgs = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: orgs.map(o => o.name.length > 22 ? o.name.slice(0, 22) + '…' : o.name),
      datasets: [
        {
          label: t('chartPosture'),
          data: orgs.map(o => o.posture_score),
          backgroundColor: 'rgba(245, 158, 11, 0.78)',
          borderRadius: 6,
        },
        {
          label: t('chartCompliance'),
          data: orgs.map(o => o.compliance_score),
          backgroundColor: 'rgba(16, 185, 129, 0.72)',
          borderRadius: 6,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: { beginAtZero: true, max: 100, grid: { color: 'rgba(255,255,255,0.06)' }, ticks: { color: '#9ca3af', font: { size: 10 } } },
        x: { grid: { display: false }, ticks: { color: '#cbd5e1', font: { size: 10 } } },
      },
      plugins: { legend: { labels: { color: '#e2e8f0', font: { size: 11 } } } },
    },
  });
}

function filterOrganizations(category) {
  state.orgFilterCategory = category;
  document.querySelectorAll('.org-cat-pill').forEach(b => {
    b.className = 'org-cat-pill px-3 py-1 rounded-full bg-gray-800 text-gray-300 hover:bg-gray-700';
  });
  const active = document.getElementById(`org-cat-${category || 'all'}`);
  if (active) active.className = 'org-cat-pill px-3 py-1 rounded-full bg-amber-500 text-black font-bold';
  loadOrgsTab();
}

function openAddOrgModal(preselectSector) {
  if (preselectSector) {
    const secSel = document.getElementById('org-sector');
    const catSel = document.getElementById('org-category');
    if (secSel) secSel.value = preselectSector;
    const sp = state.sectorProfiles.find(s => s.sector_key === preselectSector);
    if (sp && catSel) catSel.value = sp.entity_category;
    const codeEl = document.getElementById('org-code');
    if (codeEl && !codeEl.value) codeEl.value = `ORG-${preselectSector.slice(0, 3).toUpperCase()}-${String(state.organizations.length + 1).padStart(2, '0')}`;
  }
  openModal('modal-add-org');
}

async function submitAddOrganization(e) {
  e.preventDefault();
  const payload = {
    org_code: document.getElementById('org-code').value.trim().toUpperCase(),
    name: document.getElementById('org-name').value.trim(),
    entity_category: document.getElementById('org-category').value,
    sector_key: document.getElementById('org-sector').value,
    parent_group: document.getElementById('org-group').value.trim() || 'Portfólio Principal',
    endpoints_count: Number(document.getElementById('org-endpoints').value || 0),
    users_count: Number(document.getElementById('org-users').value || 0),
    dpo_contact: document.getElementById('org-dpo').value.trim() || null,
    security_lead: document.getElementById('org-lead').value.trim() || null,
    adoption_status: document.getElementById('org-adoption').value,
    risk_level: document.getElementById('org-risk').value,
    country: document.getElementById('org-country').value.trim() || 'Brasil',
    notes: document.getElementById('org-notes').value.trim() || null,
    auto_apply_specialization: document.getElementById('org-auto-spec').checked,
  };
  const res = await apiFetch('/organizations/', { method: 'POST', body: JSON.stringify(payload) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(data.detail || 'Erro ao cadastrar entidade.', 'error');
  const sp = data.specialization;
  showToast(
    sp
      ? `${payload.name} criada! +${sp.controls_created} controles, +${sp.risks_created} riscos e +${sp.ctem_assets_created} ativos CTEM provisionados.`
      : `${payload.name} adicionada ao portfólio.`,
    'success'
  );
  closeModal('modal-add-org');
  e.target.reset();
  await loadOrgContextSelector();
  loadOrgsTab();
}

async function applyOrgSpecialization(orgCode) {
  const res = await apiFetch(`/organizations/${encodeURIComponent(orgCode)}/apply-specialization`, { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao aplicar especialização.', 'error');
  if (d.already_provisioned) {
    showToast(`Especialização ${d.sector_name} já estava provisionada para ${orgCode}.`, 'info');
  } else {
    showToast(`Especialização ${d.sector_name} aplicada: +${d.controls_created} GRC, +${d.risks_created} riscos, +${d.ctem_assets_created} CTEM!`, 'success');
  }
  await loadOrgContextSelector();
  if (state.activeTab === 'orgs') loadOrgsTab();
  if (state.activeTab === 'spatial') loadSpatialTab();
}

async function openAdoptionPlan(orgCode) {
  const res = await apiFetch(`/organizations/${encodeURIComponent(orgCode)}/adoption-plan`);
  if (!res.ok) return showToast('Erro ao carregar plano de adoção.', 'error');
  const p = await res.json();
  document.getElementById('adopt-modal-title').textContent = `Plano de Adoção (90 Dias) — ${p.name}`;
  document.getElementById('adopt-modal-sub').textContent = `${p.entity_category_label} • ${p.sector_name} • ${p.budget_profile}`;
  document.getElementById('adopt-modal-body').innerHTML = `
    <div class="p-3.5 rounded-xl bg-gray-950 border border-gray-800 space-y-2">
      <div class="text-emerald-300 font-semibold">${escapeHtml(p.strategic_focus)}</div>
      <div class="flex flex-wrap gap-1.5">
        ${(p.frameworks || []).map(f => `<span class="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 text-[10px] font-bold">${escapeHtml(f)}</span>`).join('')}
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] pt-1">
        <div><b class="text-gray-300">Conectores Recomendados:</b> <span class="text-cyan-300">${escapeHtml((p.recommended_connectors || []).join(', '))}</span></div>
        <div><b class="text-gray-300">KPIs em Foco:</b> <span class="text-amber-300">${escapeHtml((p.kpis_focus || []).join(' • '))}</span></div>
      </div>
      <div class="text-[11px] text-gray-400"><b class="text-indigo-300">Trilha Panthera Academy:</b> ${escapeHtml(p.academy_focus)}</div>
    </div>
    <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
      ${(p.roadmap_90_days || []).map((ph, i) => `
        <div class="p-3.5 rounded-xl bg-gray-950/90 border ${i === 0 ? 'border-amber-500/35' : (i === 1 ? 'border-blue-500/35' : 'border-emerald-500/35')} space-y-2">
          <div class="font-bold text-white text-[12px]">${escapeHtml(ph.phase)}</div>
          <ul class="space-y-1.5 text-[11px] text-gray-300">
            ${(ph.steps || []).map(st => `<li class="flex gap-1.5"><span class="text-amber-400">▸</span><span>${escapeHtml(st)}</span></li>`).join('')}
          </ul>
        </div>
      `).join('')}
    </div>
    <div class="flex flex-wrap justify-end gap-2 pt-2 border-t border-gray-800">
      <button type="button" onclick="applyOrgSpecialization('${escapeJsAttr(p.org_code)}')" class="px-3.5 py-2 bg-amber-500 hover:bg-amber-400 text-black font-bold rounded-lg">Aplicar Especialização Agora</button>
      <button type="button" onclick="closeModal('modal-adoption-plan')" class="px-3.5 py-2 bg-gray-800 hover:bg-gray-700 text-gray-200 rounded-lg font-semibold">Fechar</button>
    </div>
  `;
  openModal('modal-adoption-plan');
}

async function deleteOrganization(orgCode) {
  const res = await apiFetch(`/organizations/${encodeURIComponent(orgCode)}`, { method: 'DELETE' });
  if (!res.ok) {
    const d = await res.json().catch(() => ({}));
    return showToast(d.detail || 'Sem permissão ou erro ao remover entidade.', 'error');
  }
  if (state.activeOrgCode === orgCode) state.activeOrgCode = '';
  showToast(`Entidade ${orgCode} removida do portfólio.`, 'info');
  await loadOrgContextSelector();
  loadOrgsTab();
}

/* ---------- Spatial Command Wall (XR / Hybrid SOC) ---------- */
const spatialState = {
  mode: 'hybrid',
  cards: [],
  cardTransforms: {}, // card_id -> { x, y, scale, z, dismissed }
  zTop: 10,
  frames: [],
  frameIdx: 0,
  playing: false,
  playTimer: null,
  playSpeedMs: 1200,
  noiseThreshold: 70,
  fatigueSeconds: 0,
  fatigueTimer: null,
  filterDebounce: null,
  camStream: null,
  camLoopId: null,
  prevFrameData: null,
  lastSwipeAt: 0,
  voiceRec: null,
  voiceActive: false,
  selected: null, // { card_id, item_idx, item, card }
  focusedTheme: '',
};

function _startFatigueTimer() {
  if (spatialState.fatigueTimer) return;
  spatialState.fatigueTimer = setInterval(() => {
    if (state.activeTab !== 'spatial') return;
    const isArmHeavy = spatialState.mode === 'gesture' || Boolean(spatialState.camStream);
    if (!isArmHeavy) return;
    spatialState.fatigueSeconds += 1;
    renderSpatialFatigue();
  }, 1000);
}

function renderSpatialFatigue() {
  const lbl = document.getElementById('sp-fatigue-label');
  const bar = document.getElementById('sp-fatigue-bar');
  if (!lbl || !bar) return;
  const s = spatialState.fatigueSeconds;
  const mm = Math.floor(s / 60);
  const ss = String(s % 60).padStart(2, '0');
  const pct = Math.min(100, Math.round((s / 180) * 100));
  let status = 'Confortável';
  let color = 'bg-emerald-500';
  let textCol = 'text-emerald-400';
  if (s >= 120) {
    status = 'Fadiga Alta — use teclado!';
    color = 'bg-red-500';
    textCol = 'text-red-400';
  } else if (s >= 60) {
    status = 'Atenção (Gorilla Arm)';
    color = 'bg-amber-500';
    textCol = 'text-amber-300';
  }
  lbl.textContent = `${mm}m ${ss}s • ${status}`;
  lbl.className = `font-mono ${textCol}`;
  bar.style.width = `${Math.max(8, pct)}%`;
  bar.className = `h-full transition-all ${color}`;
}

function resetSpatialFatigue() {
  spatialState.fatigueSeconds = 0;
  renderSpatialFatigue();
  showToast('Pausa ergonômica registrada — monitor Gorilla Arm zerado.', 'info');
}

function setSpatialMode(mode) {
  spatialState.mode = mode;
  document.querySelectorAll('.sp-mode-btn').forEach(b => {
    b.className = 'sp-mode-btn px-2.5 py-1.5 rounded-lg bg-gray-800 hover:bg-gray-700 text-gray-200 font-semibold';
  });
  const active = document.getElementById(`sp-mode-${mode}`);
  if (active) active.className = 'sp-mode-btn px-2.5 py-1.5 rounded-lg bg-amber-500 text-black font-bold';
  const labelMap = {
    hybrid: 'Modo Híbrido: gestos/toque para explorar + atalhos de teclado para precisão.',
    gesture: 'Modo Gestos/XR ativo — monitor Gorilla Arm em contagem.',
    keyboard: 'Modo Precisão (Teclado): use ←/→, Space, G, F, S, R e D.',
  };
  showToast(labelMap[mode] || mode, 'info');
  renderSpatialFatigue();
}

function updateSpatialNoiseThreshold(val) {
  spatialState.noiseThreshold = Number(val || 70);
  const lbl = document.getElementById('sp-noise-label');
  if (lbl) lbl.textContent = `${spatialState.noiseThreshold}%`;
  applySpatialFiltersDebounced();
}

async function loadSpatialTab() {
  _startFatigueTimer();
  const [boardRes, corrRes] = await Promise.all([
    apiFetch('/spatial/board'),
    apiFetch('/spatial/correlation'),
  ]);

  if (boardRes.ok) {
    const b = await boardRes.json();
    spatialState.cards = b.cards || [];
    // Initialize default layout only once
    if (Object.keys(spatialState.cardTransforms).length === 0) {
      arrangeSpatialCards('grid', true);
    }
    renderSpatialCards();
  }

  if (corrRes.ok) {
    const c = await corrRes.json();
    const notice = document.getElementById('sp-ethics-notice');
    if (notice) notice.textContent = c.privacy_notice || '';
    const pGrid = document.getElementById('sp-predictions-grid');
    if (pGrid) {
      pGrid.innerHTML = (c.predictions || []).map(p => `
        <div class="p-3.5 rounded-xl bg-gray-950/90 border border-cyan-500/30 space-y-2 flex flex-col justify-between">
          <div class="space-y-1.5">
            <div class="flex items-center justify-between gap-2">
              <span class="px-1.5 py-0.5 rounded bg-cyan-500/20 text-cyan-300 text-[9.5px] font-bold">Conf. ${escapeHtml(p.confidence_pct)}%</span>
              <span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold ${p.severity === 'Critical' ? 'bg-red-500/20 text-red-300' : (p.severity === 'High' ? 'bg-amber-500/20 text-amber-300' : 'bg-blue-500/20 text-blue-300')}">${escapeHtml(p.severity)}</span>
            </div>
            <div class="font-bold text-white text-[12px]">${escapeHtml(p.title)}</div>
            <div class="text-[10px] font-mono text-gray-400">Alvo: ${escapeHtml(p.asset_ref)} • ${escapeHtml(p.bias_guardrail_status)}</div>
            <ul class="space-y-0.5 text-[10.5px] text-gray-300 pt-1">
              ${(p.explainability_factors || []).map(f => `<li>• ${escapeHtml(f)}</li>`).join('')}
            </ul>
          </div>
          <div class="pt-2 border-t border-gray-800 flex items-center justify-between gap-2">
            <span class="text-[10px] text-emerald-300 truncate">${escapeHtml(p.recommended_action)}</span>
            <button type="button" onclick="navigateToProducedItem('${escapeJsAttr(p.source_tab || 'cockpit')}', '${escapeJsAttr(p.asset_ref || '')}', 'Pre-Risk')" class="shrink-0 px-2 py-1 rounded bg-amber-500/20 hover:bg-amber-500 hover:text-black text-amber-200 text-[10px] font-bold transition">Revisar →</button>
          </div>
        </div>
      `).join('') || '<div class="text-gray-400">Nenhum alerta preditivo pendente no momento.</div>';
    }
  }

  await applySpatialFilters();
  lucide.createIcons();
}

function applySpatialFiltersDebounced() {
  clearTimeout(spatialState.filterDebounce);
  spatialState.filterDebounce = setTimeout(applySpatialFilters, 180);
}

function clearSpatialFilters() {
  const asset = document.getElementById('sp-flt-asset');
  const prof = document.getElementById('sp-flt-profile');
  const sev = document.getElementById('sp-flt-severity');
  const win = document.getElementById('sp-flt-window');
  const pred = document.getElementById('sp-flt-predictive');
  if (asset) asset.value = '';
  if (prof) prof.value = '';
  if (sev) sev.value = '';
  if (win) win.value = 'all';
  if (pred) pred.checked = false;
  applySpatialFilters();
}

async function applySpatialFilters() {
  const asset = document.getElementById('sp-flt-asset')?.value.trim() || '';
  const profile = document.getElementById('sp-flt-profile')?.value || '';
  const severity = document.getElementById('sp-flt-severity')?.value || '';
  const win = document.getElementById('sp-flt-window')?.value || 'all';
  const predictiveOnly = Boolean(document.getElementById('sp-flt-predictive')?.checked);

  const params = new URLSearchParams({ window: win, limit: '60' });
  if (asset) params.set('asset_query', asset);
  if (profile) params.set('profile', profile);
  if (severity) params.set('severity', severity);
  if (predictiveOnly) {
    params.set('predictive_only', 'true');
    params.set('min_confidence', String(spatialState.noiseThreshold));
  }

  const res = await apiFetch(`/spatial/timeline?${params.toString()}`);
  if (!res.ok) return;
  const data = await res.json();
  spatialState.frames = data.frames || [];
  spatialState.frameIdx = Math.max(0, spatialState.frames.length - 1);

  // Populate profile facet options preserving current choice
  const profSel = document.getElementById('sp-flt-profile');
  if (profSel && profSel.options.length <= 1) {
    const facets = data.facets?.profiles || [];
    profSel.innerHTML = `<option value="">Todos os Perfis</option>` +
      facets.map(p => `<option value="${escapeHtml(p)}">${escapeHtml(p)}</option>`).join('');
    profSel.value = profile;
  }

  const cnt = document.getElementById('sp-match-count');
  if (cnt) cnt.textContent = `${data.total_frames} quadros (${data.predictive_count} Pre-Risk)`;

  const scrubber = document.getElementById('sp-timeline-scrubber');
  if (scrubber) {
    scrubber.max = String(Math.max(0, spatialState.frames.length - 1));
    scrubber.value = String(spatialState.frameIdx);
  }

  renderSpatialCarousel();
  renderActiveSpatialFrame();
  renderSpatialCards(); // Cross-highlight matching items on floating stage
}

function arrangeSpatialCards(preset, silent = false) {
  const stage = document.getElementById('spatial-stage');
  const w = Math.max(700, stage?.clientWidth || 1040);
  const cards = spatialState.cards;
  cards.forEach((c, i) => {
    spatialState.zTop += 1;
    let x = 24;
    let y = 24;
    let scale = 1;
    if (preset === 'grid') {
      const cols = w >= 960 ? 3 : 2;
      const colW = Math.floor((w - 40) / cols);
      x = 20 + (i % cols) * colW;
      y = 20 + Math.floor(i / cols) * 250;
      scale = cols === 3 ? 0.96 : 0.92;
    } else if (preset === 'fan') {
      const span = Math.max(120, w - 340);
      const step = cards.length > 1 ? span / (cards.length - 1) : 0;
      x = 20 + step * i;
      const mid = (cards.length - 1) / 2;
      y = 70 + Math.abs(i - mid) * 28;
      scale = i === Math.floor(mid) ? 1.04 : 0.92;
    } else if (preset === 'stack') {
      x = Math.max(30, Math.round(w / 2 - 165)) + i * 24 - 50;
      y = 55 + i * 22;
      scale = 0.95 + i * 0.015;
    }
    spatialState.cardTransforms[c.card_id] = { x, y, scale, z: spatialState.zTop, dismissed: false };
  });
  if (!silent) {
    renderSpatialCards();
    showToast(`Janelas organizadas em modo ${preset}.`, 'info');
  }
}

function restoreAllSpatialCards() {
  Object.values(spatialState.cardTransforms).forEach(t => { t.dismissed = false; });
  arrangeSpatialCards('grid', true);
  renderSpatialCards();
  showToast('Todas as janelas espaciais restauradas.', 'success');
}

function dismissSpatialCard(cardId) {
  const t = spatialState.cardTransforms[cardId];
  if (!t) return;
  t.dismissed = true;
  renderSpatialCards();
}

function restoreSpatialCard(cardId) {
  const t = spatialState.cardTransforms[cardId];
  if (!t) return;
  t.dismissed = false;
  spatialState.zTop += 1;
  t.z = spatialState.zTop;
  renderSpatialCards();
}

function scaleSpatialCard(cardId, delta) {
  const t = spatialState.cardTransforms[cardId];
  if (!t) return;
  t.scale = Math.max(0.72, Math.min(1.45, Number((t.scale + delta).toFixed(2))));
  const el = document.querySelector(`.spatial-card[data-card-id="${cardId}"]`);
  if (el) el.style.transform = `translate(${t.x}px, ${t.y}px) scale(${t.scale})`;
}

function renderSpatialCards() {
  const stage = document.getElementById('spatial-stage');
  const dock = document.getElementById('sp-dismissed-dock');
  if (!stage) return;

  const assetQ = (document.getElementById('sp-flt-asset')?.value || '').trim().toLowerCase();
  const sevQ = (document.getElementById('sp-flt-severity')?.value || '').trim().toLowerCase();
  const predOnly = Boolean(document.getElementById('sp-flt-predictive')?.checked);

  const dismissed = [];
  stage.innerHTML = spatialState.cards.map(c => {
    const t = spatialState.cardTransforms[c.card_id] || { x: 24, y: 24, scale: 1, z: 10, dismissed: false };
    if (t.dismissed) {
      dismissed.push(c);
      return '';
    }
    const items = (c.items || []).filter(it => {
      if (predOnly && !c.predictive && !it.predictive) return false;
      if (sevQ && (it.severity || '').toLowerCase() !== sevQ) return false;
      if (assetQ && !(
        (it.label || '').toLowerCase().includes(assetQ) ||
        (it.asset || '').toLowerCase().includes(assetQ) ||
        (it.meta || '').toLowerCase().includes(assetQ)
      )) return false;
      return true;
    });
    const isTop = t.z === spatialState.zTop;
    return `
      <div
        class="spatial-card ${isTop ? 'is-active' : ''} ${c.predictive ? 'is-predictive' : ''}"
        data-card-id="${escapeHtml(c.card_id)}"
        style="left:0; top:0; z-index:${t.z}; transform: translate(${t.x}px, ${t.y}px) scale(${t.scale});"
      >
        <div class="px-3 py-2 border-b border-gray-800/90 flex items-center justify-between gap-2 bg-gray-950/60 rounded-t-2xl">
          <div class="flex items-center gap-1.5 min-w-0">
            <span class="w-2 h-2 rounded-full bg-${escapeHtml(c.accent || 'amber')}-400 shrink-0"></span>
            <span class="font-bold text-white text-[11.5px] truncate">${escapeHtml(c.title)}</span>
          </div>
          <div class="flex items-center gap-1 shrink-0 text-[10px]">
            <button type="button" onpointerdown="event.stopPropagation()" onclick="scaleSpatialCard('${escapeJsAttr(c.card_id)}', -0.1)" class="w-5 h-5 rounded bg-gray-800 hover:bg-gray-700 text-gray-200 font-bold" title="Reduzir">−</button>
            <button type="button" onpointerdown="event.stopPropagation()" onclick="scaleSpatialCard('${escapeJsAttr(c.card_id)}', 0.1)" class="w-5 h-5 rounded bg-gray-800 hover:bg-gray-700 text-gray-200 font-bold" title="Ampliar">+</button>
            <button type="button" onpointerdown="event.stopPropagation()" onclick="dismissSpatialCard('${escapeJsAttr(c.card_id)}')" class="w-5 h-5 rounded bg-red-600/25 hover:bg-red-600 text-red-200 hover:text-white font-bold" title="Descartar">✕</button>
          </div>
        </div>
        <div class="p-3 space-y-1.5 text-[10.5px] max-h-48 overflow-y-auto custom-scrollbar">
          ${items.map((it, idx) => {
            const isSel = spatialState.selected && spatialState.selected.card_id === c.card_id && spatialState.selected.item_idx === idx;
            return `
              <button
                type="button"
                onpointerdown="event.stopPropagation()"
                onclick="selectSpatialItem('${escapeJsAttr(c.card_id)}', ${idx})"
                class="spatial-item ${isSel ? 'is-selected' : ''} p-2 rounded-lg bg-gray-950/80 border border-gray-800/90"
              >
                <div class="flex items-start justify-between gap-1.5">
                  <span class="text-gray-100 font-semibold leading-snug">${escapeHtml(it.label)}</span>
                  ${isSel ? '<span class="text-[9px] text-amber-400 font-bold shrink-0">●</span>' : ''}
                </div>
                <div class="text-[9.5px] text-gray-400 font-mono mt-0.5">${escapeHtml(it.meta)}</div>
              </button>
            `;
          }).join('') || '<div class="text-gray-500 italic py-2">Sem itens para o filtro atual.</div>'}
        </div>
        <div class="px-3 py-1.5 border-t border-gray-800/80 flex items-center justify-between text-[9.5px]">
          <span class="px-1.5 py-0.5 rounded bg-gray-900 text-${escapeHtml(c.accent || 'amber')}-300 font-mono">${items.length}/${(c.items || []).length} itens</span>
          <div class="flex items-center gap-2">
            <button type="button" onpointerdown="event.stopPropagation()" onclick="focusSpatialTheme('${escapeJsAttr(c.card_id)}')" class="text-cyan-300 hover:underline font-semibold">Focar</button>
            <button type="button" onpointerdown="event.stopPropagation()" onclick="switchTab('${escapeJsAttr(c.tab || 'cockpit')}')" class="text-amber-300 hover:underline font-semibold">Abrir aba →</button>
          </div>
        </div>
      </div>
    `;
  }).join('');

  if (dock) {
    dock.innerHTML = dismissed.length
      ? `<span>Descartadas:</span>` + dismissed.map(c => `
          <button type="button" onclick="restoreSpatialCard('${escapeJsAttr(c.card_id)}')" class="px-2 py-0.5 rounded-full bg-gray-800 hover:bg-amber-500 hover:text-black text-amber-300 font-semibold transition">↺ ${escapeHtml(c.title)}</button>
        `).join('')
      : `<span class="text-emerald-400/80">Arraste • Pince/Scroll para escalar • Clique para empilhar</span>`;
  }

  _bindSpatialDirectManipulation();
  renderSpatialThemeActionBar();
}

function focusSpatialTheme(cardId) {
  spatialState.focusedTheme = cardId || '';
  document.querySelectorAll('.sp-theme-pill').forEach(b => {
    b.classList.remove('bg-amber-500', 'text-black', 'font-bold');
    b.classList.add('bg-gray-800');
  });
  const activePill = document.getElementById(cardId ? `sp-theme-${cardId}` : 'sp-theme-all');
  if (activePill) {
    activePill.classList.remove('bg-gray-800');
    activePill.classList.add('bg-amber-500', 'text-black', 'font-bold');
  }
  if (!cardId) {
    spatialState.selected = null;
    arrangeSpatialCards('grid', true);
    renderSpatialCards();
    return;
  }
  const t = spatialState.cardTransforms[cardId];
  const card = spatialState.cards.find(c => c.card_id === cardId);
  if (t && card) {
    t.dismissed = false;
    spatialState.zTop += 1;
    t.z = spatialState.zTop;
    const stage = document.getElementById('spatial-stage');
    const w = Math.max(700, stage?.clientWidth || 1040);
    t.x = Math.round(w / 2 - 160);
    t.y = 72;
    t.scale = 1.12;
    if ((card.items || []).length > 0) {
      spatialState.selected = { card_id: cardId, item_idx: 0, item: card.items[0], card };
    }
    renderSpatialCards();
    showToast(`Tema em foco: ${card.title}`, 'info');
  }
}

function selectSpatialItem(cardId, itemIdx) {
  const card = spatialState.cards.find(c => c.card_id === cardId);
  if (!card) return;
  const item = (card.items || [])[itemIdx];
  if (!item) return;
  const t = spatialState.cardTransforms[cardId];
  if (t) {
    spatialState.zTop += 1;
    t.z = spatialState.zTop;
  }
  spatialState.selected = { card_id: cardId, item_idx: itemIdx, item, card };
  renderSpatialCards();
}

function renderSpatialThemeActionBar() {
  const bar = document.getElementById('sp-theme-action-bar');
  if (!bar) return;
  const sel = spatialState.selected;
  if (!sel || !sel.item || !sel.card) {
    bar.innerHTML = `
      <div class="flex items-center gap-2.5 text-gray-400">
        <span class="text-lg">👆</span>
        <span>Clique ou <b class="text-amber-300">pince no ar</b> qualquer item dentro das janelas acima para selecioná-lo e exibir os <b class="text-white">botões de ação do tema</b>.</span>
      </div>
    `;
    return;
  }

  const { item, card } = sel;
  const theme = item.theme || card.theme || 'prerisk';
  const ref = escapeJsAttr(item.ref_id || item.asset || '');
  const tab = escapeJsAttr(item.source_tab || card.tab || 'cockpit');

  const btn = (label, onClick, cls = 'bg-gray-800 hover:bg-gray-700 text-gray-200 border-gray-700') =>
    `<button type="button" onclick="${onClick}" class="sp-theme-action-btn px-3 py-1.5 rounded-lg border font-bold text-[11px] transition ${cls}">${label}</button>`;

  let actionsHtml = '';
  if (theme === 'incidents') {
    actionsHtml = [
      btn('🛡️ Conter (SOAR)', `spatialContainIncident('${ref}')`, 'bg-red-600 hover:bg-red-500 text-white border-red-500/60'),
      btn('🎫 Ticket ITSM', `spatialAutoTicket()`, 'bg-pink-600/30 hover:bg-pink-600 text-pink-100 border-pink-500/45'),
      btn('🤖 Agente Blue', `triggerAgentFromStrip('AGT-BLUE-01')`, 'bg-blue-600/30 hover:bg-blue-600 text-blue-100 border-blue-500/45'),
      btn('Abrir Blue Team →', `switchTab('blue')`, 'bg-amber-500/20 hover:bg-amber-500 hover:text-black text-amber-200 border-amber-500/40'),
    ].join('');
  } else if (theme === 'cves') {
    actionsHtml = [
      btn('🔧 Em Progresso', `spatialUpdateCveStatus('${ref}', 'In Progress')`, 'bg-amber-500 hover:bg-amber-400 text-black border-amber-400'),
      btn('🎫 Ticket Patch', `spatialAutoTicket()`, 'bg-pink-600/30 hover:bg-pink-600 text-pink-100 border-pink-500/45'),
      btn('🤖 Agente Red', `triggerAgentFromStrip('AGT-RED-01')`, 'bg-red-600/30 hover:bg-red-600 text-red-100 border-red-500/45'),
      btn('Abrir Red Team →', `switchTab('red')`, 'bg-gray-800 hover:bg-gray-700 text-amber-300 border-gray-700'),
    ].join('');
  } else if (theme === 'itdr') {
    actionsHtml = [
      btn('🔒 Marcar Mitigado', `spatialMitigateItdr('${ref}')`, 'bg-emerald-600 hover:bg-emerald-500 text-white border-emerald-500/60'),
      btn('🤖 Agente ITDR', `triggerAgentFromStrip('AGT-ITDR-01')`, 'bg-cyan-600/30 hover:bg-cyan-600 text-cyan-100 border-cyan-500/45'),
      btn('Abrir CSMA →', `switchTab('csma')`, 'bg-amber-500/20 hover:bg-amber-500 hover:text-black text-amber-200 border-amber-500/40'),
    ].join('');
  } else if (theme === 'mesh') {
    actionsHtml = [
      btn('🔄 Sync Malha', `triggerGlobalSync()`, 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/60'),
      btn('🕸️ Mapa 360° →', `switchTab('mesh')`, 'bg-amber-500/20 hover:bg-amber-500 hover:text-black text-amber-200 border-amber-500/40'),
      btn('Conectores →', `switchTab('connectors')`, 'bg-gray-800 hover:bg-gray-700 text-gray-200 border-gray-700'),
    ].join('');
  } else if (theme === 'risks') {
    actionsHtml = [
      btn('🤖 Agente GRC', `triggerAgentFromStrip('AGT-GRC-01')`, 'bg-purple-600 hover:bg-purple-500 text-white border-purple-500/60'),
      btn('🖨️ PDF Riscos', `exportReport('grc_risks', 'html')`, 'bg-emerald-600/30 hover:bg-emerald-600 text-emerald-100 border-emerald-500/45'),
      btn('Abrir GRC →', `switchTab('grc')`, 'bg-amber-500/20 hover:bg-amber-500 hover:text-black text-amber-200 border-amber-500/40'),
    ].join('');
  } else {
    actionsHtml = [
      btn('🎫 Ticket ITSM', `spatialAutoTicket()`, 'bg-pink-600/30 hover:bg-pink-600 text-pink-100 border-pink-500/45'),
      btn('📌 Fixar Evidência', `spatialPinSelected()`, 'bg-cyan-600/30 hover:bg-cyan-600 text-cyan-100 border-cyan-500/45'),
      btn('Revisar Origem →', `switchTab('${tab}')`, 'bg-amber-500 hover:bg-amber-400 text-black border-amber-400'),
    ].join('');
  }

  bar.innerHTML = `
    <div class="space-y-1 min-w-[220px] flex-1">
      <div class="flex flex-wrap items-center gap-2 text-[10px]">
        <span class="px-2 py-0.5 rounded-full bg-amber-500/20 border border-amber-500/40 text-amber-300 font-bold uppercase">${escapeHtml(card.title)}</span>
        <span class="font-mono text-cyan-300">${escapeHtml(item.ref_id || item.asset)}</span>
        <span class="px-1.5 py-0.5 rounded bg-gray-800 text-gray-200 font-bold">${escapeHtml(item.severity || 'Info')}</span>
      </div>
      <div class="font-bold text-white text-sm">${escapeHtml(item.title_full || item.label)}</div>
      <div class="text-[10.5px] text-gray-400 font-mono">${escapeHtml(item.meta)} • Ativo: ${escapeHtml(item.asset)}</div>
    </div>
    <div class="flex flex-wrap items-center gap-1.5">
      ${actionsHtml}
      <button type="button" onclick="spatialState.selected=null; renderSpatialCards();" class="px-2 py-1.5 rounded-lg bg-gray-900 hover:bg-gray-800 text-gray-400 hover:text-white text-[11px]" title="Limpar seleção">✕</button>
    </div>
  `;
}

async function spatialContainIncident(incNumber) {
  const res = await apiFetch(`/defensive/incidents/${encodeURIComponent(incNumber)}/action`, {
    method: 'POST',
    body: JSON.stringify({ status: 'Containment', containment_action: 'Contido via Sala Espacial (XR) — isolamento acionado.' }),
  });
  if (!res.ok) return showToast('Sem permissão ou erro ao conter incidente.', 'error');
  showToast(`🛡️ Incidente ${incNumber} colocado em Containment!`, 'success');
  loadSpatialTab();
}

async function spatialUpdateCveStatus(cveId, statusVal) {
  const res = await apiFetch(`/offensive/exposure-vulnerabilities/${encodeURIComponent(cveId)}/status`, {
    method: 'PUT',
    body: JSON.stringify({ fix_verification_status: statusVal }),
  });
  if (!res.ok) return showToast('Sem permissão ou erro ao atualizar CVE.', 'error');
  showToast(`🔧 ${cveId} atualizado para "${statusVal}".`, 'success');
  loadSpatialTab();
}

async function spatialMitigateItdr(eventCode) {
  const res = await apiFetch(`/pillars/itdr/${encodeURIComponent(eventCode)}`, {
    method: 'PUT',
    body: JSON.stringify({ response_status: 'Mitigated' }),
  });
  if (!res.ok) return showToast('Sem permissão ou erro ao atualizar evento ITDR.', 'error');
  showToast(`🔒 Evento ITDR ${eventCode} marcado como Mitigated.`, 'success');
  loadSpatialTab();
}

async function spatialAutoTicket() {
  const res = await apiFetch('/itsm/auto-generate', { method: 'POST', body: JSON.stringify({}) });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao gerar ticket automático.', 'error');
  showToast(`🎫 ${d.created_count || 0} novo(s) ticket(s) ITSM gerado(s) com sugestão de resolução!`, 'success');
}

function spatialPinSelected() {
  const sel = spatialState.selected;
  if (!sel) return;
  const it = sel.item;
  const id = `win-pin-${String(it.ref_id || 'sel').replace(/[^a-zA-Z0-9_-]/g, '')}`;
  if (!spatialState.cards.some(c => c.card_id === id)) {
    spatialState.cards.push({
      card_id: id,
      theme: it.theme || 'prerisk',
      title: `Fixado: ${it.ref_id || it.asset}`,
      icon: 'bookmark',
      accent: 'cyan',
      tab: it.source_tab || 'spatial',
      items: [it],
    });
  }
  spatialState.zTop += 1;
  spatialState.cardTransforms[id] = { x: 210, y: 110, scale: 1.05, z: spatialState.zTop, dismissed: false };
  renderSpatialCards();
  showToast(`Evidência "${it.ref_id || it.label}" fixada no palco!`, 'success');
}

function _bindSpatialDirectManipulation() {
  document.querySelectorAll('.spatial-card').forEach(el => {
    const cardId = el.getAttribute('data-card-id');
    const pointers = new Map();
    let dragStart = null;
    let pinchStartDist = null;
    let pinchStartScale = 1;

    el.addEventListener('pointerdown', (ev) => {
      el.setPointerCapture(ev.pointerId);
      pointers.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
      const t = spatialState.cardTransforms[cardId];
      if (!t) return;
      spatialState.zTop += 1;
      t.z = spatialState.zTop;
      document.querySelectorAll('.spatial-card').forEach(c => c.classList.remove('is-active'));
      el.classList.add('is-active');
      el.style.zIndex = String(t.z);

      if (pointers.size === 1) {
        el.classList.add('is-dragging');
        dragStart = { px: ev.clientX, py: ev.clientY, x: t.x, y: t.y, time: Date.now() };
      } else if (pointers.size === 2) {
        const pts = Array.from(pointers.values());
        pinchStartDist = Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y);
        pinchStartScale = t.scale;
        dragStart = null;
      }
    });

    el.addEventListener('pointermove', (ev) => {
      if (!pointers.has(ev.pointerId)) return;
      pointers.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
      const t = spatialState.cardTransforms[cardId];
      if (!t) return;
      if (pointers.size === 2 && pinchStartDist) {
        const pts = Array.from(pointers.values());
        const dist = Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y);
        t.scale = Math.max(0.72, Math.min(1.45, Number((pinchStartScale * (dist / pinchStartDist)).toFixed(2))));
        el.style.transform = `translate(${t.x}px, ${t.y}px) scale(${t.scale})`;
      } else if (dragStart) {
        t.x = Math.round(dragStart.x + (ev.clientX - dragStart.px));
        t.y = Math.round(dragStart.y + (ev.clientY - dragStart.py));
        el.style.transform = `translate(${t.x}px, ${t.y}px) scale(${t.scale})`;
      }
    });

    const endHandler = (ev) => {
      const wasDrag = dragStart;
      pointers.delete(ev.pointerId);
      el.classList.remove('is-dragging');
      if (pointers.size < 2) pinchStartDist = null;
      // Fast downward flick dismisses the card (direct manipulation gesture)
      if (wasDrag) {
        const dt = Math.max(1, Date.now() - wasDrag.time);
        const dy = ev.clientY - wasDrag.py;
        if (dy > 220 && dt < 280) {
          el.classList.add('is-dismissed');
          setTimeout(() => dismissSpatialCard(cardId), 180);
        }
      }
      dragStart = null;
    };
    el.addEventListener('pointerup', endHandler);
    el.addEventListener('pointercancel', endHandler);

    // Wheel pinch/zoom shortcut
    el.addEventListener('wheel', (ev) => {
      ev.preventDefault();
      scaleSpatialCard(cardId, ev.deltaY < 0 ? 0.06 : -0.06);
    }, { passive: false });
  });
}

function pinActiveFrameToStage() {
  const f = spatialState.frames[spatialState.frameIdx];
  if (!f) return;
  const id = `win-pin-${f.frame_id.replace(/[^a-zA-Z0-9_-]/g, '')}`;
  if (!spatialState.cards.some(c => c.card_id === id)) {
    spatialState.cards.push({
      card_id: id,
      title: `Memória: ${f.frame_id}`,
      icon: 'bookmark',
      accent: f.is_predictive ? 'cyan' : 'amber',
      tab: f.source_tab || 'audit',
      predictive: f.is_predictive,
      items: [
        { label: f.title, meta: `${f.source} | ${f.severity}`, severity: f.severity, asset: f.asset_ref, profile: f.profile },
        { label: f.detail || 'Sem detalhe adicional', meta: formatDateTimeTz(f.timestamp), severity: f.severity, asset: f.asset_ref, profile: f.profile },
      ],
    });
  }
  spatialState.zTop += 1;
  spatialState.cardTransforms[id] = { x: 180, y: 120, scale: 1.05, z: spatialState.zTop, dismissed: false };
  renderSpatialCards();
  showToast(`Quadro ${f.frame_id} fixado como janela flutuante!`, 'success');
}

function scrubSpatialFrame(idx) {
  if (!spatialState.frames.length) return;
  spatialState.frameIdx = Math.max(0, Math.min(spatialState.frames.length - 1, idx));
  const scrubber = document.getElementById('sp-timeline-scrubber');
  if (scrubber) scrubber.value = String(spatialState.frameIdx);
  renderActiveSpatialFrame();
  renderSpatialCarousel();
}

function stepSpatialFrame(delta) {
  scrubSpatialFrame(spatialState.frameIdx + delta);
}

function renderActiveSpatialFrame() {
  const detail = document.getElementById('sp-active-frame-detail');
  const cnt = document.getElementById('sp-frame-counter');
  if (cnt) cnt.textContent = spatialState.frames.length ? `${spatialState.frameIdx + 1} / ${spatialState.frames.length}` : '0 / 0';
  if (!detail) return;
  const f = spatialState.frames[spatialState.frameIdx];
  if (!f) {
    detail.innerHTML = '<div class="text-gray-500">Nenhum quadro encontrado para os filtros atuais.</div>';
    return;
  }
  const sevCls = f.severity === 'Critical' ? 'bg-red-500/20 text-red-300' : (f.severity === 'High' ? 'bg-amber-500/20 text-amber-300' : (f.severity === 'Medium' ? 'bg-blue-500/20 text-blue-300' : 'bg-emerald-500/20 text-emerald-300'));
  detail.innerHTML = `
    <div class="flex flex-wrap items-start justify-between gap-3">
      <div class="space-y-1 flex-1 min-w-[240px]">
        <div class="flex flex-wrap items-center gap-2 text-[10px]">
          <span class="font-mono font-bold text-amber-400">${escapeHtml(f.frame_id)}</span>
          <span class="px-1.5 py-0.5 rounded bg-gray-800 text-cyan-300 font-semibold">${escapeHtml(f.source)}</span>
          <span class="px-1.5 py-0.5 rounded font-bold ${sevCls}">${escapeHtml(f.severity)}</span>
          ${f.is_predictive ? '<span class="px-1.5 py-0.5 rounded bg-cyan-500/20 text-cyan-200 font-bold">Pre-Risk • Revisão Humana</span>' : ''}
          <span class="font-mono text-gray-400">${escapeHtml(formatDateTimeTz(f.timestamp))}</span>
        </div>
        <div class="text-sm font-bold text-white">${escapeHtml(f.title)}</div>
        <div class="text-[11px] text-gray-300">${escapeHtml(f.detail)}</div>
        <div class="text-[10px] text-gray-400 font-mono">Perfil: ${escapeHtml(f.profile)} • Ativo: ${escapeHtml(f.asset_ref)} • Conf: ${escapeHtml(f.confidence_pct)}%</div>
      </div>
      <div class="flex flex-wrap gap-1.5 shrink-0">
        <button type="button" onclick="pinActiveFrameToStage()" class="px-2.5 py-1.5 rounded-lg bg-cyan-600/25 hover:bg-cyan-600/40 border border-cyan-500/40 text-cyan-200 text-[11px] font-bold">📌 Fixar no Palco</button>
        <button type="button" onclick="navigateToProducedItem('${escapeJsAttr(f.source_tab || 'audit')}', '${escapeJsAttr(f.asset_ref || f.frame_id || '')}', 'Frame')" class="px-2.5 py-1.5 rounded-lg bg-amber-500/20 hover:bg-amber-500 hover:text-black border border-amber-500/40 text-amber-200 text-[11px] font-bold">Abrir Origem →</button>
      </div>
    </div>
  `;
}

function renderSpatialCarousel() {
  const strip = document.getElementById('sp-carousel-strip');
  if (!strip) return;
  const start = Math.max(0, spatialState.frameIdx - 6);
  const end = Math.min(spatialState.frames.length, start + 14);
  strip.innerHTML = spatialState.frames.slice(start, end).map((f, offset) => {
    const idx = start + offset;
    const isCur = idx === spatialState.frameIdx;
    return `
      <button type="button" onclick="scrubSpatialFrame(${idx})" class="spatial-carousel-card shrink-0 w-44 text-left p-2.5 rounded-xl bg-gray-950/90 border ${isCur ? 'is-current border-amber-400' : 'border-gray-800 hover:border-gray-600'} space-y-1 text-[10px]">
        <div class="flex justify-between font-mono text-[9px]">
          <span class="${f.is_predictive ? 'text-cyan-300' : 'text-amber-300'} font-bold">${escapeHtml(f.source)}</span>
          <span class="text-gray-500">#${idx + 1}</span>
        </div>
        <div class="font-semibold text-white truncate">${escapeHtml(f.title)}</div>
        <div class="text-gray-400 truncate font-mono">${escapeHtml(f.asset_ref)}</div>
      </button>
    `;
  }).join('') || '<div class="text-xs text-gray-500">Timeline vazia.</div>';
}

function toggleSpatialPlay() {
  spatialState.playing = !spatialState.playing;
  const btn = document.getElementById('sp-play-btn');
  if (btn) btn.textContent = spatialState.playing ? '⏸ Pause' : '▶ Play';
  if (spatialState.playing) {
    clearInterval(spatialState.playTimer);
    spatialState.playTimer = setInterval(() => {
      if (!spatialState.frames.length) return;
      const next = (spatialState.frameIdx + 1) % spatialState.frames.length;
      scrubSpatialFrame(next);
    }, spatialState.playSpeedMs);
  } else {
    clearInterval(spatialState.playTimer);
  }
}

function updateSpatialSpeed(ms) {
  spatialState.playSpeedMs = Number(ms || 1200);
  if (spatialState.playing) {
    toggleSpatialPlay();
    toggleSpatialPlay();
  }
}

function toggleSpatialVoice() {
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  const btn = document.getElementById('sp-voice-btn');
  if (spatialState.voiceActive && spatialState.voiceRec) {
    spatialState.voiceRec.stop();
    spatialState.voiceActive = false;
    if (btn) btn.textContent = '🎙️ Voz';
    return;
  }
  if (!SR) {
    return showToast('Reconhecimento de voz não suportado neste navegador. Use os atalhos de teclado.', 'info');
  }
  const rec = new SR();
  rec.lang = window.pantheraLocale?.lang || 'pt-BR';
  rec.continuous = true;
  rec.onresult = (ev) => {
    const last = ev.results[ev.results.length - 1]?.[0]?.transcript?.toLowerCase() || '';
    if (last.includes('avanç') || last.includes('next') || last.includes('próxim')) stepSpatialFrame(1);
    else if (last.includes('volt') || last.includes('back') || last.includes('anterior')) stepSpatialFrame(-1);
    else if (last.includes('grade') || last.includes('grid')) arrangeSpatialCards('grid');
    else if (last.includes('leque') || last.includes('fan')) arrangeSpatialCards('fan');
    else if (last.includes('empilh') || last.includes('stack')) arrangeSpatialCards('stack');
    else if (last.includes('restaur') || last.includes('restore')) restoreAllSpatialCards();
    else if (last.includes('limp') || last.includes('clear')) clearSpatialFilters();
    else if (last.includes('play') || last.includes('reproduz')) { if (!spatialState.playing) toggleSpatialPlay(); }
    else if (last.includes('paus') || last.includes('stop')) { if (spatialState.playing) toggleSpatialPlay(); }
    showToast(`🎙️ Comando: "${last}"`, 'info');
  };
  rec.onend = () => {
    spatialState.voiceActive = false;
    if (btn) btn.textContent = '🎙️ Voz';
  };
  rec.start();
  spatialState.voiceRec = rec;
  spatialState.voiceActive = true;
  if (btn) btn.textContent = '🔴 Ouvindo...';
  showToast('Voz local ativa: diga "avançar", "voltar", "grade", "leque", "empilhar" ou "restaurar".', 'info');
}

document.addEventListener('keydown', (ev) => {
  if (state.activeTab !== 'spatial') return;
  const tag = (document.activeElement?.tagName || '').toLowerCase();
  if (['input', 'textarea', 'select'].includes(tag)) return;
  if (!document.getElementById('modal-executive-showcase')?.classList.contains('hidden')) return;
  if (ev.key === 'ArrowRight') { ev.preventDefault(); stepSpatialFrame(1); }
  else if (ev.key === 'ArrowLeft') { ev.preventDefault(); stepSpatialFrame(-1); }
  else if (ev.key === ' ') { ev.preventDefault(); toggleSpatialPlay(); }
  else if (ev.key.toLowerCase() === 'g') arrangeSpatialCards('grid');
  else if (ev.key.toLowerCase() === 'f') arrangeSpatialCards('fan');
  else if (ev.key.toLowerCase() === 's') arrangeSpatialCards('stack');
  else if (ev.key.toLowerCase() === 'r') restoreAllSpatialCards();
  else if (ev.key.toLowerCase() === 'd') {
    const topCard = Object.entries(spatialState.cardTransforms)
      .filter(([, t]) => !t.dismissed)
      .sort((a, b) => b[1].z - a[1].z)[0];
    if (topCard) dismissSpatialCard(topCard[0]);
  }
});

/* ---------- Architecture & Threat Modeling Lab (Security & Privacy by Design) ---------- */
const ARCH_LAB_CONTROLS = [
  ['passkey_fido2', 'Passkey / FIDO2'],
  ['sso_oidc', 'SSO / OIDC'],
  ['mtls', 'mTLS Serviço-a-Serviço'],
  ['tls13', 'TLS 1.3'],
  ['kms_aes256', 'AES-256 + KMS/CMEK'],
  ['pqc_ready', 'Prontidão PQC'],
  ['waf_edge', 'WAF / SASE Edge'],
  ['immutable_backup', 'Backup Imutável'],
  ['rbac_sod', 'RBAC + SoD'],
  ['audit_sha256', 'Auditoria SHA-256'],
  ['data_minimization', 'Minimização LGPD'],
  ['consent_lgpd', 'Consentimento / Art.14'],
  ['ai_guardrails', 'AI Guardrails'],
  ['sbom_signature', 'SBOM Assinado (Cosign/Ed25519)'],
  ['air_gapped_assets', 'Assets Air-Gapped (Zero CDN)'],
  ['export_control_gate', 'Controle ITAR/EAR (CUI)'],
];

state.archBlueprints = [];

function _renderArchLabControls(selected = ['sso_oidc', 'tls13', 'kms_aes256', 'waf_edge', 'audit_sha256', 'rbac_sod']) {
  const box = document.getElementById('al-controls-grid');
  if (!box) return;
  const set = new Set(selected);
  box.innerHTML = ARCH_LAB_CONTROLS.map(([k, lbl]) => `
    <label class="flex items-center gap-2 p-2 rounded-lg bg-gray-950 border border-gray-800 hover:border-cyan-500/40 cursor-pointer text-gray-200">
      <input type="checkbox" class="al-ctrl-cb accent-cyan-400" value="${k}" ${set.has(k) ? 'checked' : ''} />
      <span class="truncate">${escapeHtml(lbl)}</span>
    </label>
  `).join('');
}

function _getArchProposalPayload() {
  const controls = Array.from(document.querySelectorAll('.al-ctrl-cb:checked')).map(cb => cb.value);
  const clouds = (document.getElementById('al-clouds')?.value || 'AWS').split(',').map(s => s.trim()).filter(Boolean);
  return {
    solution_name: document.getElementById('al-name')?.value.trim() || 'Solução Proposta',
    description: document.getElementById('al-desc')?.value.trim() || 'Arquitetura proposta para análise de ameaças.',
    architecture_type: document.getElementById('al-type')?.value || 'Microservices/API',
    hyperscalers: clouds.length ? clouds : ['AWS'],
    data_classification: document.getElementById('al-data')?.value || 'Personal/LGPD',
    exposure: document.getElementById('al-exposure')?.value || 'Internet-Facing',
    controls_enabled: controls,
    save_to_threat_models: Boolean(document.getElementById('al-save-tm')?.checked),
  };
}

async function loadArchLabTab() {
  if (!document.querySelector('.al-ctrl-cb')) _renderArchLabControls();
  const bpRes = await apiFetch('/arch-lab/blueprints');
  if (bpRes.ok) {
    const d = await bpRes.json();
    state.archBlueprints = d.blueprints || [];
    state.archBlueprintCategories = d.categories || [];
    state.archBpGroup = state.archBpGroup || 'all';
    renderArchBlueprintCategories();
    filterArchBlueprints();
  }
  await analyzeArchitectureProposal(null);
  lucide.createIcons();
}

function renderArchBlueprintCategories() {
  const el = document.getElementById('archlab-bp-categories');
  if (!el) return;
  const cats = state.archBlueprintCategories || [];
  const active = state.archBpGroup || 'all';
  el.innerHTML = cats.map(c => `
    <button type="button" onclick="setArchBlueprintGroup('${escapeJsAttr(c.key)}')" class="px-2.5 py-1 rounded-full text-[10.5px] font-bold border transition ${active === c.key ? 'bg-amber-500 text-black border-amber-400' : 'bg-gray-900 text-gray-300 border-gray-700 hover:border-amber-500/40'}">${escapeHtml(c.label)} <span class="opacity-75">(${c.count})</span></button>
  `).join('');
}

function setArchBlueprintGroup(groupKey) {
  state.archBpGroup = groupKey || 'all';
  renderArchBlueprintCategories();
  filterArchBlueprints();
}

function filterArchBlueprints() {
  const bar = document.getElementById('archlab-blueprints-bar');
  if (!bar) return;
  const group = state.archBpGroup || 'all';
  const q = (document.getElementById('archlab-bp-search')?.value || '').trim().toLowerCase();
  const filtered = (state.archBlueprints || []).filter(b => {
    if (group !== 'all' && b.industry_group !== group) return false;
    if (!q) return true;
    return (b.solution_name || '').toLowerCase().includes(q)
      || (b.isic_code || '').toLowerCase().includes(q)
      || (b.gics_sector || '').toLowerCase().includes(q)
      || (b.frameworks || []).some(fw => fw.toLowerCase().includes(q));
  });
  bar.innerHTML = filtered.map(b => `
    <button type="button" onclick="loadArchBlueprint('${escapeJsAttr(b.key)}')" title="${escapeHtml(b.description)}" class="text-left p-2.5 rounded-xl bg-gray-950/90 hover:bg-cyan-950/40 border border-gray-800 hover:border-cyan-500/45 transition flex flex-col gap-1">
      <div class="flex items-center justify-between gap-1.5">
        <span class="font-bold text-gray-100 text-[11px] truncate">${escapeHtml(b.icon)} ${escapeHtml(b.solution_name)}</span>
        <span class="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300 font-mono text-[9px] font-bold shrink-0">ISIC ${escapeHtml(b.isic_code || '—')}</span>
      </div>
      <div class="flex flex-wrap items-center gap-1 text-[9.5px] text-gray-400">
        <span class="text-cyan-300 font-semibold">${escapeHtml((b.frameworks || []).slice(0, 2).join(' · '))}</span>
        <span>•</span>
        <span>${escapeHtml(b.exposure)}</span>
      </div>
    </button>
  `).join('') || '<div class="col-span-full text-center text-gray-500 py-4">Nenhum blueprint encontrado para este filtro.</div>';
}

function loadArchBlueprint(key) {
  const b = state.archBlueprints.find(x => x.key === key);
  if (!b) return;
  document.getElementById('al-name').value = b.solution_name;
  document.getElementById('al-desc').value = b.description;
  document.getElementById('al-type').value = b.architecture_type;
  document.getElementById('al-clouds').value = (b.hyperscalers || []).join(', ');
  document.getElementById('al-data').value = b.data_classification;
  document.getElementById('al-exposure').value = b.exposure;
  _renderArchLabControls(b.controls_enabled || []);
  analyzeArchitectureProposal(null);
  showToast(`Blueprint carregado: ${b.solution_name}`, 'info');
}

async function analyzeArchitectureProposal(ev) {
  if (ev) ev.preventDefault();
  const payload = _getArchProposalPayload();
  const res = await apiFetch('/arch-lab/analyze', { method: 'POST', body: JSON.stringify(payload) });
  const out = document.getElementById('archlab-results');
  if (!out) return;
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    return showToast(err.detail || 'Erro ao analisar arquitetura.', 'error');
  }
  const r = await res.json();
  state.lastArchAnalysis = r;
  if (r.saved_threat_model_code) showToast(`Modelo ${r.saved_threat_model_code} salvo em STRIDE!`, 'success');
  const roadmap = r.remediation_roadmap || [];

  out.innerHTML = `
    <div class="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
      <div class="p-4 rounded-xl bg-gray-950 border border-cyan-500/35">
        <div class="text-[10px] text-gray-400 uppercase font-semibold">Security by Design</div>
        <div class="text-3xl font-extrabold ${r.security_by_design_score >= 80 ? 'text-emerald-400' : (r.security_by_design_score >= 60 ? 'text-amber-400' : 'text-red-400')}">${r.security_by_design_score}%</div>
        <div class="text-[11px] text-gray-300 mt-1">${r.mitigated_count}/${r.total_threats} ameaças STRIDE mitigadas</div>
      </div>
      <div class="p-4 rounded-xl bg-gray-950 border border-purple-500/35">
        <div class="text-[10px] text-gray-400 uppercase font-semibold">Privacy by Design (7 Princípios)</div>
        <div class="text-3xl font-extrabold ${r.privacy_by_design_score >= 80 ? 'text-emerald-400' : 'text-amber-400'}">${r.privacy_by_design_score}%</div>
        <div class="text-[11px] text-gray-300 mt-1">${escapeHtml(r.overall_design_grade)}</div>
      </div>
      <div class="p-4 rounded-xl bg-gray-950 border border-amber-500/35 space-y-1.5">
        <div class="text-[10px] text-amber-300 uppercase font-semibold">Operadores Recomendados (Acionar)</div>
        <div class="flex flex-wrap gap-1">${(r.recommended_operators || []).map(a => `<button type="button" onclick="runRecommendedAgent('${escapeJsAttr(a)}')" class="px-1.5 py-0.5 rounded bg-amber-500/15 hover:bg-amber-500 hover:text-black border border-amber-500/35 text-amber-200 font-mono text-[10px] transition">🤖 ${escapeHtml(a)}</button>`).join('')}</div>
        <div class="text-[10px] text-gray-400">LGPD/Normas: ${escapeHtml((r.lgpd_applicability || []).join(' • '))}</div>
      </div>
    </div>

    ${roadmap.length ? `
    <div class="glass-card rounded-2xl p-4 border border-amber-500/30 space-y-2.5 text-xs">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="font-bold text-amber-300">Plano de Endurecimento Priorizado (${roadmap.length} controles pendentes)</div>
        <button type="button" onclick="applyRecommendedArchControls()" class="px-3 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-[10.5px]">⚡ Aplicar Todos &amp; Recalcular</button>
      </div>
      <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
        ${roadmap.map(item => `
          <div class="p-2.5 rounded-xl bg-gray-950 border border-gray-800 flex items-center justify-between gap-2">
            <div>
              <div class="flex items-center gap-1.5">
                <span class="px-1.5 py-0.5 rounded text-[9px] font-bold ${item.priority === 'P0' ? 'bg-red-500/20 text-red-300' : (item.priority === 'P1' ? 'bg-amber-500/20 text-amber-300' : 'bg-cyan-500/20 text-cyan-300')}">${escapeHtml(item.priority)}</span>
                <span class="font-bold text-white text-[11px]">${escapeHtml(item.label)}</span>
              </div>
              <div class="text-[9.5px] text-gray-400 mt-0.5">Mitiga: ${escapeHtml((item.mitigates || []).join(', '))}${item.score_gain_pct > 0 ? ` • <b class="text-emerald-300">+${item.score_gain_pct}%</b>` : ''}</div>
            </div>
            <button type="button" onclick="enableSingleArchControl('${escapeJsAttr(item.control_key)}')" class="px-2 py-1 rounded bg-cyan-600/25 hover:bg-cyan-600 text-cyan-200 hover:text-white text-[10px] font-bold shrink-0">+ Ativar</button>
          </div>
        `).join('')}
      </div>
    </div>` : `
    <div class="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/35 text-xs text-emerald-300 font-bold flex items-center gap-2">✅ Todos os controles recomendados para esta arquitetura estão habilitados!</div>`}

    <div class="glass-card rounded-2xl p-4 space-y-2.5 text-xs">
      <div class="font-bold text-white">Matriz de Ameaças STRIDE &amp; Mitigações</div>
      <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
        ${(r.stride_threats || []).map(t => `
          <div class="p-3 rounded-xl bg-gray-950 border ${t.mitigated ? 'border-emerald-500/35' : 'border-red-500/35'} space-y-1">
            <div class="flex justify-between items-center gap-2">
              <span class="font-bold text-amber-300">${escapeHtml(t.category)}</span>
              <span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold ${t.mitigated ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'}">${t.mitigated ? 'Mitigada' : escapeHtml(t.severity)}</span>
            </div>
            <div class="font-semibold text-white">${escapeHtml(t.title)}</div>
            <div class="text-[10.5px] text-gray-300">${escapeHtml(t.mitigation)}</div>
            <div class="text-[9.5px] font-mono text-gray-500">${escapeHtml(t.owasp_ref)}</div>
          </div>
        `).join('')}
      </div>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
      <div class="glass-card rounded-2xl p-4 space-y-2">
        <div class="font-bold text-purple-300">7 Princípios de Privacy by Design (Ann Cavoukian)</div>
        ${(r.privacy_by_design_principles || []).map(pr => `
          <div class="p-2 rounded-lg bg-gray-950 border border-gray-800 flex items-start gap-2">
            <span>${pr.status === 'ok' ? '✅' : '⚠️'}</span>
            <div><div class="font-semibold text-gray-100">${escapeHtml(pr.principle)}</div><div class="text-[10.5px] text-gray-400">${escapeHtml(pr.guidance)}</div></div>
          </div>
        `).join('')}
      </div>
      <div class="glass-card rounded-2xl p-4 space-y-2">
        <div class="flex items-center justify-between gap-2">
          <div class="font-bold text-cyan-300">Guardrail de Provisionamento Seguro (Terraform / OpenTofu / K8s)</div>
          <button type="button" onclick="copyArchIacSnippet()" class="px-2.5 py-1 rounded-lg bg-gray-800 hover:bg-gray-700 border border-gray-700 text-cyan-200 text-[10px] font-bold">Copiar IaC</button>
        </div>
        <pre id="archlab-iac-pre" class="p-3 rounded-xl bg-black border border-gray-800 text-[11px] text-emerald-300 overflow-x-auto leading-relaxed">${escapeHtml(r.iac_guardrail_snippet || '')}</pre>
        <div class="text-[10.5px] text-gray-400">Compatível com AWS, Azure, GCP, OCI, IBM Cloud, Alibaba Cloud e ambientes On-Prem/Kubernetes.</div>
      </div>
    </div>
  `;
}

function enableSingleArchControl(controlKey) {
  const current = _getArchProposalPayload().controls_enabled || [];
  if (!current.includes(controlKey)) current.push(controlKey);
  _renderArchLabControls(current);
  analyzeArchitectureProposal(null);
  showToast(`Controle ativado: ${controlKey}`, 'success');
}

function applyRecommendedArchControls() {
  const rec = state.lastArchAnalysis?.recommended_controls || [];
  if (!rec.length) return analyzeArchitectureProposal(null);
  const merged = Array.from(new Set([...(_getArchProposalPayload().controls_enabled || []), ...rec]));
  _renderArchLabControls(merged);
  analyzeArchitectureProposal(null);
  showToast(`Aplicados ${rec.length} controles recomendados — postura recalculada!`, 'success');
}

function copyArchIacSnippet() {
  const txt = document.getElementById('archlab-iac-pre')?.textContent || '';
  if (!txt) return;
  navigator.clipboard?.writeText(txt).then(
    () => showToast('Guardrail IaC copiado!', 'success'),
    () => showToast('Selecione e copie o bloco manualmente.', 'info'),
  );
}

async function exportArchitectureDossierMd() {
  const payload = _getArchProposalPayload();
  const res = await apiFetch('/arch-lab/export-md', { method: 'POST', body: JSON.stringify(payload) });
  if (!res.ok) return showToast('Erro ao exportar dossiê.', 'error');
  const text = await res.text();
  const blob = new Blob([text], { type: 'text/markdown;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'panthera-architecture-threat-model.md';
  a.click();
  URL.revokeObjectURL(a.href);
  showToast('Dossiê de Arquitetura & Privacy by Design exportado (.md)!', 'success');
}

/* ---------- Global Segregated Regulatory Engine & CISO Customizer ---------- */
async function loadRegulatoryTab() {
  const [tierRes, evoRes, profRes, srcRes, alertRes] = await Promise.all([
    apiFetch('/regulatory/tiers'),
    apiFetch('/regulatory/evolution'),
    apiFetch('/regulatory/profiles'),
    apiFetch('/regulatory/sources'),
    apiFetch('/regulatory/alerts'),
  ]);
  if (tierRes.ok) {
    const d = await tierRes.json();
    const grid = document.getElementById('reg-tiers-grid');
    if (grid) {
      grid.innerHTML = (d.tiers || []).map(t => {
        const bdr = t.key === 'sovereign_defense' ? 'border-red-500/45' : (t.key === 'regulated_critical' ? 'border-amber-500/45' : 'border-emerald-500/40');
        return `
          <button type="button" onclick="document.getElementById('reg-filter-tier').value='${escapeJsAttr(t.key)}';loadRegulatoryBaselines();" class="text-left p-4 rounded-2xl bg-gray-950/90 border ${bdr} hover:bg-gray-900/90 transition space-y-2">
            <div class="flex items-center justify-between gap-2">
              <span class="font-extrabold text-sm text-white">${escapeHtml(t.icon)} ${escapeHtml(t.label)}</span>
              <span class="px-1.5 py-0.5 rounded bg-gray-800 text-[9.5px] font-mono text-cyan-300">${escapeHtml(t.classification_floor)}</span>
            </div>
            <div class="text-[11px] text-gray-300">${escapeHtml(t.audience)}</div>
            <div class="flex flex-wrap gap-1.5 text-[10px] font-mono text-gray-400">
              <span>Autonomia ≤ <b class="text-amber-300">${escapeHtml(t.autonomy_ceiling)}</b></span>
              <span>• ${t.air_gap_required ? 'Air-Gap Obrig.' : 'Cloud/Hybrid OK'}</span>
              <span>• ${t.signed_sbom_required ? 'SBOM Assinado' : 'SBOM Recomendado'}</span>
            </div>
          </button>
        `;
      }).join('');
    }
  }
  await loadRegulatoryBaselines();
  if (evoRes.ok) {
    const ev = await evoRes.json();
    const el = document.getElementById('reg-evolution-list');
    if (el) {
      el.innerHTML = (ev.timeline || []).slice(0, 24).map(item => `
        <div class="p-2.5 rounded-xl bg-gray-950 border border-gray-800 space-y-0.5">
          <div class="flex flex-wrap justify-between gap-1 text-[10.5px]">
            <span class="font-mono font-bold text-amber-300">${escapeHtml(item.date)} • ${escapeHtml(item.baseline_code)}</span>
            <span class="px-1.5 py-0.2 rounded bg-cyan-500/15 text-cyan-300 font-mono">${escapeHtml(item.region)} • v${escapeHtml(item.version)}</span>
          </div>
          <div class="text-[11px] text-gray-200">${escapeHtml(item.note)}</div>
          <div class="text-[10px] text-gray-500">SLA: ${escapeHtml(item.incident_sla || '')}</div>
        </div>
      `).join('');
    }
  }
  if (profRes.ok) {
    const pr = await profRes.json();
    const pl = document.getElementById('reg-profiles-list');
    if (pl) {
      pl.innerHTML = (pr.profiles || []).map(p => `
        <div class="p-2.5 rounded-lg bg-gray-950 border border-gray-800 flex items-center justify-between gap-2 text-[11px]">
          <div class="min-w-0">
            <div class="font-bold text-white truncate">${escapeHtml(p.tier_icon)} ${escapeHtml(p.operation_name)}</div>
            <div class="text-[10px] font-mono text-gray-400">${escapeHtml(p.operational_tier)} • ${escapeHtml((p.regions || []).join('/'))} • ${p.applied_controls_count} ctrl</div>
          </div>
          <button type="button" onclick="deleteOperationProfile('${escapeJsAttr(p.profile_code)}')" class="text-red-400 hover:text-red-300 px-1.5" title="Remover">✕</button>
        </div>
      `).join('') || '<div class="text-gray-500 text-[11px]">Nenhum perfil customizado salvo ainda.</div>';
    }
  }
  if (srcRes && srcRes.ok) {
    const sd = await srcRes.json();
    const sc = document.getElementById('reg-sources-count');
    if (sc) sc.textContent = `${sd.total} fonte(s)`;
    const sl = document.getElementById('reg-sources-list');
    if (sl) {
      sl.innerHTML = (sd.sources || []).map(s => `
        <div class="p-2.5 rounded-xl bg-gray-950 border border-gray-800 flex items-center justify-between gap-2">
          <div class="min-w-0">
            <div class="font-bold text-white text-[11px] truncate">${escapeHtml(s.name)}</div>
            <div class="text-[10px] font-mono text-gray-400">${escapeHtml(s.region)} • ${escapeHtml(s.source_type)} • ${s.items_detected_total || 0} detect.</div>
            ${s.last_status_note ? `<div class="text-[10px] text-cyan-300/80 truncate">${escapeHtml(s.last_status_note)}</div>` : ''}
          </div>
          <button type="button" onclick="pollRegulatorySource('${escapeJsAttr(s.source_code)}')" class="shrink-0 px-2.5 py-1 bg-cyan-600/25 hover:bg-cyan-600 text-cyan-200 rounded font-bold text-[10px]">Coletar</button>
        </div>
      `).join('');
    }
  }
  if (alertRes && alertRes.ok) {
    const ad = await alertRes.json();
    const ab = document.getElementById('reg-alerts-badge');
    if (ab) ab.textContent = `${ad.new_count || 0} novos`;
    const al = document.getElementById('reg-alerts-list');
    if (al) {
      al.innerHTML = (ad.alerts || []).map(a => `
        <div class="p-2.5 rounded-xl bg-gray-950 border ${a.status === 'new' ? 'border-amber-500/45' : 'border-gray-800'} space-y-1">
          <div class="flex flex-wrap justify-between gap-1 text-[10px]">
            <span class="font-mono font-bold text-amber-300">${escapeHtml(a.region)} • ${escapeHtml(a.impact_level)} • ${escapeHtml(a.status)}</span>
            <span class="text-gray-500 font-mono">${escapeHtml(a.alert_code)}</span>
          </div>
          <div class="font-bold text-white text-[11px]">${escapeHtml(a.title)}</div>
          <div class="text-[10.5px] text-gray-400">${escapeHtml(a.summary || '')}</div>
          ${a.status === 'adopted' ? '' : `
            <div class="flex gap-1.5 pt-1">
              <button type="button" onclick="updateRegAlertStatus('${escapeJsAttr(a.alert_code)}', 'reviewed')" class="px-2 py-0.5 bg-gray-800 hover:bg-gray-700 text-gray-200 rounded text-[10px]">Revisar</button>
              <button type="button" onclick="updateRegAlertStatus('${escapeJsAttr(a.alert_code)}', 'adopted')" class="px-2 py-0.5 bg-emerald-600/30 hover:bg-emerald-600 text-emerald-200 rounded font-bold text-[10px]">Adotar na Baseline</button>
            </div>
          `}
        </div>
      `).join('') || '<div class="text-gray-500 text-[11px]">Nenhum alerta regulatório pendente.</div>';
    }
  }
  lucide.createIcons();
}

async function loadRegulatoryBaselines() {
  const q = encodeURIComponent(document.getElementById('reg-filter-q')?.value || '');
  const region = encodeURIComponent(document.getElementById('reg-filter-region')?.value || '');
  const tier = encodeURIComponent(document.getElementById('reg-filter-tier')?.value || '');
  const res = await apiFetch(`/regulatory/baselines?region=${region}&tier=${tier}&q=${q}`);
  if (!res.ok) return;
  const d = await res.json();
  const tbody = document.getElementById('reg-baselines-tbody');
  if (!tbody) return;
  tbody.innerHTML = (d.baselines || []).map(b => {
    const tierCls = b.operational_tier === 'sovereign_defense' ? 'text-red-300 bg-red-500/15' : (b.operational_tier === 'regulated_critical' ? 'text-amber-300 bg-amber-500/15' : 'text-emerald-300 bg-emerald-500/15');
    const stCls = b.status === 'Upcoming' ? 'bg-purple-500/20 text-purple-300' : (b.status === 'Updated' ? 'bg-cyan-500/20 text-cyan-300' : 'bg-gray-800 text-gray-300');
    return `
      <tr class="hover:bg-gray-900/50 align-top">
        <td class="p-2.5">
          <div class="font-bold text-white">${escapeHtml(b.name)}</div>
          <div class="text-[10px] text-gray-400 font-mono">${escapeHtml(b.baseline_code)} • ${escapeHtml(b.authority)}</div>
          <div class="text-[10.5px] text-gray-400 mt-0.5">${escapeHtml(b.delta_summary || '')}</div>
        </td>
        <td class="p-2.5 whitespace-nowrap">
          <span class="px-1.5 py-0.5 rounded bg-gray-800 text-cyan-300 font-mono text-[10px]">${escapeHtml(b.region)}</span>
          <div class="mt-1"><span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold ${tierCls}">${escapeHtml(b.operational_tier)}</span></div>
        </td>
        <td class="p-2.5 font-mono text-[10.5px] whitespace-nowrap">
          <div class="text-emerald-300 font-bold">${escapeHtml(b.baseline_version)}</div>
          ${b.previous_version ? `<div class="text-gray-500">← ${escapeHtml(b.previous_version)}</div>` : ''}
        </td>
        <td class="p-2.5 text-[10.5px] text-amber-200 max-w-[200px]">${escapeHtml(b.incident_sla || '')}</td>
        <td class="p-2.5 whitespace-nowrap"><span class="px-1.5 py-0.5 rounded text-[10px] font-bold ${stCls}">${escapeHtml(b.status)}</span></td>
      </tr>
    `;
  }).join('') || '<tr><td colspan="5" class="p-4 text-center text-gray-500">Nenhuma norma encontrada para os filtros aplicados.</td></tr>';
}

async function syncRegulatoryBaselines() {
  const res = await apiFetch('/regulatory/sync', { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao sincronizar baselines.', 'error');
  showToast(d.summary || 'Baselines sincronizadas!', 'success');
  loadRegulatoryTab();
}

async function submitCustomizeOperation(ev) {
  ev.preventDefault();
  const regions = Array.from(document.querySelectorAll('.reg-region-cb:checked')).map(c => c.value);
  const body = {
    operation_name: document.getElementById('reg-op-name')?.value.trim(),
    description: document.getElementById('reg-op-desc')?.value.trim(),
    sector_key: document.getElementById('reg-op-sector')?.value || null,
    preferred_tier: document.getElementById('reg-op-tier')?.value || null,
    regions,
    apply_controls: Boolean(document.getElementById('reg-op-apply')?.checked),
  };
  const res = await apiFetch('/regulatory/customize-operation', { method: 'POST', body: JSON.stringify(body) });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao customizar operação.', 'error');
  const p = d.profile;
  const out = document.getElementById('reg-custom-result');
  if (out && p) {
    out.innerHTML = `
      <div class="glass-card rounded-2xl p-5 border border-cyan-500/40 space-y-3 text-xs">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div class="text-sm font-extrabold text-white">${escapeHtml(p.tier_icon)} ${escapeHtml(p.operation_name)} — <span class="text-cyan-300">${escapeHtml(p.tier_label)}</span></div>
            <div class="text-[11px] font-mono text-gray-400">Setor: ${escapeHtml(p.sector_key)} • Regiões: ${escapeHtml((p.regions || []).join(', '))} • Piso: ${escapeHtml(p.data_classification_floor)} • Autonomia ≤ ${escapeHtml(p.autonomy_ceiling)}</div>
          </div>
          <span class="px-2.5 py-1 rounded-full bg-emerald-500/20 text-emerald-300 font-bold text-[11px]">+${d.applied_controls_created} controle(s) GRC • +${d.applied_risks_created} risco</span>
        </div>
        <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div class="p-3 rounded-xl bg-gray-950 border border-gray-800 space-y-1">
            <div class="font-bold text-amber-300">SLAs de Notificação de Incidente</div>
            ${(p.notification_slas || []).map(s => `<div class="text-[11px] text-gray-300">• <b class="text-cyan-300">${escapeHtml(s.baseline)}</b> (${escapeHtml(s.region)}): ${escapeHtml(s.sla)}</div>`).join('')}
          </div>
          <div class="p-3 rounded-xl bg-gray-950 border border-gray-800 space-y-1">
            <div class="font-bold text-purple-300">Requisitos de Privacidade & Operadores</div>
            ${(p.privacy_requirements || []).map(r => `<div class="text-[11px] text-gray-300">✓ ${escapeHtml(r)}</div>`).join('')}
            <div class="flex flex-wrap gap-1 pt-1">${(p.recommended_operators || []).map(o => `<span class="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/35 text-amber-200 font-mono text-[10px]">${escapeHtml(o)}</span>`).join('')}</div>
          </div>
        </div>
      </div>
    `;
  }
  showToast(`Perfil ${p.profile_code} criado (${p.operational_tier})!`, 'success');
  loadRegulatoryTab();
}

async function submitRegulatoryPack() {
  const raw = document.getElementById('reg-pack-json')?.value;
  let parsed;
  try { parsed = JSON.parse(raw); } catch { return showToast('JSON inválido!', 'error'); }
  const res = await apiFetch('/regulatory/feed/ingest', { method: 'POST', body: JSON.stringify(parsed) });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao alimentar pacote.', 'error');
  showToast(d.summary || 'Pacote ingerido!', 'success');
  loadRegulatoryTab();
}

async function deleteOperationProfile(code) {
  const res = await apiFetch(`/regulatory/profiles/${encodeURIComponent(code)}`, { method: 'DELETE' });
  if (res.ok) {
    showToast(`Perfil ${code} removido.`, 'info');
    loadRegulatoryTab();
  }
}

function loadRegTemplate(kind) {
  const el = document.getElementById('reg-pack-json');
  if (!el) return;
  if (kind === 'xml') {
    el.value = `<rss version="2.0">\n  <channel>\n    <title>Boletim Regulatório Oficial</title>\n    <item>\n      <title>Nova Diretiva de Notificação de Incidentes em 24h</title>\n      <link>https://www.enisa.europa.eu</link>\n      <description>Obrigação obrigatória de reporte inicial em 24h e SBOM CycloneDX.</description>\n      <pubDate>2026-12-31</pubDate>\n    </item>\n  </channel>\n</rss>`;
  } else {
    el.value = JSON.stringify({
      source_label: 'Circular Setorial Oficial 2026',
      baselines: [{
        baseline_code: 'BR-CIRC-2026',
        name: 'Circular Cibernética Setorial 2026',
        authority: 'Regulador Nacional',
        region: 'BR',
        sectors_csv: 'finance',
        operational_tier: 'regulated_critical',
        baseline_version: '2026.1',
        incident_sla: '24h',
        delta_summary: 'Novos controles de cadeia de suprimentos e MFA resistente a phishing.',
      }],
    }, null, 2);
  }
}

function loadRegPackFile(ev) {
  const file = ev.target?.files?.[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    const el = document.getElementById('reg-pack-json');
    if (el) el.value = String(reader.result || '');
    showToast(`Arquivo carregado: ${file.name}`, 'info');
  };
  reader.readAsText(file);
}

async function submitRegulatoryXml() {
  const xml_content = document.getElementById('reg-pack-json')?.value || '';
  const region = document.getElementById('reg-filter-region')?.value || 'GLOBAL';
  const res = await apiFetch('/regulatory/feed/ingest-xml', {
    method: 'POST',
    body: JSON.stringify({ source_label: 'RSS/Atom Upload', xml_content, region, sectors_csv: 'all' }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao ingerir XML/RSS.', 'error');
  showToast(d.summary || 'Feed XML coletado!', 'success');
  loadRegulatoryTab();
}

async function submitAddRegSource(ev) {
  ev.preventDefault();
  const payload = {
    source_code: document.getElementById('reg-src-code')?.value.trim().toUpperCase(),
    name: document.getElementById('reg-src-name')?.value.trim(),
    authority: 'Regulador / Operador',
    region: document.getElementById('reg-filter-region')?.value || 'GLOBAL',
    source_type: document.getElementById('reg-src-url')?.value.trim() ? 'official_rss' : 'airgap_drop',
    feed_url: document.getElementById('reg-src-url')?.value.trim() || null,
  };
  const res = await apiFetch('/regulatory/sources', { method: 'POST', body: JSON.stringify(payload) });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao adicionar fonte.', 'error');
  showToast(`Fonte ${d.source_code} adicionada ao monitoramento!`, 'success');
  ev.target.reset();
  loadRegulatoryTab();
}

async function pollRegulatorySource(code) {
  const res = await apiFetch(`/regulatory/sources/${encodeURIComponent(code)}/poll`, { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao coletar fonte.', 'error');
  showToast(`[${code}] ${d.message}`, d.status === 'polled' ? 'success' : 'info');
  loadRegulatoryTab();
}

async function updateRegAlertStatus(code, status) {
  const res = await apiFetch(`/regulatory/alerts/${encodeURIComponent(code)}/status`, {
    method: 'POST',
    body: JSON.stringify({ status }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao atualizar alerta.', 'error');
  showToast(status === 'adopted' ? `Adotado na baseline ${d.baseline_code}!` : `Alerta marcado como ${status}.`, 'success');
  loadRegulatoryTab();
}

/* ---------- Universal Provider-Agnostic AI Runtime ---------- */
async function loadAiProvidersPanel() {
  const [pRes, aRes] = await Promise.all([apiFetch('/ai-providers/'), apiFetch('/agents/')]);
  if (!pRes.ok) return;
  const pd = await pRes.json();
  const providers = pd.providers || [];
  const grid = document.getElementById('ai-providers-grid');
  if (grid) {
    grid.innerHTML = providers.map(p => {
      const bdr = p.is_default ? 'border-purple-500/60' : (p.is_air_gapped ? 'border-emerald-500/35' : 'border-gray-800');
      const stBadge = p.credentials_ready
        ? '<span class="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[9.5px] font-bold">PRONTO</span>'
        : '<span class="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 text-[9.5px] font-bold">BYOK</span>';
      return `
        <div class="p-3 rounded-xl bg-gray-950 border ${bdr} space-y-1.5">
          <div class="flex items-center justify-between gap-1">
            <span class="font-bold text-white truncate text-[11px]">${escapeHtml(p.provider_code)}</span>
            ${stBadge}
          </div>
          <div class="text-[10.5px] text-gray-300 line-clamp-1">${escapeHtml(p.name)}</div>
          <div class="text-[9.5px] font-mono text-gray-400">Model: <span class="text-cyan-300">${escapeHtml(p.default_model)}</span></div>
          <div class="flex flex-wrap gap-1 text-[9.5px] font-mono">
            <span class="px-1 py-0.2 rounded bg-gray-800 text-amber-300">Teto: ${escapeHtml(p.data_classification_ceiling)}</span>
            ${p.is_air_gapped ? '<span class="px-1 py-0.2 rounded bg-emerald-500/15 text-emerald-300">air-gap</span>' : '<span class="px-1 py-0.2 rounded bg-sky-500/15 text-sky-300">cloud</span>'}
            ${p.is_default ? '<span class="px-1 py-0.2 rounded bg-purple-500/25 text-purple-200">default</span>' : ''}
          </div>
          <div class="flex gap-1 pt-1">
            <button type="button" onclick="testAiProvider('${escapeJsAttr(p.provider_code)}')" class="flex-1 py-1 bg-gray-800 hover:bg-gray-700 text-gray-200 rounded text-[10px] font-semibold">Testar</button>
            ${p.is_default ? '' : `<button type="button" onclick="setDefaultAiProvider('${escapeJsAttr(p.provider_code)}')" class="px-2 py-1 bg-purple-600/25 hover:bg-purple-600 text-purple-200 rounded text-[10px] font-semibold">Padrão</button>`}
          </div>
        </div>
      `;
    }).join('');
  }
  const pSel = document.getElementById('ai-inv-provider');
  if (pSel) {
    pSel.innerHTML = providers.map(p => `<option value="${escapeHtml(p.provider_code)}" ${p.is_default ? 'selected' : ''}>${escapeHtml(p.provider_code)} (${escapeHtml(p.provider_type)})</option>`).join('');
  }
  if (aRes.ok) {
    const agents = await aRes.json();
    const aSel = document.getElementById('ai-inv-agent');
    if (aSel) {
      aSel.innerHTML = agents.map(a => `<option value="${escapeHtml(a.agent_code)}">${escapeHtml(a.agent_code)} — ${escapeHtml(a.name.slice(0, 26))}</option>`).join('');
    }
  }
}

async function testAiProvider(code) {
  const res = await apiFetch(`/ai-providers/${encodeURIComponent(code)}/test`, { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao testar provedor.', 'error');
  showToast(`[${code}] ${d.message}`, d.ready ? 'success' : 'info');
}

async function setDefaultAiProvider(code) {
  const res = await apiFetch(`/ai-providers/${encodeURIComponent(code)}`, { method: 'PUT', body: JSON.stringify({ is_default: true }) });
  if (res.ok) {
    showToast(`Provedor padrão alterado para ${code}!`, 'success');
    loadAiProvidersPanel();
  } else {
    await showApiError(res, `Erro ao definir provedor ${code}`);
  }
}

async function invokeAgentOnSelectedAi() {
  const agent_code = document.getElementById('ai-inv-agent')?.value;
  const provider_code_override = document.getElementById('ai-inv-provider')?.value;
  const data_classification = document.getElementById('ai-inv-class')?.value || 'Internal';
  const prompt = document.getElementById('ai-inv-prompt')?.value.trim();
  if (!agent_code || !prompt) return showToast('Selecione o agente e informe a instrução.', 'error');
  const res = await apiFetch('/ai-providers/invoke-agent', {
    method: 'POST',
    body: JSON.stringify({ agent_code, provider_code_override, data_classification, prompt }),
  });
  const d = await res.json().catch(() => ({}));
  const out = document.getElementById('ai-inv-output');
  if (out) {
    const meta = d.blocked_by_guardrail
      ? `BLOCKED_BY_GUARDRAIL`
      : `requested=${d.requested_provider} | used=${d.used_provider} (${d.model}) | class=${d.data_classification} | fallback=${d.fallback_used} | pii_redacted=${d.pii_redacted_count} | ${d.latency_ms}ms`;
    out.textContent = `${meta}${d.fallback_reason ? `\nMotivo fallback: ${d.fallback_reason}` : ''}\n\n${d.output || d.detail || ''}`;
  }
  if (res.ok) showToast(d.blocked_by_guardrail ? 'Bloqueado pelo Guardrail!' : `Executado via ${d.used_provider}!`, d.blocked_by_guardrail ? 'error' : 'success');
  else showToast(d.detail || 'Erro ao executar agente.', 'error');
}

/* ---------- Threat Intelligence Discovery Harvesting & Sharing Hub ---------- */
async function loadThreatIntelHub() {
  const res = await apiFetch('/threat-intel-hub/summary');
  if (!res.ok) return;
  const d = await res.json();
  const badge = document.getElementById('ti-hub-badge');
  if (badge) badge.textContent = `Descobertas pendentes: ${d.pending_discoveries_count}`;
  const kpis = document.getElementById('ti-hub-kpis');
  if (kpis) {
    kpis.innerHTML = [
      ['Total de IoCs', d.total_iocs, 'purple'],
      ['Bloqueados na Borda', d.blocked_iocs, 'emerald'],
      ['Novas Descobertas', d.pending_discoveries_count, 'amber'],
      ['Destinos Intel/SIEM', d.sharing_targets_connected, 'cyan'],
    ].map(([l, v, c]) => `
      <div class="p-3 rounded-xl bg-gray-950 border border-gray-800">
        <div class="text-[10px] text-gray-400 uppercase font-semibold">${escapeHtml(l)}</div>
        <div class="text-xl font-extrabold text-${c}-400 font-mono">${escapeHtml(String(v))}</div>
      </div>
    `).join('');
  }
}

async function runThreatIntelHarvest(dryRun) {
  const tlp = document.getElementById('ti-hub-tlp')?.value || 'TLP:AMBER';
  const res = await apiFetch('/threat-intel-hub/harvest', {
    method: 'POST',
    body: JSON.stringify({ dry_run: dryRun, tlp, include_internal_ips: false, min_confidence: 65 }),
  });
  const d = await res.json().catch(() => ({}));
  const out = document.getElementById('ti-hub-output');
  if (out) {
    out.classList.remove('hidden');
    out.textContent = JSON.stringify(d, null, 2);
  }
  if (res.ok) {
    showToast(d.message || 'Coleta concluída!', dryRun ? 'info' : 'success');
    loadThreatIntelHub();
    if (!dryRun) loadDefensiveTab();
  } else {
    showToast(d.detail || 'Erro na coleta de Threat Intel.', 'error');
  }
}

async function downloadThreatIntelFeed(fmt) {
  const tlp = encodeURIComponent(document.getElementById('ti-hub-tlp')?.value || 'TLP:AMBER');
  const url = fmt === 'csv' ? '/threat-intel-hub/export/csv' : `/threat-intel-hub/export/${fmt}?tlp=${tlp}`;
  const res = await apiFetch(url);
  if (!res.ok) return showToast('Erro ao exportar feed.', 'error');
  const blob = await res.blob();
  const ext = fmt === 'csv' ? 'csv' : 'json';
  triggerBlobDownload(blob, `panthera-threat-intel-${fmt}.${ext}`);
  showToast(`Feed ${fmt.toUpperCase()} exportado!`, 'success');
}

async function publishThreatIntelPackage() {
  const tlp = document.getElementById('ti-hub-tlp')?.value || 'TLP:AMBER';
  const res = await apiFetch('/threat-intel-hub/publish', {
    method: 'POST',
    body: JSON.stringify({ format: 'stix21', tlp, min_confidence: 70 }),
  });
  const d = await res.json().catch(() => ({}));
  const out = document.getElementById('ti-hub-output');
  if (out) {
    out.classList.remove('hidden');
    out.textContent = JSON.stringify(d, null, 2);
  }
  if (res.ok) showToast(`Pacote STIX 2.1 publicado (sha256:${(d.bundle_sha256 || '').slice(0, 12)})!`, 'success');
  else showToast(d.detail || 'Erro ao publicar pacote.', 'error');
}

/* ---------- Guided Institutional Security Lifecycle ---------- */
async function loadGuidedChecklist() {
  const res = await apiFetch('/guided/checklist');
  if (!res.ok) return;
  const d = await res.json();
  const badge = document.getElementById('guided-progress-badge');
  if (badge) badge.textContent = `${d.completed_steps}/${d.total_steps} (${d.progress_pct}%)`;
  const grid = document.getElementById('guided-steps-grid');
  if (grid) {
    grid.innerHTML = (d.steps || []).map(s => `
      <button type="button" onclick="switchTab('${escapeJsAttr(s.tab)}')" class="text-left p-3 rounded-xl bg-gray-950 border ${s.done ? 'border-emerald-500/45' : 'border-amber-500/35'} hover:bg-gray-900 transition space-y-1">
        <div class="flex items-center justify-between gap-2">
          <span class="font-bold text-white text-[11px]">${s.done ? '✅' : '⏳'} ${s.step}. ${escapeHtml(s.title)}</span>
          <span class="text-[9.5px] font-mono text-cyan-300">→</span>
        </div>
        <div class="text-[10px] font-mono text-gray-400 truncate">${escapeHtml(s.metric)}</div>
      </button>
    `).join('');
  }
}

async function runSmartAutoIngest() {
  const raw = document.getElementById('ingest-json-input')?.value || '';
  let parsed;
  try { parsed = JSON.parse(raw); } catch { return showToast('JSON inválido!', 'error'); }
  const selClass = document.getElementById('ingest-classification')?.value || undefined;
  const body = {
    payload: parsed.payload !== undefined ? parsed.payload : parsed,
    source_vendor: parsed.source_vendor || 'Guided Institutional Import',
    source_type: parsed.source_type || 'auto',
    data_classification: selClass || parsed.data_classification || undefined,
    signature_bundle: parsed.signature_bundle || undefined,
    auto_correlate: true,
  };
  const res = await apiFetch('/guided/auto-ingest', { method: 'POST', body: JSON.stringify(body) });
  const d = await res.json().catch(() => ({}));
  const out = document.getElementById('guided-output');
  if (out) { out.classList.remove('hidden'); out.textContent = JSON.stringify(d, null, 2); }
  if (res.ok) {
    showToast(`Detectado [${d.detected_source_type}] e ingerido (${d.ingest_result?.batch_id})!`, 'success');
    loadIngestTab();
  } else {
    showToast(d.detail || 'Erro na ingestão inteligente.', 'error');
  }
}

async function runGuidedContainRemediate(dryRun) {
  const res = await apiFetch('/guided/contain-and-remediate', {
    method: 'POST',
    body: JSON.stringify({ dry_run: dryRun, open_tickets: true, harvest_intel: true, tlp: 'TLP:AMBER' }),
  });
  const d = await res.json().catch(() => ({}));
  const out = document.getElementById('guided-output');
  if (out) { out.classList.remove('hidden'); out.textContent = JSON.stringify(d, null, 2); }
  if (res.ok) {
    showToast(d.summary || 'Ciclo concluído!', dryRun ? 'info' : 'success');
    loadGuidedChecklist();
    if (!dryRun) loadIngestTab();
  } else {
    showToast(d.detail || 'Erro no ciclo guiado.', 'error');
  }
}

/* ---------- Global UN ISIC Rev. 4 (A-U) + Section C (10-33) + GICS Matrix ---------- */
async function loadIsicGicsMatrix() {
  const q = encodeURIComponent(document.getElementById('isic-search-input')?.value || '');
  const tier = encodeURIComponent(document.getElementById('isic-tier-filter')?.value || '');
  const [secRes, mfgRes, eqRes] = await Promise.all([
    apiFetch(`/taxonomy/isic-gics?q=${q}&tier=${tier}`),
    apiFetch(`/taxonomy/manufacturing-c?q=${q}&tier=${tier}`),
    apiFetch('/taxonomy/equivalences'),
  ]);
  if (secRes.ok) {
    const d = await secRes.json();
    const sections = d.sections || [];
    if (!q && !tier) {
      state.isicSections = sections;
      populateOrgIsicSelect(sections);
    }
    const secCnt = document.getElementById('isic-sections-count');
    if (secCnt) secCnt.textContent = `${d.filtered_count ?? sections.length}/${d.total_sections ?? 21}`;
    const tbody = document.getElementById('isic-matrix-tbody');
    if (tbody) {
      tbody.innerHTML = sections.map(r => {
        const tCls = r.operational_tier === 'sovereign_defense' ? 'bg-red-500/15 text-red-300' : (r.operational_tier === 'regulated_critical' ? 'bg-amber-500/15 text-amber-300' : 'bg-emerald-500/15 text-emerald-300');
        const fw = (r.primary_frameworks || []).join(', ');
        return `
          <tr class="hover:bg-gray-900/55 align-top transition">
            <td class="p-2 font-mono font-extrabold text-amber-300 text-xs">${escapeHtml(r.isic_code)}</td>
            <td class="p-2 font-bold text-white">${escapeHtml(r.section_name)}</td>
            <td class="p-2 text-cyan-200">${escapeHtml(r.gics_sector)}</td>
            <td class="p-2 text-gray-300">${escapeHtml(r.global_industries)}</td>
            <td class="p-2 whitespace-nowrap">
              <span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold ${tCls}">${escapeHtml(r.operational_tier)}</span>
              <div class="text-[9.5px] text-gray-400 font-mono mt-0.5">${escapeHtml((r.primary_frameworks || []).slice(0, 2).join(' • '))}</div>
            </td>
            <td class="p-2 text-right whitespace-nowrap space-x-1">
              <button type="button" onclick="selectIsicForOperation('${escapeJsAttr(r.isic_code)}', '${escapeJsAttr(r.section_name)}', '${escapeJsAttr(r.panthera_sector_key)}', '${escapeJsAttr(r.operational_tier)}', '${escapeJsAttr(fw)}')" class="px-2 py-1 rounded bg-cyan-500/15 hover:bg-cyan-500 hover:text-black border border-cyan-500/35 text-cyan-200 text-[10px] font-bold transition" title="Pré-preencher Customizador Regulatório">Customizar</button>
              <button type="button" onclick="openAddOrgFromIsic('${escapeJsAttr(r.isic_code)}', '${escapeJsAttr(r.section_name)}', '${escapeJsAttr(r.panthera_sector_key)}')" class="px-2 py-1 rounded bg-amber-500/15 hover:bg-amber-500 hover:text-black border border-amber-500/35 text-amber-200 text-[10px] font-bold transition" title="Criar Entidade com este ISIC">+ Entidade</button>
            </td>
          </tr>
        `;
      }).join('') || '<tr><td colspan="6" class="p-3 text-center text-gray-500">Nenhuma seção encontrada.</td></tr>';
    }
  }
  if (mfgRes.ok) {
    const m = await mfgRes.json();
    const cnt = document.getElementById('isic-mfg-count');
    if (cnt) cnt.textContent = `${m.filtered_count}/${m.total_divisions} divisões`;
    const grid = document.getElementById('isic-mfg-grid');
    if (grid) {
      grid.innerHTML = (m.divisions || []).map(x => {
        const bdr = x.tier === 'sovereign_defense' ? 'border-red-500/40 hover:border-red-400' : (x.tier === 'regulated_critical' ? 'border-amber-500/35 hover:border-amber-400' : 'border-gray-800 hover:border-cyan-500/50');
        const mappedSector = x.division === '30' ? 'defense_aerospace' : (x.division === '21' || x.division === '32' ? 'healthcare' : (x.division === '26' ? 'technology' : 'industrial'));
        return `
          <button type="button" onclick="selectIsicForOperation('C-${escapeJsAttr(x.division)}', '${escapeJsAttr(x.name)}', '${mappedSector}', '${escapeJsAttr(x.tier)}', '${escapeJsAttr(x.profile)}')" class="text-left p-2.5 rounded-xl bg-gray-950 border ${bdr} space-y-0.5 transition cursor-pointer">
            <div class="flex justify-between items-center gap-1">
              <span class="font-mono font-extrabold text-cyan-300 text-[10.5px]">ISIC ${escapeHtml(x.division)}</span>
              <span class="text-[9px] font-mono text-gray-400">${escapeHtml(x.profile)}</span>
            </div>
            <div class="font-semibold text-white text-[10.5px] leading-snug">${escapeHtml(x.name)}</div>
            <div class="text-[9.5px] text-gray-500">${escapeHtml(x.group)}</div>
          </button>
        `;
      }).join('');
    }
  }
  if (eqRes.ok) {
    const e = await eqRes.json();
    const eg = document.getElementById('isic-equiv-grid');
    if (eg) {
      eg.innerHTML = (e.equivalences || []).map(x => `
        <div class="p-2.5 rounded-xl bg-gray-950 border border-gray-800 space-y-1">
          <div class="font-bold text-amber-300 text-[10.5px]">${escapeHtml(x.standard)}</div>
          <div class="text-[9.5px] font-mono text-cyan-300">${escapeHtml(x.scope)}</div>
          <div class="text-[10px] text-gray-300">${escapeHtml(x.structure)}</div>
          <div class="text-[9.5px] text-gray-500">${escapeHtml(x.usage)}</div>
        </div>
      `).join('');
    }
  }
}

function populateOrgIsicSelect(sections) {
  const sel = document.getElementById('org-isic-select');
  if (!sel || !sections?.length) return;
  const current = sel.value;
  sel.innerHTML = '<option value="">Selecionar seção ISIC (A–U)...</option>' + sections.map(s =>
    `<option value="${escapeHtml(s.isic_code)}" data-sector="${escapeHtml(s.panthera_sector_key)}" data-gics="${escapeHtml(s.gics_sector)}">ISIC ${escapeHtml(s.isic_code)} — ${escapeHtml(s.section_name)} (${escapeHtml(s.gics_sector)})</option>`
  ).join('');
  if (current) sel.value = current;
}

function onOrgIsicSelected(isicCode) {
  if (!isicCode) return;
  const sec = (state.isicSections || []).find(s => s.isic_code === isicCode);
  if (!sec) return;
  const secSel = document.getElementById('org-sector');
  const catSel = document.getElementById('org-category');
  const notesEl = document.getElementById('org-notes');
  const codeEl = document.getElementById('org-code');
  if (secSel && sec.panthera_sector_key) secSel.value = sec.panthera_sector_key;
  const sp = (state.sectorProfiles || []).find(s => s.sector_key === sec.panthera_sector_key);
  if (sp && catSel) catSel.value = sp.entity_category;
  if (codeEl && !codeEl.value) {
    codeEl.value = `ORG-ISIC-${isicCode}-${String((state.organizations || []).length + 1).padStart(2, '0')}`;
  }
  const tag = `[ISIC Rev. 4: ${sec.isic_code} | GICS: ${sec.gics_sector}]`;
  if (notesEl && !notesEl.value.includes('ISIC Rev. 4:')) {
    notesEl.value = notesEl.value ? `${tag} ${notesEl.value}` : `${tag} ${sec.section_name}`;
  }
}

function openAddOrgFromIsic(isicCode, sectionName, pantheraSector) {
  openAddOrgModal(pantheraSector);
  const sel = document.getElementById('org-isic-select');
  if (sel) sel.value = isicCode;
  onOrgIsicSelected(isicCode);
  showToast(`Formulário preenchido com ISIC ${isicCode} — ${sectionName}`, 'info');
}

async function selectIsicForOperation(isicCode, label, pantheraSector, tier, frameworksText) {
  switchTab('regulatory');
  setTimeout(() => {
    const nameEl = document.getElementById('reg-op-name');
    const secEl = document.getElementById('reg-op-sector');
    const tierEl = document.getElementById('reg-op-tier');
    const descEl = document.getElementById('reg-op-desc');
    if (nameEl) nameEl.value = `Operação ISIC ${isicCode} — ${label}`.slice(0, 110);
    if (secEl && pantheraSector) secEl.value = pantheraSector;
    if (tierEl && tier) tierEl.value = tier;
    if (descEl) {
      descEl.value = `Operação classificada em UN ISIC Rev. 4 [${isicCode}] (${label}), nível segregado ${tier}. Normas/perfis de referência: ${frameworksText}.`;
    }
    const tierFilter = document.getElementById('reg-filter-tier');
    if (tierFilter && tier) tierFilter.value = tier;
    if (typeof loadRegulatoryBaselines === 'function') loadRegulatoryBaselines();
    nameEl?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    nameEl?.focus();
    showToast(`Operação pré-configurada com ISIC ${isicCode} (${tier}). Clique em "Customizar Operação" para aplicar.`, 'success');
  }, 150);
}

async function exportTaxonomyCsv(scope) {
  const res = await apiFetch(`/taxonomy/export/csv?scope=${encodeURIComponent(scope)}`);
  if (!res.ok) return showToast('Erro ao exportar matriz.', 'error');
  const blob = await res.blob();
  triggerBlobDownload(blob, `panthera-matriz-isic-gics-${scope}.csv`);
  showToast(`Matriz ISIC/GICS (${scope}) exportada para planilha (.csv)!`, 'success');
}

/* ---------- Production Readiness & Assurance Evidence Pack (v2027.35) ---------- */
async function loadReadinessScorecard() {
  const res = await apiFetch('/readiness/scorecard');
  if (!res.ok) return;
  const d = await res.json();
  const badge = document.getElementById('readiness-score-badge');
  if (badge) badge.textContent = `${d.readiness_score_pct}%`;
  const pills = document.getElementById('readiness-summary-pills');
  if (pills && d.summary) {
    pills.innerHTML = `
      <span class="px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/35 text-emerald-300 font-bold">✓ ${d.summary.pass} Pass</span>
      <span class="px-2.5 py-1 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-300 font-bold">⚠ ${d.summary.warn} Warn</span>
      <span class="px-2.5 py-1 rounded-full bg-red-500/15 border border-red-500/35 text-red-300 font-bold">● ${d.summary.action_required} Action Required</span>
      <span class="px-2.5 py-1 rounded-full bg-gray-900 border border-gray-800 text-gray-300 font-mono">${escapeHtml(d.database_engine)} • ${escapeHtml(d.redis_mode)}</span>
    `;
  }
  const grid = document.getElementById('readiness-checks-grid');
  if (grid) {
    grid.innerHTML = (d.checks || []).map(c => {
      const cls = c.status === 'pass'
        ? 'border-emerald-500/30 bg-emerald-950/15'
        : (c.status === 'warn' ? 'border-amber-500/30 bg-amber-950/15' : 'border-red-500/35 bg-red-950/15');
      const tagCls = c.status === 'pass'
        ? 'bg-emerald-500/20 text-emerald-300'
        : (c.status === 'warn' ? 'bg-amber-500/20 text-amber-300' : 'bg-red-500/20 text-red-300');
      return `
        <div class="p-3 rounded-xl border ${cls} space-y-1">
          <div class="flex items-center justify-between gap-2">
            <span class="font-bold text-white text-[11px]">${escapeHtml(c.title)}</span>
            <span class="px-1.5 py-0.5 rounded font-mono text-[9.5px] font-bold uppercase ${tagCls}">${escapeHtml(c.status)}</span>
          </div>
          <div class="text-[10.5px] text-gray-300">${escapeHtml(c.detail)}</div>
          ${c.remediation ? `<div class="text-[10px] text-amber-200/90">→ ${escapeHtml(c.remediation)}</div>` : ''}
        </div>
      `;
    }).join('');
  }
}

async function exportEvidencePack(format) {
  const res = await apiFetch(`/readiness/evidence-pack?format=${encodeURIComponent(format)}`);
  if (!res.ok) return showToast('Erro ao exportar Evidence Pack.', 'error');
  const blob = await res.blob();
  triggerBlobDownload(blob, `panthera-assurance-evidence-pack.${format}`);
  showToast(`Evidence Pack (.${format}) exportado!`, 'success');
}

async function signAndVerifyEvidencePack() {
  const signRes = await apiFetch('/readiness/evidence-pack/signed');
  if (!signRes.ok) return showToast('Erro ao assinar Evidence Pack.', 'error');
  const env = await signRes.json();
  const verRes = await apiFetch('/readiness/evidence-pack/verify', {
    method: 'POST',
    body: JSON.stringify(env),
  });
  const ver = verRes.ok ? await verRes.json() : { valid: false, reason: 'Falha na verificação' };
  const banner = document.getElementById('evidence-signature-banner');
  if (banner) {
    banner.classList.remove('hidden');
    banner.className = `p-3 rounded-xl bg-gray-950 border ${ver.valid ? 'border-emerald-500/45 text-emerald-200' : 'border-red-500/50 text-red-200'} text-[11px] font-mono space-y-1`;
    banner.innerHTML = `
      <div class="font-bold">${ver.valid ? '✓ Assinatura Ed25519 Verificada Offline (Íntegra)' : '✕ Falha na Assinatura Ed25519'}</div>
      <div>Key Fingerprint: <span class="text-cyan-300">${escapeHtml(env.key_fingerprint)}</span> • Alg: ${escapeHtml(env.algorithm)}</div>
      <div class="truncate">SHA-256: <span class="text-amber-300">${escapeHtml(env.canonical_sha256)}</span></div>
      <div class="text-[10px] text-gray-400">Assinado em ${escapeHtml(env.signed_at)} — Baixado arquivo JSON verificável offline.</div>
    `;
  }
  const blob = new Blob([JSON.stringify(env, null, 2)], { type: 'application/json' });
  triggerBlobDownload(blob, 'panthera-evidence-pack.ed25519.signed.json');
  showToast(ver.valid ? `Evidence Pack assinado (${env.key_fingerprint}) e verificado!` : 'Assinatura inválida!', ver.valid ? 'success' : 'error');
}

/* ---------- Continuous Attack Paths & Blast Radius (v2027.36) ---------- */
async function loadAttackPaths() {
  const sev = encodeURIComponent(document.getElementById('ap-severity-filter')?.value || '');
  const res = await apiFetch(`/attack-paths/analyze?severity=${sev}`);
  if (!res.ok) return;
  const d = await res.json();
  const pills = document.getElementById('ap-summary-pills');
  if (pills) {
    pills.innerHTML = `
      <span class="px-2.5 py-1 rounded-full bg-gray-900 border border-gray-800 text-gray-200 font-bold">${d.total_paths} caminhos</span>
      <span class="px-2.5 py-1 rounded-full bg-red-500/15 border border-red-500/35 text-red-300 font-bold">${d.critical_active_paths} críticos ativos</span>
      <span class="px-2.5 py-1 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-300 font-bold">Blast Radius máx: ${d.max_blast_radius_assets} ativos</span>
      <span class="px-2.5 py-1 rounded-full bg-cyan-500/15 border border-cyan-500/35 text-cyan-300 font-bold">${d.active_incidents_correlated} incidentes ativos</span>
    `;
  }
  const plist = document.getElementById('ap-paths-list');
  if (plist) {
    plist.innerHTML = (d.paths || []).slice(0, 8).map(p => {
      const sCls = p.severity === 'Critical' ? 'bg-red-500/20 text-red-300' : (p.severity === 'High' ? 'bg-amber-500/20 text-amber-300' : 'bg-emerald-500/20 text-emerald-300');
      const hopsHtml = (p.hops || []).map((h, i) => `
        <div class="flex items-center gap-1.5 min-w-0">
          ${i > 0 ? '<span class="text-red-400 font-bold">→</span>' : ''}
          <span class="px-2 py-1 rounded-lg bg-gray-900 border border-gray-800 text-[10px] truncate max-w-[200px]" title="${escapeHtml(h.stage + ': ' + h.node)}">
            <b class="text-cyan-300">${escapeHtml(h.mitre)}</b> ${escapeHtml(h.node)}
          </span>
        </div>
      `).join('');
      return `
        <div class="p-3 rounded-xl bg-gray-950 border ${p.is_active_risk ? 'border-red-500/30' : 'border-emerald-500/25'} space-y-2">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="font-bold text-white text-[11px]">${escapeHtml(p.path_id)} • ${escapeHtml(p.category)}</div>
            <div class="flex items-center gap-1.5">
              <span class="font-mono text-[10.5px] font-bold text-amber-300">Score ${p.risk_score}</span>
              <span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold ${sCls}">${escapeHtml(p.severity)}</span>
              <span class="text-[9.5px] text-gray-400 font-mono">Detecção ${p.detection_coverage_pct}%</span>
            </div>
          </div>
          <div class="flex flex-wrap items-center gap-1.5">${hopsHtml}</div>
        </div>
      `;
    }).join('') || '<div class="p-3 text-gray-500">Nenhum caminho encontrado neste filtro.</div>';
  }
  const clist = document.getElementById('ap-chokes-list');
  if (clist) {
    clist.innerHTML = (d.top_choke_points || []).map(c => `
      <div class="p-3 rounded-xl bg-gray-950 border border-amber-500/30 space-y-1.5">
        <div class="flex items-start justify-between gap-2">
          <span class="font-bold text-white text-[11px]">${escapeHtml(c.label)}</span>
          <span class="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 font-mono text-[9.5px] font-bold whitespace-nowrap">Quebra ${c.paths_broken}x</span>
        </div>
        <div class="text-[10px] text-gray-400">${escapeHtml(c.control_type)} • ${escapeHtml(c.recommendation)}</div>
        <button type="button" onclick="queueChokePointApproval('${escapeJsAttr(c.choke_id)}', '${escapeJsAttr(c.label)}', '${escapeJsAttr(c.target)}', '${escapeJsAttr(c.recommendation)}')" class="w-full py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500 hover:text-black border border-cyan-500/35 text-cyan-200 font-bold text-[10px] transition">Solicitar Aprovação 4-Olhos</button>
      </div>
    `).join('');
  }
}

async function queueChokePointApproval(chokeId, label, target, recommendation) {
  const res = await apiFetch(`/attack-paths/choke-points/${encodeURIComponent(chokeId)}/remediate`, {
    method: 'POST',
    body: JSON.stringify({ label, target, recommendation, risk_tier: 'High' }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao enfileirar remediação.', 'error');
  showToast(d.message || 'Enviado para Fila 4-Olhos!', 'success');
}

/* ---------- Dual-Control / 4-Eyes Approval Queue (v2027.36) ---------- */
async function loadApprovalsQueue() {
  const res = await apiFetch('/approvals/');
  if (!res.ok) return;
  const d = await res.json();
  const pills = document.getElementById('apr-summary-pills');
  if (pills && d.summary) {
    pills.innerHTML = `
      <span class="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 font-bold">${d.summary.pending} pendentes</span>
      <span class="px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 font-bold">${d.summary.approved} aprovadas</span>
      <span class="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 font-bold">${d.summary.executed} executadas</span>
      <span class="px-2 py-0.5 rounded-full bg-red-500/15 text-red-300 font-bold">${d.summary.rejected} rejeitadas</span>
    `;
  }
  const list = document.getElementById('apr-requests-list');
  if (list) {
    list.innerHTML = (d.requests || []).map(r => {
      const sCls = r.status === 'executed' ? 'bg-emerald-500/20 text-emerald-300' : (r.status === 'approved' ? 'bg-cyan-500/20 text-cyan-300' : (r.status === 'rejected' ? 'bg-red-500/20 text-red-300' : 'bg-amber-500/20 text-amber-300'));
      return `
        <div class="p-3 rounded-xl bg-gray-950 border border-gray-800 flex flex-wrap items-center justify-between gap-3">
          <div class="space-y-0.5 min-w-0 flex-1">
            <div class="flex flex-wrap items-center gap-1.5">
              <span class="font-mono font-bold text-cyan-300">${escapeHtml(r.request_code)}</span>
              <span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold uppercase ${sCls}">${escapeHtml(r.status)}</span>
              <span class="text-white font-bold">${escapeHtml(r.title)}</span>
            </div>
            <div class="text-[10.5px] text-gray-400">Alvo: <span class="font-mono text-gray-300">${escapeHtml(r.target_resource)}</span> • Maker: <span class="text-amber-300">${escapeHtml(r.requested_by)}</span>${r.approved_by ? ` • Checker: <span class="text-emerald-300">${escapeHtml(r.approved_by)}</span>` : ''}</div>
            <div class="text-[10px] text-gray-500">${escapeHtml(r.execution_result || r.decision_notes || r.justification)}</div>
          </div>
          <div class="flex flex-wrap gap-1.5 text-[10.5px]">
            ${r.status === 'pending' ? `
              <button type="button" onclick="decideApproval('${escapeJsAttr(r.request_code)}', 'approve')" class="px-2.5 py-1 rounded bg-emerald-600/25 hover:bg-emerald-600 text-emerald-200 hover:text-white font-bold">Aprovar (CISO)</button>
              <button type="button" onclick="decideApproval('${escapeJsAttr(r.request_code)}', 'reject')" class="px-2.5 py-1 rounded bg-red-600/20 hover:bg-red-600 text-red-300 hover:text-white font-semibold">Rejeitar</button>
            ` : ''}
            ${r.status === 'approved' ? `
              <button type="button" onclick="executeApproval('${escapeJsAttr(r.request_code)}')" class="px-2.5 py-1 rounded bg-amber-500 hover:bg-amber-400 text-black font-bold">Executar</button>
            ` : ''}
          </div>
        </div>
      `;
    }).join('');
  }
}

async function submitApprovalRequestForm(ev) {
  ev.preventDefault();
  const payload = {
    action_type: document.getElementById('apr-action-type')?.value,
    target_resource: document.getElementById('apr-target')?.value.trim(),
    title: document.getElementById('apr-title')?.value.trim(),
    justification: document.getElementById('apr-justification')?.value.trim(),
    risk_tier: document.getElementById('apr-risk-tier')?.value || 'High',
  };
  const res = await apiFetch('/approvals/', { method: 'POST', body: JSON.stringify(payload) });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao criar solicitação.', 'error');
  ev.target.reset();
  showToast(`Solicitação ${d.request_code} criada e registrada em trilha SHA-256!`, 'success');
  loadApprovalsQueue();
}

async function decideApproval(code, decision) {
  const res = await apiFetch(`/approvals/${encodeURIComponent(code)}/decide`, {
    method: 'POST',
    body: JSON.stringify({
      decision,
      notes: decision === 'approve' ? 'Aprovado após revisão 4-olhos.' : 'Rejeitado na revisão 4-olhos.',
      reviewer_username: 'ciso_lead',
      reviewer_role: 'ciso_grc',
    }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Bloqueado pela política 4-Olhos.', 'error');
  showToast(`Solicitação ${code}: ${d.status}!`, 'success');
  loadApprovalsQueue();
}

async function executeApproval(code) {
  const res = await apiFetch(`/approvals/${encodeURIComponent(code)}/execute`, { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao executar.', 'error');
  showToast(`Solicitação ${code} executada e auditada!`, 'success');
  loadApprovalsQueue();
}

/* ---------- Command & Vision: Unified Asset Reconciliation & Hardening (v2027.37) ---------- */
async function loadAssetsCommandTab() {
  const q = encodeURIComponent(document.getElementById('assets-search-input')?.value || '');
  const provider = encodeURIComponent(document.getElementById('assets-provider-filter')?.value || '');
  const cat = encodeURIComponent(document.getElementById('assets-category-filter')?.value || '');
  const st = encodeURIComponent(document.getElementById('assets-status-filter')?.value || '');
  const hub = encodeURIComponent(state.selectedMapHub || '');
  loadGlobalAssetMap();
  const res = await apiFetch(`/asset-command/assets?q=${q}&provider=${provider}&category=${cat}&security_status=${st}&hub_code=${hub}`);
  if (!res.ok) return;
  const d = await res.json();
  const s = d.summary || {};
  const kpi = document.getElementById('assets-kpi-bar');
  if (kpi) {
    kpi.innerHTML = [
      ['Total Reconciliados', s.total_assets, 'text-white', `${s.filtered_count} exibidos`],
      ['Cloud / Hyperscalers', s.cloud_hyperscaler_assets, 'text-cyan-300', 'AWS/Azure/GCP/K8s/SaaS'],
      ['On-Prem / Edge / OT', s.onprem_edge_ot_assets, 'text-amber-300', 'Híbrido & legado'],
      ['Hardening Médio', `${s.avg_hardening_score}%`, s.avg_hardening_score >= 75 ? 'text-emerald-300' : 'text-amber-300', 'Postura de blindagem'],
      ['Críticos / Expostos', s.critical_or_exposed, s.critical_or_exposed > 0 ? 'text-red-300' : 'text-emerald-300', `${s.needs_review} p/ revisão`],
      ['Testados pelo Agente', s.tested_by_agent, 'text-emerald-300', 'AGT-ASSET-TEST-01'],
    ].map(([lbl, val, cls, sub]) => `
      <div class="glass-card rounded-xl p-3 border border-gray-800/80">
        <div class="text-[10px] text-gray-400 uppercase font-semibold">${escapeHtml(lbl)}</div>
        <div class="text-xl font-extrabold font-mono ${cls} mt-0.5">${escapeHtml(String(val ?? 0))}</div>
        <div class="text-[10px] text-gray-500">${escapeHtml(sub)}</div>
      </div>
    `).join('');
  }
  const tbody = document.getElementById('assets-command-tbody');
  const assets = d.assets || [];
  if (tbody) {
    tbody.innerHTML = assets.map(a => {
      const stCls = a.security_status === 'Critical' ? 'bg-red-500/20 text-red-300' : (a.security_status === 'Exposed' ? 'bg-amber-500/20 text-amber-300' : (a.security_status === 'Protected' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-blue-500/20 text-blue-300'));
      const sel = state.selectedAssetUid === a.asset_uid ? 'bg-emerald-500/10' : '';
      return `
        <tr class="hover:bg-gray-900/60 align-top cursor-pointer ${sel}" onclick="openAssetDossier('${escapeJsAttr(a.asset_uid)}')">
          <td class="p-2.5">
            <div class="font-bold text-white leading-snug">${escapeHtml(a.name)}</div>
            <div class="text-[9.5px] font-mono text-gray-400">${escapeHtml(a.asset_uid)} • ${(a.sources || []).length} fonte(s) • ${(a.discovered_services || []).length} svc</div>
            ${(a.open_cves_count || a.open_incidents_count || a.open_findings_count) ? `<div class="text-[9.5px] text-red-300 font-mono mt-0.5">${a.open_cves_count} CVE • ${a.open_incidents_count} inc • ${a.open_findings_count} pentest</div>` : ''}
          </td>
          <td class="p-2.5 whitespace-nowrap">
            <span class="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono text-[9.5px] font-bold">${escapeHtml(a.provider_label)}</span>
            <div class="text-[10px] text-gray-400 mt-0.5">${escapeHtml(a.asset_category)} • ${escapeHtml(a.region)}</div>
          </td>
          <td class="p-2.5 min-w-[115px] font-mono text-[10px]">
            <div class="flex justify-between"><span class="text-red-300">R ${a.risk_score}</span><span class="text-emerald-300">H ${a.hardening_score}%</span></div>
            <div class="w-full h-1.5 bg-gray-800 rounded-full overflow-hidden mt-1"><div class="h-full ${a.hardening_score >= 75 ? 'bg-emerald-500' : (a.hardening_score >= 55 ? 'bg-amber-500' : 'bg-red-500')}" style="width:${Math.min(100, a.hardening_score)}%"></div></div>
          </td>
          <td class="p-2.5 whitespace-nowrap">
            <span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold ${stCls}">${escapeHtml(a.security_status)}</span>
            <div class="text-[9px] text-gray-500 mt-0.5">${escapeHtml(a.reconciliation_status)} • ${escapeHtml(a.criticality)}</div>
          </td>
          <td class="p-2.5 text-right whitespace-nowrap space-x-1" onclick="event.stopPropagation()">
            <button type="button" onclick="openAssetDossier('${escapeJsAttr(a.asset_uid)}')" class="px-2 py-1 rounded bg-gray-800 hover:bg-gray-700 text-gray-200 text-[10px] font-semibold">Dossiê</button>
            <button type="button" onclick="runSingleAssetTest('${escapeJsAttr(a.asset_uid)}')" class="px-2 py-1 rounded bg-amber-500/20 hover:bg-amber-500 hover:text-black border border-amber-500/40 text-amber-200 text-[10px] font-bold">Testar</button>
          </td>
        </tr>
      `;
    }).join('') || '<tr><td colspan="5" class="p-4 text-center text-gray-500">Nenhum ativo encontrado neste filtro.</td></tr>';
  }
  if (!state.selectedAssetUid && assets.length) {
    openAssetDossier(assets[0].asset_uid);
  }
}

async function openAssetDossier(assetUid) {
  state.selectedAssetUid = assetUid;
  const res = await apiFetch(`/asset-command/assets/${encodeURIComponent(assetUid)}`);
  if (!res.ok) return;
  const d = await res.json();
  const a = d.asset;
  const guide = d.hardening_guide || [];
  const run = d.latest_test_run;
  const panel = document.getElementById('asset-dossier-panel');
  if (!panel) return;

  const svcsHtml = (a.discovered_services || []).map(sv => `
    <div class="px-2 py-1 rounded-lg bg-gray-950 border border-gray-800 text-[10px]">
      <span class="font-bold text-cyan-300">${escapeHtml(sv.name)}</span>
      <span class="font-mono text-gray-400">(${escapeHtml(sv.port)} • ${escapeHtml(sv.protocol)})</span>
      <div class="text-[9.5px] text-gray-500">${escapeHtml(sv.note)}</div>
    </div>
  `).join('');

  const guideHtml = guide.map(g => {
    const pCls = g.priority === 'P0' ? 'bg-red-500/20 text-red-300 border-red-500/35' : (g.priority === 'P1' ? 'bg-amber-500/20 text-amber-300 border-amber-500/35' : (g.priority === 'P2' ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/35' : 'bg-gray-800 text-gray-300 border-gray-700'));
    return `
      <div class="p-2.5 rounded-xl bg-gray-950 border border-gray-800 space-y-1">
        <div class="flex items-start justify-between gap-2">
          <div class="flex items-center gap-1.5 flex-wrap">
            <span class="px-1.5 py-0.5 rounded border font-mono text-[9.5px] font-bold ${pCls}">${escapeHtml(g.priority)}</span>
            <span class="font-bold text-white text-[11px]">${escapeHtml(g.action)}</span>
          </div>
          <span class="text-[9px] font-mono text-gray-400 whitespace-nowrap">${escapeHtml(g.benchmark)}</span>
        </div>
        <div class="text-[10px] text-gray-400">${escapeHtml(g.guidance)}</div>
        ${g.requires_dual_control ? `<button type="button" onclick="queueChokePointApproval('HARD-${escapeJsAttr(a.asset_uid.slice(0,12))}', '${escapeJsAttr(g.action)}', '${escapeJsAttr(a.asset_uid)}', '${escapeJsAttr(g.guidance)}')" class="px-2 py-0.5 rounded bg-cyan-500/15 hover:bg-cyan-500 hover:text-black border border-cyan-500/35 text-cyan-200 text-[9.5px] font-bold">Solicitar Aprovação 4-Olhos</button>` : `<button type="button" onclick="applySingleAssetImprovement('${escapeJsAttr(a.asset_uid)}', 'proactive_hardening', '${escapeJsAttr(g.action)}')" class="px-2 py-0.5 rounded bg-emerald-500/15 hover:bg-emerald-500 hover:text-black border border-emerald-500/35 text-emerald-200 text-[9.5px] font-bold">Aplicar Melhoria</button>`}
      </div>
    `;
  }).join('');

  const testHtml = run ? `
    <div class="p-2.5 rounded-xl bg-gray-950 border border-emerald-500/30 space-y-1.5">
      <div class="flex justify-between items-center text-[10.5px]">
        <span class="font-bold text-emerald-300">Último Teste: ${escapeHtml(run.run_code)}</span>
        <span class="font-mono text-gray-300">✓${run.passed_count} ⚠${run.warn_count} ✕${run.fail_count} (${run.score_after}%)</span>
      </div>
      <div class="grid grid-cols-1 gap-1">
        ${(run.checks || []).map(ch => `
          <div class="flex justify-between gap-2 text-[9.5px] border-t border-gray-800/70 pt-1">
            <span class="text-gray-300">${escapeHtml(ch.domain)}</span>
            <span class="font-mono font-bold uppercase ${ch.status === 'pass' ? 'text-emerald-300' : (ch.status === 'warn' ? 'text-amber-300' : 'text-red-300')}">${escapeHtml(ch.status)}</span>
          </div>
        `).join('')}
      </div>
    </div>
  ` : '<div class="text-[10.5px] text-gray-500 p-2 rounded-lg bg-gray-950 border border-gray-800">Ainda não testado pelo agente AGT-ASSET-TEST-01.</div>';

  panel.innerHTML = `
    <div class="flex flex-wrap items-start justify-between gap-2 border-b border-gray-800 pb-3">
      <div>
        <div class="text-sm font-extrabold text-white">${escapeHtml(a.name)}</div>
        <div class="text-[10px] font-mono text-cyan-300">${escapeHtml(a.asset_uid)} • ${escapeHtml(a.provider_label)} • ${escapeHtml(a.region)}</div>
        <div class="text-[9.5px] text-gray-500 mt-0.5">Origens: ${escapeHtml((a.sources || []).join(' | '))}</div>
      </div>
      <div class="flex gap-1.5">
        <button type="button" onclick="discoverSingleAssetServices('${escapeJsAttr(a.asset_uid)}')" class="px-2 py-1 rounded bg-gray-800 hover:bg-gray-700 text-cyan-300 font-semibold text-[10px]">Discovery</button>
        <button type="button" onclick="runSingleAssetTest('${escapeJsAttr(a.asset_uid)}')" class="px-2.5 py-1 rounded bg-amber-500 hover:bg-amber-400 text-black font-bold text-[10px]">🤖 Testar Ativo</button>
      </div>
    </div>

    <div class="space-y-1.5">
      <div class="text-[10.5px] font-bold text-cyan-300 uppercase">Serviços Descobertos (${(a.discovered_services || []).length})</div>
      <div class="grid grid-cols-1 gap-1.5 max-h-36 overflow-y-auto custom-scrollbar">${svcsHtml}</div>
    </div>

    <form onsubmit="submitAssetRefinement(event, '${escapeJsAttr(a.asset_uid)}')" class="space-y-2 pt-2 border-t border-gray-800">
      <div class="text-[10.5px] font-bold text-amber-300 uppercase">Refinar Informações do Ativo</div>
      <div class="grid grid-cols-2 gap-1.5 text-[10.5px]">
        <input id="ref-owner" value="${escapeHtml(a.owner || '')}" placeholder="Owner" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-white" />
        <input id="ref-bu" value="${escapeHtml(a.business_unit || '')}" placeholder="Unidade de Negócio" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-white" />
        <select id="ref-crit" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-white">
          ${['Tier-0','Tier-1','Tier-2','Tier-3'].map(t => `<option value="${t}" ${a.criticality === t ? 'selected' : ''}>${t}</option>`).join('')}
        </select>
        <select id="ref-class" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-white">
          ${['Public','Internal','CUI','Restricted'].map(c => `<option value="${c}" ${a.data_classification === c ? 'selected' : ''}>${c}</option>`).join('')}
        </select>
        <select id="ref-exp" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-white">
          ${['Internet-Facing','Internal','Partner','Air-Gapped'].map(x => `<option value="${x}" ${a.exposure_surface === x ? 'selected' : ''}>${x}</option>`).join('')}
        </select>
        <select id="ref-rec" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-white">
          ${['refined','verified','reconciled','needs_review'].map(r => `<option value="${r}" ${a.reconciliation_status === r ? 'selected' : ''}>${r}</option>`).join('')}
        </select>
      </div>
      <input id="ref-tags" value="${escapeHtml(a.tags_csv || '')}" placeholder="Tags (csv, ex: pci, core, cloud)" class="w-full bg-gray-950 border border-gray-700 rounded px-2 py-1 text-[10.5px] text-white" />
      <button type="submit" class="w-full py-1.5 rounded-lg bg-emerald-600/25 hover:bg-emerald-600 border border-emerald-500/40 text-emerald-200 hover:text-white font-bold text-[10.5px]">Salvar Refinamento (Preserva em Reconciliações)</button>
    </form>

    <div class="space-y-1.5 pt-2 border-t border-gray-800">
      <div class="text-[10.5px] font-bold text-emerald-300 uppercase">Teste Abrangente (AGT-ASSET-TEST-01)</div>
      ${testHtml}
    </div>

    <div class="space-y-1.5 pt-2 border-t border-gray-800">
      <div class="text-[10.5px] font-bold text-red-300 uppercase">Guia Priorizado de Remediação & Hardening (${guide.length})</div>
      <div class="space-y-1.5 max-h-64 overflow-y-auto custom-scrollbar">${guideHtml}</div>
    </div>

    <div id="dossier-agents-box" class="space-y-1.5 pt-2 border-t border-gray-800">
      <div class="text-[10.5px] font-bold text-purple-300 uppercase">🤖 Agentes Especializados Recomendados</div>
      <div id="dossier-agents-list" class="space-y-1.5 text-[10.5px] text-gray-400">Carregando sugestões...</div>
    </div>

    <div id="dossier-remote-box" class="space-y-2 pt-2 border-t border-gray-800">
      <div class="text-[10.5px] font-bold text-cyan-300 uppercase">🔌 Conectar & Remediar Recurso (Cloud / On-Prem)</div>
      <div class="grid grid-cols-1 gap-1.5 text-[10.5px]">
        <select id="remote-conn-select" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-white"></select>
        <select id="remote-action-select" class="bg-gray-950 border border-gray-700 rounded px-2 py-1 text-white"></select>
        <div class="flex gap-1.5">
          <button type="button" onclick="runRemoteResourceAction('${escapeJsAttr(a.asset_uid)}', true)" class="flex-1 py-1 rounded bg-gray-800 hover:bg-gray-700 text-amber-300 font-bold">🔎 Preview Comando</button>
          <button type="button" onclick="runRemoteResourceAction('${escapeJsAttr(a.asset_uid)}', false)" class="flex-1 py-1 rounded bg-cyan-600/25 hover:bg-cyan-600 border border-cyan-500/40 text-cyan-200 hover:text-white font-bold">⚡ Executar / Enfileirar</button>
        </div>
      </div>
      <pre id="remote-action-output" class="hidden p-2 rounded-lg bg-black border border-cyan-500/35 font-mono text-[9.5px] text-emerald-300 overflow-x-auto whitespace-pre-wrap"></pre>
    </div>
  `;
  loadAssetRecommendationsAndConnectors(a.asset_uid);
}

async function triggerAssetReconciliation() {
  const res = await apiFetch('/asset-command/reconcile', { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro na reconciliação.', 'error');
  showToast(`Reconciliação concluída: ${d.total_reconciled} ativos (${d.created} novos, ${d.updated} atualizados)!`, 'success');
  loadAssetsCommandTab();
}

async function discoverSingleAssetServices(assetUid) {
  const res = await apiFetch(`/asset-command/assets/${encodeURIComponent(assetUid)}/discover-services`, { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro no discovery.', 'error');
  showToast(`${d.services_count} serviço(s) descoberto(s) em ${assetUid}!`, 'success');
  openAssetDossier(assetUid);
}

async function runSingleAssetTest(assetUid) {
  const res = await apiFetch(`/asset-command/assets/${encodeURIComponent(assetUid)}/agent-test`, { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro no teste do ativo.', 'error');
  showToast(d.summary || 'Ativo testado!', 'success');
  await loadAssetsCommandTab();
  openAssetDossier(assetUid);
}

async function runAllAssetsAgentTest() {
  const provider = encodeURIComponent(document.getElementById('assets-provider-filter')?.value || '');
  const res = await apiFetch(`/asset-command/agent-test-all?provider=${provider}`, { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro no teste em lote.', 'error');
  showToast(`AGT-ASSET-TEST-01 testou ${d.tested_count} ativo(s)! Hardening médio: ${d.avg_hardening_after}%`, 'success');
  loadAssetsCommandTab();
  if (state.selectedAssetUid) openAssetDossier(state.selectedAssetUid);
}

async function submitAssetRefinement(ev, assetUid) {
  ev.preventDefault();
  const payload = {
    owner: document.getElementById('ref-owner')?.value.trim(),
    business_unit: document.getElementById('ref-bu')?.value.trim(),
    criticality: document.getElementById('ref-crit')?.value,
    data_classification: document.getElementById('ref-class')?.value,
    exposure_surface: document.getElementById('ref-exp')?.value,
    reconciliation_status: document.getElementById('ref-rec')?.value || 'refined',
    tags_csv: document.getElementById('ref-tags')?.value.trim(),
  };
  const res = await apiFetch(`/asset-command/assets/${encodeURIComponent(assetUid)}`, { method: 'PATCH', body: JSON.stringify(payload) });
  if (!res.ok) return showToast('Erro ao refinar ativo.', 'error');
  showToast(`Ativo ${assetUid} refinado e salvo!`, 'success');
  await loadAssetsCommandTab();
  openAssetDossier(assetUid);
}

async function exportReconciledAssetsCsv() {
  const res = await apiFetch('/asset-command/export/csv');
  if (!res.ok) return showToast('Erro ao exportar inventário.', 'error');
  triggerBlobDownload(await res.blob(), 'panthera-reconciled-assets-hardening.csv');
  showToast('Inventário reconciliado & hardening exportado (.csv)!', 'success');
}

/* ---------- Global Interactive Asset Map (100% Air-Gapped SVG + Rich Hover + Grid Mode, v2027.39) ---------- */
const WORLD_CONTINENTS_SVG = `
  <defs>
    <radialGradient id="oceanGlow" cx="50%" cy="45%" r="60%">
      <stop offset="0%" stop-color="#0e2038" stop-opacity="0.9"/>
      <stop offset="100%" stop-color="#050b16" stop-opacity="1"/>
    </radialGradient>
    <filter id="nodeGlow" x="-60%" y="-60%" width="220%" height="220%">
      <feGaussianBlur stdDeviation="3.5" result="blur"/>
      <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
    </filter>
  </defs>
  <g fill="#12243c" stroke="#22456e" stroke-width="0.9">
    <!-- North & Central America -->
    <path d="M58,84 C88,60 155,44 218,56 C248,62 288,78 294,102 C276,120 264,132 252,148 C236,158 228,176 206,184 C194,196 196,214 212,226 L204,234 C186,222 172,202 152,190 C128,174 114,154 96,136 C78,120 48,108 58,84 Z"/>
    <!-- Greenland -->
    <path d="M312,26 C348,18 390,26 400,48 C384,68 346,76 322,64 C308,52 302,36 312,26 Z"/>
    <!-- South America -->
    <path d="M236,232 C264,228 296,244 316,266 C338,288 344,316 326,348 C308,376 284,404 270,420 C258,412 258,382 250,352 C240,322 224,296 220,268 C218,248 224,236 236,232 Z"/>
    <!-- Europe -->
    <path d="M454,74 C484,58 532,56 568,68 C584,82 586,104 568,120 C544,126 516,128 492,134 C470,136 452,126 448,108 C446,94 446,82 454,74 Z"/>
    <!-- UK / Ireland -->
    <path d="M446,86 C452,82 458,88 456,98 C450,104 444,98 446,86 Z"/>
    <!-- Africa -->
    <path d="M454,148 C488,142 536,144 566,164 C586,184 600,214 590,248 C582,276 564,312 544,344 C528,360 510,358 502,334 C494,302 486,274 470,252 C454,232 436,214 438,186 C440,166 444,154 454,148 Z"/>
    <!-- Asia -->
    <path d="M578,60 C634,42 738,44 824,62 C874,78 906,102 894,132 C872,158 842,174 824,198 C806,222 786,238 760,236 C734,226 716,204 696,214 C676,222 652,216 632,198 C610,186 588,170 572,146 C560,122 562,76 578,60 Z"/>
    <!-- Japan / SE Asia -->
    <path d="M842,156 C856,154 862,168 852,182 C842,184 836,168 842,156 Z"/>
    <path d="M778,248 C802,248 824,258 828,270 C804,274 780,266 778,248 Z"/>
    <!-- Australia & NZ -->
    <path d="M792,294 C832,282 880,290 904,318 C912,344 896,374 866,380 C834,382 802,374 786,352 C776,332 778,308 792,294 Z"/>
    <path d="M926,374 C936,368 942,376 936,392 C926,394 920,382 926,374 Z"/>
  </g>
`;

function setAssetMapViewMode(mode) {
  state.assetMapMode = mode;
  const geo = document.getElementById('map-geo-wrapper');
  const grid = document.getElementById('map-hubs-grid');
  const bGeo = document.getElementById('map-mode-geo');
  const bGrid = document.getElementById('map-mode-grid');
  if (mode === 'grid') {
    geo?.classList.add('hidden');
    grid?.classList.remove('hidden');
    if (bGrid) bGrid.className = 'px-2 py-1 rounded-md bg-cyan-500 text-black font-bold';
    if (bGeo) bGeo.className = 'px-2 py-1 rounded-md text-gray-300 hover:text-white font-semibold';
  } else {
    geo?.classList.remove('hidden');
    grid?.classList.add('hidden');
    if (bGeo) bGeo.className = 'px-2 py-1 rounded-md bg-cyan-500 text-black font-bold';
    if (bGrid) bGrid.className = 'px-2 py-1 rounded-md text-gray-300 hover:text-white font-semibold';
  }
}

function showMapHubTooltip(evt, hubCode) {
  const tip = document.getElementById('map-hover-tooltip');
  const h = (state.globalMapData?.hubs || []).find(x => x.hub_code === hubCode);
  if (!tip || !h) return;
  const stClr = h.worst_status === 'Critical' ? 'text-red-300' : (h.worst_status === 'Exposed' ? 'text-amber-300' : (h.worst_status === 'Protected' ? 'text-emerald-300' : 'text-blue-300'));
  const provs = Object.entries(h.providers || {}).map(([k, v]) => `${k}:${v}`).join(' · ');
  const cats = Object.entries(h.categories || {}).map(([k, v]) => `${k}:${v}`).join(' · ');
  tip.innerHTML = `
    <div class="flex items-center justify-between gap-2 border-b border-gray-800 pb-1">
      <span class="font-bold text-white">${escapeHtml(h.hub_code)}</span>
      <span class="font-mono font-bold uppercase text-[9.5px] ${stClr}">${escapeHtml(h.worst_status)}</span>
    </div>
    <div class="text-cyan-200 font-semibold">${escapeHtml(h.label)}</div>
    <div class="text-[9.5px] text-gray-400 font-mono">${escapeHtml(h.kind)} • Regiões: ${escapeHtml((h.regions || []).join(', '))}</div>
    <div class="grid grid-cols-3 gap-1 pt-1 font-mono text-[9.5px]">
      <div class="p-1 rounded bg-gray-900 text-center"><div class="text-white font-bold">${h.asset_count}</div><div class="text-gray-500">ativos</div></div>
      <div class="p-1 rounded bg-gray-900 text-center"><div class="text-emerald-300 font-bold">${h.avg_hardening}%</div><div class="text-gray-500">hard.</div></div>
      <div class="p-1 rounded bg-gray-900 text-center"><div class="text-red-300 font-bold">${h.open_cves}</div><div class="text-gray-500">CVEs</div></div>
    </div>
    <div class="text-[9.5px] text-gray-300"><b>Providers:</b> ${escapeHtml(provs)}</div>
    <div class="text-[9.5px] text-gray-300"><b>Tipos:</b> ${escapeHtml(cats)}</div>
    <div class="text-[9px] text-gray-400 font-mono truncate">Ex.: ${escapeHtml((h.sample_uids || []).slice(0, 3).join(', '))}</div>
    <div class="text-[9.5px] text-amber-300 font-semibold pt-0.5">→ Clique para filtrar e operar este hub</div>
  `;
  tip.classList.remove('hidden');
  moveMapTooltip(evt);
}

function showMapAssetTooltip(evt, assetUid) {
  const tip = document.getElementById('map-hover-tooltip');
  const a = (state.lastReconciledAssets || []).find(x => x.asset_uid === assetUid);
  if (!tip || !a) return;
  const svcs = (a.discovered_services || []).map(s => s.name).slice(0, 4).join(', ');
  tip.innerHTML = `
    <div class="flex items-center justify-between gap-2 border-b border-gray-800 pb-1">
      <span class="font-mono font-bold text-cyan-300 truncate">${escapeHtml(a.asset_uid)}</span>
      <span class="text-[9.5px] font-bold uppercase text-amber-300">${escapeHtml(a.criticality)}</span>
    </div>
    <div class="font-bold text-white">${escapeHtml(a.name)}</div>
    <div class="text-[9.5px] text-gray-400">${escapeHtml(a.provider_label)} • ${escapeHtml(a.asset_category)} • ${escapeHtml(a.region)} • ${escapeHtml(a.exposure_surface)}</div>
    <div class="text-[9.5px] text-gray-300"><b>Owner:</b> ${escapeHtml(a.owner)} | <b>Classe:</b> ${escapeHtml(a.data_classification)}</div>
    <div class="text-[9.5px] text-gray-300"><b>Risco:</b> <span class="text-red-300 font-mono">${a.risk_score}</span> | <b>Hardening:</b> <span class="text-emerald-300 font-mono">${a.hardening_score}%</span> | <b>CVEs:</b> ${a.open_cves_count}</div>
    <div class="text-[9.5px] text-gray-400 truncate"><b>Serviços:</b> ${escapeHtml(svcs || 'n/a')}</div>
    <div class="text-[9.5px] text-cyan-300 font-semibold">→ Clique para abrir dossiê e hardening</div>
  `;
  tip.classList.remove('hidden');
  moveMapTooltip(evt);
}

function moveMapTooltip(evt) {
  const tip = document.getElementById('map-hover-tooltip');
  const wrap = document.getElementById('map-geo-wrapper');
  if (!tip || !wrap || tip.classList.contains('hidden')) return;
  const rect = wrap.getBoundingClientRect();
  let x = evt.clientX - rect.left + 14;
  let y = evt.clientY - rect.top + 14;
  if (x + 296 > rect.width) x = Math.max(8, x - 310);
  if (y + 220 > rect.height) y = Math.max(8, y - 220);
  tip.style.left = `${x}px`;
  tip.style.top = `${y}px`;
}

function hideMapTooltip() {
  document.getElementById('map-hover-tooltip')?.classList.add('hidden');
}

async function loadGlobalAssetMap() {
  const [mapRes, assetsRes] = await Promise.all([
    apiFetch('/asset-command/global-map'),
    apiFetch(`/asset-command/assets?hub_code=${encodeURIComponent(state.selectedMapHub || '')}`),
  ]);
  if (!mapRes.ok) return;
  const d = await mapRes.json();
  state.globalMapData = d;
  if (assetsRes.ok) {
    const ad = await assetsRes.json();
    state.lastReconciledAssets = ad.assets || [];
  }
  const svg = document.getElementById('global-asset-map-svg');
  if (!svg) return;

  const statusColor = (st) => st === 'Critical' ? '#ef4444' : (st === 'Exposed' ? '#f59e0b' : (st === 'Protected' ? '#10b981' : '#3b82f6'));
  const gridLines = [];
  for (let gx = 100; gx < 1000; gx += 100) gridLines.push(`<line x1="${gx}" y1="0" x2="${gx}" y2="440" stroke="#0d1e34" stroke-width="0.7"/>`);
  for (let gy = 73; gy < 440; gy += 73) gridLines.push(`<line x1="0" y1="${gy}" x2="1000" y2="${gy}" stroke="#0d1e34" stroke-width="0.7"/>`);

  const core = d.core_hub || { x: 380, y: 280 };
  const hubs = d.hubs || [];

  const arcs = hubs.map(h => {
    const col = statusColor(h.worst_status);
    const mx = (core.x + h.x) / 2;
    const my = Math.min(core.y, h.y) - 34;
    const isSel = state.selectedMapHub === h.hub_code;
    return `<path d="M ${core.x} ${core.y} Q ${mx} ${my} ${h.x} ${h.y}" fill="none" stroke="${col}" stroke-width="${isSel ? 2.4 : 1.1}" stroke-opacity="${isSel ? 0.95 : 0.35}" stroke-dasharray="4 6"/>`;
  }).join('');

  const nodes = hubs.map(h => {
    const col = statusColor(h.worst_status);
    const r = Math.min(18, Math.max(10, 7 + Math.sqrt(h.asset_count) * 2.2));
    const isSel = state.selectedMapHub === h.hub_code;
    return `
      <g class="cursor-pointer" onclick="selectMapHub('${escapeJsAttr(h.hub_code)}')" onmouseenter="showMapHubTooltip(event, '${escapeJsAttr(h.hub_code)}')" onmousemove="moveMapTooltip(event)" onmouseleave="hideMapTooltip()">
        <circle cx="${h.x}" cy="${h.y}" r="${r + (isSel ? 11 : 6)}" fill="${col}" fill-opacity="${isSel ? 0.32 : 0.16}"/>
        <circle cx="${h.x}" cy="${h.y}" r="${r}" fill="${col}" fill-opacity="0.95" stroke="${isSel ? '#ffffff' : '#06101f'}" stroke-width="${isSel ? 2.5 : 1.5}" filter="url(#nodeGlow)"/>
        <text x="${h.x}" y="${h.y + 3.5}" text-anchor="middle" fill="#ffffff" font-size="9.5" font-weight="800" font-family="ui-monospace,monospace">${h.asset_count}</text>
        <rect x="${h.x - 36}" y="${h.y + r + 3}" width="72" height="14" rx="4" fill="#060d19" fill-opacity="0.88" stroke="${col}" stroke-opacity="0.45" stroke-width="0.8"/>
        <text x="${h.x}" y="${h.y + r + 13}" text-anchor="middle" fill="#f1f5f9" font-size="8.2" font-weight="700" font-family="ui-monospace,monospace">${escapeHtml(h.hub_code)}</text>
      </g>
    `;
  }).join('');

  svg.innerHTML = `
    <rect width="1000" height="440" fill="url(#oceanGlow)"/>
    ${gridLines.join('')}
    ${WORLD_CONTINENTS_SVG}
    ${arcs}
    ${nodes}
  `;

  // Populate clean zero-overlap Hub Grid Mode
  const grid = document.getElementById('map-hubs-grid');
  if (grid) {
    grid.innerHTML = hubs.map(h => {
      const bdr = h.worst_status === 'Critical' ? 'border-red-500/45' : (h.worst_status === 'Exposed' ? 'border-amber-500/40' : 'border-emerald-500/35');
      const isSel = state.selectedMapHub === h.hub_code;
      return `
        <div class="p-3 rounded-xl bg-gray-950 border ${isSel ? 'border-cyan-400 ring-1 ring-cyan-400/50' : bdr} space-y-1.5 cursor-pointer" onclick="selectMapHub('${escapeJsAttr(h.hub_code)}')">
          <div class="flex justify-between items-center"><span class="font-mono font-bold text-white">${escapeHtml(h.hub_code)}</span><span class="font-mono text-cyan-300 font-bold">${h.asset_count} ativos</span></div>
          <div class="text-[10.5px] text-gray-300 truncate">${escapeHtml(h.label)}</div>
          <div class="flex justify-between font-mono text-[9.5px]"><span class="text-emerald-300">Hard ${h.avg_hardening}%</span><span class="text-red-300">${h.open_cves} CVE • ${h.critical_count} Crít</span></div>
        </div>
      `;
    }).join('');
  }

  // Quick hoverable asset chips for current scope
  const qa = document.getElementById('map-quick-assets');
  if (qa) {
    qa.innerHTML = (state.lastReconciledAssets || []).slice(0, 10).map(a => {
      const dot = a.security_status === 'Critical' ? 'bg-red-500' : (a.security_status === 'Exposed' ? 'bg-amber-400' : (a.security_status === 'Protected' ? 'bg-emerald-400' : 'bg-blue-400'));
      return `
        <button type="button" onclick="openAssetDossier('${escapeJsAttr(a.asset_uid)}')" onmouseenter="showMapAssetTooltip(event, '${escapeJsAttr(a.asset_uid)}')" onmousemove="moveMapTooltip(event)" onmouseleave="hideMapTooltip()" title="${escapeHtml(a.name)} | ${escapeHtml(a.provider_label)} | ${escapeHtml(a.owner)} | Risco ${a.risk_score} | Hardening ${a.hardening_score}%" class="px-2 py-1 rounded-lg bg-gray-950 hover:bg-gray-900 border border-gray-800 hover:border-cyan-400/60 flex items-center gap-1.5 transition">
          <span class="w-1.5 h-1.5 rounded-full ${dot}"></span>
          <span class="font-mono text-gray-200">${escapeHtml(a.asset_uid.slice(0, 20))}</span>
          <span class="text-[9px] text-cyan-300">${escapeHtml(a.provider_label)}</span>
        </button>
      `;
    }).join('');
  }

  const insp = document.getElementById('map-hub-inspector');
  if (insp) {
    const selHub = hubs.find(h => h.hub_code === state.selectedMapHub);
    if (selHub) {
      const provStr = Object.entries(selHub.providers || {}).map(([k, v]) => `${k}:${v}`).join(' · ');
      insp.innerHTML = `
        <div class="flex flex-wrap items-center gap-2">
          <span class="font-bold text-white">${escapeHtml(selHub.label)}</span>
          <span class="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono text-[10px]">${selHub.asset_count} ativos</span>
          <span class="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-mono text-[10px]">Hardening ${selHub.avg_hardening}%</span>
          <span class="px-1.5 py-0.5 rounded bg-red-500/15 text-red-300 font-mono text-[10px]">${selHub.open_cves} CVEs • ${selHub.critical_count} Crít</span>
          <span class="text-[10px] text-gray-400 font-mono">${escapeHtml(provStr)}</span>
        </div>
        <button type="button" onclick="selectMapHub('')" class="text-[10px] text-amber-300 hover:underline">Limpar seleção</button>
      `;
    } else {
      insp.innerHTML = `
        <span class="text-gray-400">Escopo: <b class="text-cyan-300">Global (${d.total_hubs} hubs • ${d.total_assets} ativos)</b> — passe o cursor para detalhes ou clique para comandar.</span>
        <div class="flex items-center gap-3 text-[10px]">
          <span class="flex items-center gap-1"><i class="w-2 h-2 rounded-full bg-red-500 inline-block"></i> Critical</span>
          <span class="flex items-center gap-1"><i class="w-2 h-2 rounded-full bg-amber-400 inline-block"></i> Exposed</span>
          <span class="flex items-center gap-1"><i class="w-2 h-2 rounded-full bg-blue-400 inline-block"></i> Needs Hardening</span>
          <span class="flex items-center gap-1"><i class="w-2 h-2 rounded-full bg-emerald-400 inline-block"></i> Protected</span>
        </div>
      `;
    }
  }

  const cstrip = document.getElementById('map-category-strip');
  if (cstrip) {
    const activeCat = document.getElementById('assets-category-filter')?.value || '';
    cstrip.innerHTML = (d.categories || []).map(c => {
      const isAct = activeCat === c.category;
      return `
        <button type="button" onclick="selectMapCategory('${escapeJsAttr(c.category)}')" class="text-left p-2 rounded-xl border transition ${isAct ? 'bg-cyan-500/15 border-cyan-400 text-white' : 'bg-gray-950 border-gray-800 hover:border-cyan-500/40 text-gray-200'}">
          <div class="flex justify-between items-center font-bold">
            <span>${escapeHtml(c.category)}</span>
            <span class="font-mono text-cyan-300">${c.count}</span>
          </div>
          <div class="text-[9.5px] font-mono ${c.at_risk > 0 ? 'text-amber-300' : 'text-emerald-300'}">${c.avg_hardening}% hard • ${c.at_risk} risco</div>
        </button>
      `;
    }).join('');
  }
}

async function quickAlertSelectedHubOwners() {
  const hub = state.selectedMapHub || null;
  const res = await apiFetch('/war-room/alert-owners', {
    method: 'POST',
    body: JSON.stringify({
      subject: hub ? `[ALERTA] Revisão Prioritária no Hub ${hub}` : '[ALERTA] Revisão Prioritária de Ativos Críticos/Expostos',
      body: 'Verifique o Guia P0–P3 de Remediação e Hardening em Ativos & Reconciliação e execute validação com AGT-ASSET-TEST-01.',
      severity: 'High',
      hub_code: hub,
    }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao alertar owners.', 'error');
  showToast(`Alerta ${d.dispatch_code} enviado para ${d.owners_notified?.length || 0} owner(s) via ${d.channels_count} canal(is)!`, 'success');
}

/* ---------- War-Room Mass Containment & Owner Alerting (v2027.39) ---------- */
async function loadWarRoomStatus() {
  const res = await apiFetch('/war-room/status');
  if (!res.ok) return;
  const d = await res.json();
  const kpi = document.getElementById('war-room-kpis');
  if (kpi) {
    kpi.innerHTML = [
      ['IoCs Pendentes', d.pending_iocs_to_block, d.pending_iocs_to_block > 0 ? 'text-amber-300' : 'text-emerald-300', `de ${d.total_iocs} no feed`],
      ['Identidades Alto Risco', d.high_risk_identities, 'text-red-300', `${d.caep_revoked_identities} revogadas CAEP`],
      ['IA Externa (Lockdown)', d.ai_lockdown_active ? 'LOCKDOWN' : `${d.external_ai_enabled}/${d.external_ai_total}`, d.ai_lockdown_active ? 'text-red-300' : 'text-cyan-300', 'AI-LOCAL sempre ativo'],
      ['Expostos c/ CVE', d.exposed_kev_assets, d.exposed_kev_assets > 0 ? 'text-red-300' : 'text-emerald-300', 'via aprovação 4-olhos'],
      ['Canais de Alerta', d.active_notification_channels, 'text-purple-300', `${d.resolved_asset_owners_count} owners mapeados`],
    ].map(([l, v, c, s]) => `
      <div class="p-2.5 rounded-xl bg-gray-950 border border-gray-800">
        <div class="text-[9.5px] text-gray-400 uppercase font-semibold">${escapeHtml(l)}</div>
        <div class="text-lg font-extrabold font-mono ${c}">${escapeHtml(String(v))}</div>
        <div class="text-[9.5px] text-gray-500">${escapeHtml(s)}</div>
      </div>
    `).join('');
  }
  const disp = document.getElementById('war-room-dispatches');
  if (disp) {
    disp.innerHTML = (d.recent_dispatches || []).map(m => `
      <div class="p-2 rounded-lg bg-gray-950 border border-gray-800 flex flex-wrap justify-between gap-2 text-[10.5px]">
        <div><span class="font-mono text-purple-300 font-bold">${escapeHtml(m.dispatch_code)}</span> <span class="text-white font-semibold">${escapeHtml(m.subject)}</span></div>
        <span class="font-mono text-gray-400">${escapeHtml(m.severity)} • ${escapeHtml(m.status)}</span>
      </div>
    `).join('') || '<div class="text-[10.5px] text-gray-500">Nenhum alerta War-Room disparado ainda.</div>';
  }
}

async function runWarRoomContainment(dryRun) {
  const res = await apiFetch('/war-room/contain', {
    method: 'POST',
    body: JSON.stringify({ dry_run: dryRun, reason: dryRun ? 'Simulação de blast-radius' : 'Contenção de emergência War-Room' }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro na contenção.', 'error');
  const box = document.getElementById('war-room-report');
  if (box) {
    box.classList.remove('hidden');
    box.innerHTML = (d.results || []).map(r => `
      <div class="p-2.5 rounded-lg bg-gray-950 border ${dryRun ? 'border-amber-500/35' : 'border-red-500/40'} flex flex-wrap justify-between gap-2 text-[10.5px]">
        <div><b class="text-white">${escapeHtml(r.title)}</b> — <span class="text-gray-300">${escapeHtml(r.detail)}</span></div>
        <span class="font-mono font-bold ${dryRun ? 'text-amber-300' : 'text-red-300'}">${dryRun ? `Alvo: ${r.targeted}` : `Exec: ${r.executed}/${r.targeted}`}</span>
      </div>
    `).join('');
  }
  showToast(dryRun ? `Dry-Run concluído: ${d.total_targeted} alvo(s) avaliado(s).` : `Contenção em massa executada (${d.total_executed} ação(ões))!`, dryRun ? 'info' : 'warning');
  loadWarRoomStatus();
}

async function restoreWarRoom() {
  const res = await apiFetch('/war-room/restore', { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast('Erro ao restaurar.', 'error');
  showToast(`Restaurado: ${d.restored_ai_providers} provedor(es) IA e ${d.restored_caep_sessions} sessão(ões) CAEP!`, 'success');
  loadWarRoomStatus();
}

async function submitWarRoomOwnerAlert(ev) {
  ev.preventDefault();
  const res = await apiFetch('/war-room/alert-owners', {
    method: 'POST',
    body: JSON.stringify({
      subject: document.getElementById('wr-alert-subject')?.value.trim(),
      body: document.getElementById('wr-alert-body')?.value.trim(),
      severity: document.getElementById('wr-alert-severity')?.value || 'Critical',
    }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao disparar alerta.', 'error');
  ev.target.reset();
  showToast(`Alerta ${d.dispatch_code}: ${d.channels_count} canal(is), ${d.owners_notified?.length || 0} owner(s)!`, 'success');
  loadWarRoomStatus();
}

function selectMapHub(hubCode) {
  state.selectedMapHub = hubCode || '';
  loadAssetsCommandTab();
}

function selectMapCategory(cat) {
  const el = document.getElementById('assets-category-filter');
  if (el) el.value = (el.value === cat) ? '' : cat;
  loadAssetsCommandTab();
}

async function applySingleAssetImprovement(assetUid, mode, actionTitle) {
  const res = await apiFetch(`/asset-command/assets/${encodeURIComponent(assetUid)}/apply-improvement`, {
    method: 'POST',
    body: JSON.stringify({ mode, action_title: actionTitle || '' }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro ao aplicar melhoria.', 'error');
  showToast(d.honesty_note || d.message || 'Melhoria aplicada!', 'success');
  await loadAssetsCommandTab();
  openAssetDossier(assetUid);
}

async function applyMapCommand(mode) {
  const hub_code = state.selectedMapHub || null;
  const provider = document.getElementById('assets-provider-filter')?.value || null;
  const category = document.getElementById('assets-category-filter')?.value || null;
  const res = await apiFetch('/asset-command/apply-batch-improvements', {
    method: 'POST',
    body: JSON.stringify({ hub_code, provider, category, mode }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro no comando em lote.', 'error');
  const scopeLabel = hub_code || category || provider || 'Global';
  if (mode === 'proactive_hardening') {
    showToast(`[Proativo • ${scopeLabel}] ${d.improved_count} ativo(s) endurecidos (${d.avg_hardening_before}% → ${d.avg_hardening_after}%)!`, 'success');
  } else if (mode === 'active_verify') {
    showToast(`[Ativo • ${scopeLabel}] Agente testou ${d.tested_count} ativo(s)!`, 'success');
  } else {
    showToast(`[Reativo • ${scopeLabel}] ${d.queued_for_4eyes} solicitação(ões) enviada(s) à Fila 4-Olhos!`, 'info');
  }
  await loadAssetsCommandTab();
  if (state.selectedAssetUid) openAssetDossier(state.selectedAssetUid);
}

/* ---------- Role-Based Notifications, Remote Connectors & Agent Recommendations (v2027.41) ---------- */
function _getReadNotifIds() {
  try { return new Set(JSON.parse(localStorage.getItem('panthera_read_notifs') || '[]')); } catch { return new Set(); }
}

function toggleNotifDrawer(open) {
  const drawer = document.getElementById('notif-drawer');
  const bd = document.getElementById('notif-drawer-backdrop');
  if (!drawer || !bd) return;
  if (open) {
    drawer.classList.remove('hidden');
    bd.classList.remove('hidden');
    loadRoleNotifications();
  } else {
    drawer.classList.add('hidden');
    bd.classList.add('hidden');
  }
}

async function loadRoleNotifications() {
  const role = document.getElementById('notif-role-filter')?.value || 'all';
  const res = await apiFetch(`/resource-ops/notifications?role=${encodeURIComponent(role)}`);
  if (!res.ok) return;
  const d = await res.json();
  state.roleNotifications = d.notifications || [];
  const readIds = _getReadNotifIds();
  const unread = state.roleNotifications.filter(n => !readIds.has(n.id)).length;
  const badge = document.getElementById('notif-unread-badge');
  if (badge) {
    badge.textContent = unread > 99 ? '99+' : String(unread);
    badge.classList.toggle('hidden', unread === 0);
  }
  const summaryEl = document.getElementById('notif-drawer-summary');
  if (summaryEl) {
    const shown = state.roleNotifications.length;
    const totalRole = d.total_for_role ?? shown;
    const crit = d.critical_count ?? state.roleNotifications.filter(n => n.severity === 'Critical').length;
    summaryEl.innerHTML = `<span class="font-semibold text-gray-200">Exibindo ${shown} de ${totalRole}</span><span class="px-1.5 py-0.5 rounded ${crit > 0 ? 'bg-red-500/20 text-red-300' : 'bg-emerald-500/20 text-emerald-300'} font-bold">${crit} Críticas • ${unread} Não Lidas</span>`;
  }
  const list = document.getElementById('notif-drawer-list');
  if (!list) return;
  list.innerHTML = state.roleNotifications.map(n => {
    const isRead = readIds.has(n.id);
    const sCls = n.severity === 'Critical' ? 'bg-red-500/20 text-red-300' : (n.severity === 'High' ? 'bg-amber-500/20 text-amber-300' : 'bg-cyan-500/20 text-cyan-300');
    return `
      <div class="p-3 rounded-xl border ${isRead ? 'bg-gray-950/50 border-gray-800/70 opacity-75' : 'bg-gray-950 border-amber-500/30'} space-y-1.5">
        <div class="flex items-center justify-between gap-2">
          <span class="px-1.5 py-0.5 rounded text-[9px] font-bold uppercase ${sCls}">${escapeHtml(n.severity)} • ${escapeHtml(n.category)}</span>
          <span class="text-[9px] font-mono text-gray-500">${escapeHtml(n.recommended_agent || '')}</span>
        </div>
        <div class="font-bold text-white leading-snug">${escapeHtml(n.title)}</div>
        <div class="text-[10.5px] text-gray-400">${escapeHtml(n.summary)}</div>
        <div class="flex flex-wrap gap-1.5 pt-1">
          <button type="button" onclick="openNotifTarget('${escapeJsAttr(n.target_tab)}', '${escapeJsAttr(n.asset_uid || '')}', '${escapeJsAttr(n.id)}', '${escapeJsAttr(n.title || '')}')" class="px-2 py-1 rounded bg-cyan-600/25 hover:bg-cyan-600 text-cyan-200 hover:text-white text-[10px] font-bold">${n.asset_uid ? 'Abrir Ativo →' : 'Abrir Painel →'}</button>
          ${n.recommended_agent ? `<button type="button" onclick="runRecommendedAgent('${escapeJsAttr(n.recommended_agent)}')" class="px-2 py-1 rounded bg-amber-500/20 hover:bg-amber-500 hover:text-black border border-amber-500/40 text-amber-200 text-[10px] font-bold">🤖 ${escapeHtml(n.recommended_agent)}</button>` : ''}
        </div>
      </div>
    `;
  }).join('') || '<div class="text-center text-gray-500 py-8">Nenhuma notificação pendente para esta função.</div>';
}

function markAllNotifsRead() {
  const ids = (state.roleNotifications || []).map(n => n.id);
  try { localStorage.setItem('panthera_read_notifs', JSON.stringify(ids)); } catch {}
  loadRoleNotifications();
  showToast('Notificações marcadas como lidas.', 'info');
}

/* ---------- Exact-Item Deep Link Navigator (v2027.52) ---------- */
function navigateToProducedItem(tabId, focusToken = '', itemType = '') {
  const safeTab = tabId === 'devsecops' ? 'sase' : (tabId || 'cockpit');
  switchTab(safeTab);
  const rawToken = String(focusToken || '').trim();
  if (!rawToken || rawToken === '-' || rawToken === 'N/A') return;
  // Normalize common notification prefixes (e.g., NTF-INC-INC-2027-0108 -> INC-2027-0108)
  const idMatch = rawToken.match(/(INC-[A-Z0-9-]+|APR-[A-Z0-9-]+|CVE-\d{4}-\d+|PT-[A-Z0-9-]+|TM-[A-Z0-9-]+|RSK-[A-Z0-9-]+|REG-[A-Z0-9-]+|SN-[A-Z0-9-]+|JSM-[A-Z0-9-]+|GLPI-[A-Z0-9-]+|AGT-[A-Z0-9-]+|JOB-[A-Z0-9-]+)/i);
  const token = (idMatch ? idMatch[1] : rawToken.split(' ')[0]).trim();
  if (!token || token.length < 3) return;

  // Poll cleanly until async tab content finishes mounting (max ~1.8s)
  let tries = 0;
  const timer = setInterval(() => {
    tries += 1;
    const view = document.getElementById(`view-${safeTab}`);
    if (!view || view.classList.contains('hidden')) {
      if (tries > 15) clearInterval(timer);
      return;
    }
    const candidates = Array.from(view.querySelectorAll('tr, .glass-card > div > div, .p-3, .p-2\\.5, .p-4, [data-card-id]'))
      .filter(el => el.offsetParent !== null && el.textContent && el.textContent.toUpperCase().includes(token.toUpperCase()));
    if (candidates.length) {
      // Pick the most specific (smallest text length) matching card/row
      candidates.sort((a, b) => (a.textContent.length) - (b.textContent.length));
      const target = candidates[0].closest('tr') || candidates[0];
      target.classList.remove('is-deep-link-target');
      void target.offsetWidth; // trigger reflow for animation replay
      target.classList.add('is-deep-link-target');
      target.scrollIntoView({ behavior: 'smooth', block: 'center' });
      setTimeout(() => target.classList.remove('is-deep-link-target'), 3600);
      clearInterval(timer);
      showToast(`Focado em ${token}${itemType ? ` (${itemType})` : ''}`, 'info');
      return;
    }
    if (tries >= 12) clearInterval(timer);
  }, 150);
}

function openNotifTarget(tabId, assetUid, notifId, focusTitle = '') {
  const readIds = _getReadNotifIds();
  if (notifId) {
    readIds.add(notifId);
    try { localStorage.setItem('panthera_read_notifs', JSON.stringify(Array.from(readIds))); } catch {}
  }
  toggleNotifDrawer(false);
  if (assetUid) {
    state.selectedAssetUid = assetUid;
    switchTab('assets');
    setTimeout(() => {
      openAssetDossier(assetUid);
      const panel = document.getElementById('asset-dossier-panel');
      if (panel) {
        panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
        panel.classList.add('is-deep-link-target');
        setTimeout(() => panel.classList.remove('is-deep-link-target'), 3200);
      }
    }, 220);
  } else {
    const cleanToken = `${notifId || ''} ${focusTitle || ''}`.replace(/NTF-(?:CVE|INC|APR|PT|REG)-/gi, '').trim();
    navigateToProducedItem(tabId || 'cockpit', cleanToken, 'Notificação');
  }
}

async function runRecommendedAgent(agentCode) {
  const res = await apiFetch(`/agents/${encodeURIComponent(agentCode)}/run`, { method: 'POST' });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || `Erro ao acionar ${agentCode}.`, 'error');
  showToast(`${agentCode}: ${d.summary || 'executado com sucesso!'} (Clique em Agentes → para ver log)`, 'success');
  state.lastExecutedAgent = agentCode;
}

async function loadAssetRecommendationsAndConnectors(assetUid) {
  const res = await apiFetch(`/resource-ops/assets/${encodeURIComponent(assetUid)}/recommendations`);
  if (!res.ok) return;
  const d = await res.json();
  const agList = document.getElementById('dossier-agents-list');
  if (agList) {
    agList.innerHTML = (d.recommended_agents || []).map(ag => `
      <div class="p-2 rounded-lg bg-gray-950 border border-purple-500/30 flex items-start justify-between gap-2">
        <div class="min-w-0">
          <div class="flex items-center gap-1.5 flex-wrap">
            <span class="font-mono font-bold text-purple-300 text-[10px]">${escapeHtml(ag.agent_code)}</span>
            <span class="px-1 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-mono text-[9px] font-bold">${ag.match_score}% match</span>
            <span class="font-semibold text-white text-[10.5px]">${escapeHtml(ag.name)}</span>
          </div>
          <div class="text-[9.5px] text-gray-400 mt-0.5">${escapeHtml(ag.reason)}</div>
        </div>
        <button type="button" onclick="runRecommendedAgent('${escapeJsAttr(ag.agent_code)}')" class="px-2 py-1 rounded bg-purple-600/25 hover:bg-purple-600 border border-purple-500/40 text-purple-200 hover:text-white font-bold text-[9.5px] whitespace-nowrap">Acionar</button>
      </div>
    `).join('');
  }
  const cSel = document.getElementById('remote-conn-select');
  if (cSel) {
    cSel.innerHTML = (d.available_connectors || []).map(c =>
      `<option value="${escapeHtml(c.key)}" ${c.key === d.default_connector ? 'selected' : ''}>${escapeHtml(c.name)} (${escapeHtml(c.protocol)})</option>`
    ).join('');
  }
  const aSel = document.getElementById('remote-action-select');
  if (aSel) {
    aSel.innerHTML = (d.available_actions || []).map(a =>
      `<option value="${escapeHtml(a.key)}">${escapeHtml(a.label)}</option>`
    ).join('');
  }
}

async function runRemoteResourceAction(assetUid, dryRun) {
  const connector_key = document.getElementById('remote-conn-select')?.value || 'ssh_ansible';
  const action_key = document.getElementById('remote-action-select')?.value || 'apply_hardening';
  const res = await apiFetch(`/resource-ops/assets/${encodeURIComponent(assetUid)}/remote-action`, {
    method: 'POST',
    body: JSON.stringify({ connector_key, action_key, dry_run: dryRun }),
  });
  const d = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(d.detail || 'Erro na ação remota.', 'error');
  const out = document.getElementById('remote-action-output');
  if (out) {
    out.classList.remove('hidden');
    out.textContent = `[${d.status}] ${d.message}\n\n${d.blueprint?.command_blueprint || ''}`;
  }
  showToast(d.message || 'Comando processado!', d.status === 'queued_for_dual_control' ? 'info' : 'success');
  if (!dryRun && d.improvement) openAssetDossier(assetUid);
}

// ==================== IAM LIFECYCLE, CACHE, SCIM 2.0, CDN AVATAR & ANALYTICS (v2027.44) ====================

async function loadIamLifecyclePanel() {
  const [analyticsRes, ssoRes, jobsRes, sessRes, usersRes] = await Promise.all([
    apiFetch('/iam/analytics/segments'),
    apiFetch('/iam/sso-providers'),
    apiFetch('/iam/jobs'),
    apiFetch('/iam/sessions'),
    apiFetch('/admin/users'),
  ]);
  const analytics = analyticsRes.ok ? await analyticsRes.json() : null;
  const ssoList = ssoRes.ok ? await ssoRes.json() : [];
  const jobs = jobsRes.ok ? await jobsRes.json() : [];
  const sess = sessRes.ok ? await sessRes.json() : { active_count: 0, sessions: [] };
  const users = usersRes.ok ? await usersRes.json() : [];

  const kpiEl = document.getElementById('iam-arch-kpis');
  if (kpiEl && analytics) {
    const c = analytics.cache || {};
    const modeLabel = c.backend_mode === 'redis_distributed' ? 'Redis Distribuído' : 'Memória (Fallback)';
    kpiEl.innerHTML = `
      <div class="p-3 rounded-xl bg-gray-950 border border-gray-800"><div class="text-[9.5px] text-gray-500 uppercase font-bold">Store de Sessão/Cache</div><div class="text-xs font-bold text-amber-300 mt-0.5">${escapeHtml(modeLabel)}</div><div class="text-[10px] text-gray-500">TTL ${c.ttl_seconds || 300}s</div></div>
      <div class="p-3 rounded-xl bg-gray-950 border border-gray-800"><div class="text-[9.5px] text-gray-500 uppercase font-bold">Cache Hit Rate</div><div class="text-sm font-black text-emerald-300 mt-0.5">${c.hit_rate_pct ?? 0}%</div><div class="text-[10px] text-gray-500">${c.hits || 0} hits / ${c.misses || 0} miss</div></div>
      <div class="p-3 rounded-xl bg-gray-950 border border-gray-800"><div class="text-[9.5px] text-gray-500 uppercase font-bold">Invalidações</div><div class="text-sm font-black text-cyan-300 mt-0.5">${c.invalidations || 0}</div><div class="text-[10px] text-gray-500">Fallbacks: ${c.fallbacks || 0}</div></div>
      <div class="p-3 rounded-xl bg-gray-950 border border-gray-800"><div class="text-[9.5px] text-gray-500 uppercase font-bold">DAU / MAU Global</div><div class="text-sm font-black text-white mt-0.5">${analytics.total_dau} / ${analytics.total_mau}</div><div class="text-[10px] text-gray-500">Stickiness ${analytics.global_stickiness_pct}%</div></div>
      <div class="p-3 rounded-xl bg-gray-950 border border-gray-800"><div class="text-[9.5px] text-gray-500 uppercase font-bold">Contas Órfãs (&gt;90d)</div><div class="text-sm font-black ${analytics.orphan_accounts_90d > 0 ? 'text-red-300' : 'text-emerald-300'} mt-0.5">${analytics.orphan_accounts_90d}</div><div class="text-[10px] text-gray-500">SCIM monitorado</div></div>
    `;
  }

  const ssoEl = document.getElementById('iam-sso-list');
  if (ssoEl) {
    ssoEl.innerHTML = ssoList.map(idp => `
      <div class="p-2.5 rounded-lg bg-gray-900/80 border border-gray-800 flex items-center justify-between gap-2">
        <div>
          <div class="font-bold text-white">${escapeHtml(idp.name)}</div>
          <div class="text-[10px] text-gray-400 font-mono">${escapeHtml(idp.protocol.toUpperCase())} • ${escapeHtml(idp.issuer_url)}</div>
        </div>
        <div class="text-right">
          <span class="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[9.5px] font-bold">${idp.scim_enabled ? 'SCIM 2.0 ON' : 'SSO ONLY'}</span>
          <div class="text-[10px] text-gray-500 mt-0.5">${idp.synced_users_count} synced</div>
        </div>
      </div>
    `).join('') || '<div class="text-gray-500">Nenhum IdP configurado.</div>';
  }

  const sessBadge = document.getElementById('iam-sessions-badge');
  if (sessBadge) sessBadge.textContent = `${sess.active_count || 0} sessões ativas`;

  const jobsEl = document.getElementById('iam-jobs-list');
  if (jobsEl) {
    jobsEl.innerHTML = jobs.slice(0, 4).map(j => {
      const cls = j.status === 'completed' ? 'text-emerald-300' : (j.status === 'failed' ? 'text-red-300' : 'text-amber-300');
      return `<div class="p-2 rounded-lg bg-gray-900/80 border border-gray-800 flex items-start justify-between gap-2">
        <div><span class="font-mono font-bold text-white">${escapeHtml(j.job_code)}</span> <span class="text-gray-400">(${escapeHtml(j.job_type)})</span><div class="text-[10px] text-gray-400">${escapeHtml(j.result_summary || 'Na fila...')}</div></div>
        <span class="font-bold uppercase text-[9.5px] ${cls} whitespace-nowrap">${escapeHtml(j.status)} ${j.duration_ms != null ? `${j.duration_ms}ms` : ''}</span>
      </div>`;
    }).join('') || '<div class="text-gray-500">Sem jobs recentes.</div>';
  }

  const segTbody = document.getElementById('iam-segments-tbody');
  const sumEl = document.getElementById('iam-analytics-summary');
  if (sumEl && analytics) sumEl.textContent = `${analytics.total_users} perfis • ${analytics.segments.length} segmentos`;
  if (segTbody && analytics) {
    segTbody.innerHTML = (analytics.segments || []).map(s => `
      <tr class="hover:bg-gray-900/60">
        <td class="px-3 py-2 font-mono font-bold text-cyan-200">${escapeHtml(s.role)}</td>
        <td class="px-2 py-2 text-center text-white">${s.active_users}/${s.total_users}</td>
        <td class="px-2 py-2 text-center text-amber-300 font-bold">${s.dau} / ${s.mau} <span class="text-gray-500 font-normal">(${s.stickiness_pct}%)</span></td>
        <td class="px-2 py-2 text-center text-emerald-300">${s.retention_7d_pct}% / ${s.retention_30d_pct}%</td>
        <td class="px-2 py-2 text-center"><span class="px-1.5 py-0.5 rounded bg-gray-800 text-white font-bold">${s.avg_completion_pct}%</span></td>
        <td class="px-2 py-2 text-center font-mono text-gray-300">${s.avg_profile_latency_ms}ms</td>
        <td class="px-3 py-2 text-gray-300">${escapeHtml(s.bottleneck)}</td>
      </tr>
    `).join('');
  }

  const sel = document.getElementById('iam-lifecycle-user-select');
  if (sel && users.length > 0) {
    const prev = sel.value || String(users[0].id);
    sel.innerHTML = users.map(u => `<option value="${u.id}">${escapeHtml(u.username)} — ${escapeHtml(u.role)} (${escapeHtml(u.account_status || (u.is_active ? 'active' : 'suspended'))})</option>`).join('');
    sel.value = users.some(u => String(u.id) === prev) ? prev : String(users[0].id);
    await inspectIamUserLifecycle(sel.value);
  }
}

async function inspectIamUserLifecycle(userId) {
  const box = document.getElementById('iam-lifecycle-inspector');
  if (!box || !userId) return;
  const res = await apiFetch(`/iam/profiles/${encodeURIComponent(userId)}/effective`);
  if (!res.ok) return;
  const d = await res.json();
  const comp = d.completion || { completion_pct: 0, checklist: [] };
  const perms = d.permissions || { base_permissions: [], allow_overrides: [], deny_overrides: [], effective_permissions: [] };
  const isSuspended = d.account_status && d.account_status !== 'active';

  box.innerHTML = `
    <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
      <div class="p-3 rounded-lg bg-gray-900 border border-gray-800 space-y-2">
        <div class="flex items-center justify-between">
          <span class="font-bold text-white">${escapeHtml(d.full_name)}</span>
          <span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold ${d.cache_status === 'hit' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'}">CACHE ${escapeHtml(d.cache_status.toUpperCase())} • ${d.lookup_latency_ms}ms</span>
        </div>
        <div class="text-[10.5px] text-gray-400">Status: <strong class="${isSuspended ? 'text-red-300' : 'text-emerald-300'}">${escapeHtml(d.account_status)}</strong> • Via: <span class="font-mono">${escapeHtml(d.provisioned_via)}</span> • Sessões: <strong>${d.active_sessions_count}</strong></div>
        <div class="flex flex-wrap gap-1.5 pt-1">
          <button type="button" onclick="toggleIamAccountStatus(${d.id}, '${isSuspended ? 'active' : 'suspended'}')" class="px-2 py-1 rounded text-[10px] font-bold ${isSuspended ? 'bg-emerald-600 text-white' : 'bg-red-600/30 text-red-200 border border-red-500/40 hover:bg-red-600 hover:text-white'}">${isSuspended ? 'Reativar Conta' : 'Suspender Conta'}</button>
          <button type="button" onclick="toggleMustChangePwd(${d.id}, ${!d.must_change_password})" class="px-2 py-1 rounded bg-gray-800 hover:bg-gray-700 text-amber-200 text-[10px] font-bold">${d.must_change_password ? 'Liberar Senha Inicial' : 'Exigir Troca Senha'}</button>
          <button type="button" onclick="requestAvatarPresign(${d.id})" class="px-2 py-1 rounded bg-cyan-600/25 hover:bg-cyan-600 text-cyan-200 hover:text-white text-[10px] font-bold">Presign Avatar CDN</button>
        </div>
      </div>
      <div class="p-3 rounded-lg bg-gray-900 border border-gray-800 space-y-1.5">
        <div class="flex items-center justify-between text-[11px]">
          <span class="font-bold text-cyan-300">Conclusão Guiada (Recursos Reais)</span>
          <span class="font-black text-white">${comp.completion_pct}%</span>
        </div>
        <div class="w-full h-1.5 bg-gray-800 rounded-full overflow-hidden"><div class="h-full bg-gradient-to-r from-amber-500 to-emerald-400" style="width:${comp.completion_pct}%"></div></div>
        <div class="space-y-0.5 text-[10px]">
          ${(comp.checklist || []).map(c => `<div class="${c.done ? 'text-emerald-300' : 'text-gray-400'}">${c.done ? '✓' : '○'} <strong>${escapeHtml(c.label)}</strong> — ${escapeHtml(c.unlocks)}</div>`).join('')}
        </div>
      </div>
      <div class="p-3 rounded-lg bg-gray-900 border border-gray-800 space-y-1.5">
        <div class="font-bold text-purple-300 text-[11px]">Permissões Efetivas (${perms.effective_permissions.length}) &amp; Exceções</div>
        <div class="flex flex-wrap gap-1 max-h-16 overflow-y-auto">
          ${perms.effective_permissions.slice(0, 14).map(p => `<span class="px-1.5 py-0.5 rounded bg-gray-800 text-gray-200 font-mono text-[9.5px]">${escapeHtml(p)}</span>`).join('')}
        </div>
        <div class="space-y-1 pt-1 text-[10px]">
          ${[...perms.allow_overrides, ...perms.deny_overrides].map(ov => `
            <div class="flex items-center justify-between gap-1 px-1.5 py-0.5 rounded ${ov.effect === 'deny' ? 'bg-red-500/15 text-red-200' : 'bg-emerald-500/15 text-emerald-200'}">
              <span><strong>${ov.effect.toUpperCase()}</strong> ${escapeHtml(ov.permission_key)} (${escapeHtml(ov.resource_scope)})</span>
              <button type="button" onclick="revokeIamOverride(${ov.id}, ${d.id})" class="hover:text-white">✕</button>
            </div>
          `).join('') || '<span class="text-gray-500">Sem exceções individuais (RBAC base).</span>'}
        </div>
      </div>
    </div>
    <pre id="iam-avatar-presign-out" class="hidden p-2.5 rounded-lg bg-black/60 border border-cyan-500/30 text-[10px] font-mono text-cyan-200 overflow-x-auto"></pre>
  `;
}

async function submitIamOverrideForm(e) {
  e.preventDefault();
  const uid = document.getElementById('iam-lifecycle-user-select')?.value;
  if (!uid) return;
  const body = {
    permission_key: document.getElementById('iam-ov-perm').value.trim(),
    resource_scope: document.getElementById('iam-ov-scope').value.trim() || '*',
    effect: document.getElementById('iam-ov-effect').value,
    reason: document.getElementById('iam-ov-reason').value.trim(),
  };
  const res = await apiFetch(`/iam/profiles/${encodeURIComponent(uid)}/overrides`, { method: 'POST', body: JSON.stringify(body) });
  if (res.ok) {
    showToast('Exceção granular aplicada e cache invalidado.', 'success');
    e.target.reset();
    document.getElementById('iam-ov-scope').value = '*';
    inspectIamUserLifecycle(uid);
  } else {
    await showApiError(res, 'Erro ao aplicar exceção granular');
  }
}

async function revokeIamOverride(overrideId, userId) {
  const res = await apiFetch(`/iam/overrides/${overrideId}`, { method: 'DELETE' });
  if (res.ok) {
    showToast('Exceção revogada e cache invalidado.', 'info');
    inspectIamUserLifecycle(userId);
  } else {
    await showApiError(res, 'Erro ao revogar exceção granular');
  }
}

async function toggleIamAccountStatus(userId, nextStatus) {
  const res = await apiFetch(`/iam/profiles/${userId}/status`, {
    method: 'POST',
    body: JSON.stringify({ status: nextStatus, reason: nextStatus === 'active' ? 'Restauração manual IAM' : 'Suspensão reversível IAM' }),
  });
  if (res.ok) {
    const d = await res.json();
    showToast(`Status alterado para ${d.account_status} (${d.sessions_revoked} sessões revogadas).`, nextStatus === 'active' ? 'success' : 'warning');
    loadIamLifecyclePanel();
  }
}

async function toggleMustChangePwd(userId, required) {
  const res = await apiFetch(`/iam/profiles/${userId}/require-password-change?required=${required}`, { method: 'POST' });
  if (res.ok) {
    showToast(required ? 'Troca de senha exigida no próximo acesso.' : 'Restrição de senha inicial removida.', 'info');
    inspectIamUserLifecycle(userId);
  } else {
    await showApiError(res, 'Erro ao atualizar política de senha');
  }
}

async function requestAvatarPresign(userId) {
  const res = await apiFetch(`/iam/profiles/${userId}/avatar/presign`, {
    method: 'POST',
    body: JSON.stringify({ content_type: 'image/png', size_bytes: 120000 }),
  });
  const d = await res.json();
  const out = document.getElementById('iam-avatar-presign-out');
  if (out) {
    out.classList.remove('hidden');
    out.textContent = JSON.stringify(d, null, 2);
  }
  showToast('URL presign gerada (upload direto para Object Storage/CDN fora da API).', 'info');
}

async function invalidateIamProfileCache() {
  const res = await apiFetch('/iam/cache/invalidate', { method: 'POST' });
  if (res.ok) {
    showToast('Cache de perfis invalidado com sucesso.', 'success');
    loadIamLifecyclePanel();
  } else {
    await showApiError(res, 'Erro ao invalidar cache de perfis');
  }
}

async function triggerIamAsyncJob(jobType) {
  const res = await apiFetch('/iam/jobs', {
    method: 'POST',
    body: JSON.stringify({ job_type: jobType, target_ref: jobType === 'scim_directory_sync' ? 'IDP-OKTA-OIDC' : 'global', run_inline: true }),
  });
  if (res.ok) {
    const d = await res.json();
    showToast(`Worker ${d.job_code}: ${d.result_summary || d.status}`, 'success');
    loadIamLifecyclePanel();
  }
}

// ==================== HYBRID OCSF DATA PLANE (v2027.53) ====================

async function loadHybridOcsfPanel() {
  const res = await apiFetch('/hybrid-ocsf/overview');
  if (!res.ok) return;
  const d = await res.json();

  const tbody = document.getElementById('hybrid-ocsf-matrix-tbody');
  if (tbody) {
    tbody.innerHTML = (d.matrix || []).map(r => `
      <tr class="hover:bg-gray-900/50">
        <td class="px-3 py-2 font-bold text-white">${escapeHtml(r.aspect)}</td>
        <td class="px-3 py-2 text-gray-400">${escapeHtml(r.centralized)}</td>
        <td class="px-3 py-2 text-cyan-200">${escapeHtml(r.federated)}</td>
        <td class="px-3 py-2 text-emerald-300 font-semibold">${escapeHtml(r.hybrid)}</td>
      </tr>
    `).join('');
  }

  const srcEl = document.getElementById('hybrid-ocsf-sources');
  if (srcEl) {
    srcEl.innerHTML = (d.federated_sources || []).map(s => `
      <div class="p-2 rounded-lg bg-gray-900 border border-gray-800 flex items-center justify-between gap-2">
        <div class="min-w-0">
          <div class="font-bold text-white truncate">${escapeHtml(s.name)} ${s.air_gapped ? '<span class="ml-1 px-1 py-0.5 rounded bg-amber-500/20 text-amber-300 text-[9px]">AIR-GAP</span>' : ''}</div>
          <div class="text-[9.5px] font-mono text-gray-400 truncate">${escapeHtml(s.ocsf_class)} • ${escapeHtml(s.vendor)}</div>
        </div>
        <div class="text-right shrink-0">
          <div class="font-mono font-bold text-cyan-300">${s.daily_gb} GB/d</div>
          <div class="text-[9px] text-gray-500">~${s.avg_query_latency_ms}ms</div>
        </div>
      </div>
    `).join('');
  }

  if (d.cost_simulation) _renderHybridCostSim(d.cost_simulation);
  executeHybridOcsfQuery();
}

function _renderHybridCostSim(cs) {
  const box = document.getElementById('hybrid-ocsf-cost-box');
  if (box) {
    box.innerHTML = `
      <div class="p-2 rounded-lg bg-gray-900 border border-gray-800"><div class="text-[9px] text-gray-500 uppercase">SIEM 100% Hot</div><div class="font-bold text-red-300">$${Number(cs.centralized_monthly_usd).toLocaleString()}</div><div class="text-[9px] text-gray-500">/mês</div></div>
      <div class="p-2 rounded-lg bg-gray-900 border border-gray-800"><div class="text-[9px] text-gray-500 uppercase">100% Federado</div><div class="font-bold text-cyan-300">$${Number(cs.federated_monthly_usd).toLocaleString()}</div><div class="text-[9px] text-gray-500">/mês</div></div>
      <div class="p-2 rounded-lg bg-emerald-950/50 border border-emerald-500/40"><div class="text-[9px] text-emerald-300 uppercase font-bold">Híbrido (${cs.hot_pct}% Hot)</div><div class="font-extrabold text-emerald-300">$${Number(cs.hybrid_monthly_usd).toLocaleString()}</div><div class="text-[9px] text-gray-400">/mês</div></div>
    `;
  }
  const sav = document.getElementById('hybrid-ocsf-savings-line');
  if (sav) {
    sav.textContent = `Economia estimada vs SIEM tradicional: ${cs.savings_vs_centralized_pct}% ($${Number(cs.savings_vs_centralized_usd).toLocaleString()}/mês para ${cs.monthly_tb} TB/mês).`;
  }
}

async function runHybridCostSim() {
  const daily_gb = Number(document.getElementById('hocsf-gb-slider')?.value || 2095);
  const hot_pct = Number(document.getElementById('hocsf-hot-slider')?.value || 15);
  const gbLbl = document.getElementById('hocsf-gb-val');
  const hotLbl = document.getElementById('hocsf-hot-val');
  if (gbLbl) gbLbl.textContent = String(daily_gb);
  if (hotLbl) hotLbl.textContent = `${hot_pct}%`;
  const res = await apiFetch('/hybrid-ocsf/cost-simulator', {
    method: 'POST',
    body: JSON.stringify({ daily_gb, hot_pct }),
  });
  if (res.ok) _renderHybridCostSim(await res.json());
}

async function executeHybridOcsfQuery() {
  const q = document.getElementById('hocsf-query-input')?.value || '';
  const mode = document.getElementById('hocsf-mode')?.value || 'hybrid';
  const res = await apiFetch('/hybrid-ocsf/query', {
    method: 'POST',
    body: JSON.stringify({ q, mode, severity_min: 1 }),
  });
  const out = document.getElementById('hybrid-ocsf-query-results');
  if (!out || !res.ok) return;
  const d = await res.json();

  const hotHtml = (d.hot_results || []).slice(0, 5).map(h => `
    <div class="p-2 rounded-lg bg-gray-900 border border-amber-500/25 space-y-0.5">
      <div class="flex justify-between gap-2"><span class="font-bold text-amber-300 font-mono">${escapeHtml(h.event_uid)}</span><span class="text-[9px] px-1 rounded bg-emerald-500/20 text-emerald-300">LIVE SQL</span></div>
      <div class="text-white font-semibold">${escapeHtml(h.class_name)} • ${escapeHtml(h.source_vendor)}</div>
      <div class="text-[9.5px] text-gray-400 font-mono truncate">${escapeHtml(h.preview)}</div>
    </div>
  `).join('') || '<div class="text-gray-500 p-2">Sem eventos Hot para este filtro.</div>';

  const fedHtml = (d.federated_plans || []).slice(0, 4).map(f => `
    <div class="p-2 rounded-lg bg-gray-900 border border-cyan-500/25 space-y-1">
      <div class="flex justify-between gap-2"><span class="font-bold text-cyan-300">${escapeHtml(f.name)}</span><span class="text-[9px] text-gray-400">${f.daily_gb} GB/d</span></div>
      <pre class="text-[9.5px] font-mono text-emerald-300 bg-black/60 p-1.5 rounded overflow-x-auto" data-no-i18n>${escapeHtml(f.pushdown_query)}</pre>
    </div>
  `).join('') || '<div class="text-gray-500 p-2">Modo Hot selecionado (sem pushdown federado).</div>';

  out.innerHTML = `
    <div class="space-y-1.5"><div class="text-[10px] font-bold text-amber-300 uppercase">Hot Tier Tempo Real (${d.hot_matches_count} matches)</div>${hotHtml}</div>
    <div class="space-y-1.5"><div class="text-[10px] font-bold text-cyan-300 uppercase">Pushdown Federado Zero-Copy (${d.federated_sources_queried} origens)</div>${fedHtml}</div>
  `;
}

// ==================== POLICY-AS-CODE HUB & DOCS PORTAL (v2027.54) ====================

async function loadPolicyHubPanel() {
  const res = await apiFetch('/policy-hub/catalog');
  if (!res.ok) return;
  const d = await res.json();
  state.policyCatalog = d.policies || [];
  const cards = document.getElementById('policy-hub-cards');
  if (cards) {
    cards.innerHTML = state.policyCatalog.map(p => `
      <button type="button" onclick="selectPolicyHubDomain('${escapeJsAttr(p.domain_key)}')" class="text-left p-3 rounded-xl bg-gray-950 hover:bg-purple-950/30 border border-gray-800 hover:border-purple-500/50 transition space-y-1">
        <div class="flex items-center justify-between gap-1.5">
          <span class="font-bold text-white">${escapeHtml(p.icon)} ${escapeHtml(p.domain)}</span>
          <span class="px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-200 text-[9px] font-bold">${escapeHtml(p.tool)}</span>
        </div>
        <div class="text-[10.5px] text-gray-400 leading-snug">${escapeHtml(p.objective)}</div>
      </button>
    `).join('');
  }
  loadPolicySample('bad');
}

function selectPolicyHubDomain(domainKey) {
  const sel = document.getElementById('ph-domain-select');
  if (sel) sel.value = domainKey;
  loadPolicySample('bad');
}

function loadPolicySample(kind) {
  const key = document.getElementById('ph-domain-select')?.value || 'kubernetes';
  const item = (state.policyCatalog || []).find(p => p.domain_key === key);
  if (!item) return;
  const ta = document.getElementById('ph-payload-input');
  if (ta) ta.value = JSON.stringify(kind === 'good' ? item.sample_good : item.sample_bad, null, 2);
  const rego = document.getElementById('ph-rego-preview');
  if (rego) rego.textContent = item.rego_template || '';
  evaluatePolicyHubInput();
}

async function evaluatePolicyHubInput() {
  const domain_key = document.getElementById('ph-domain-select')?.value || 'kubernetes';
  const out = document.getElementById('ph-eval-result');
  let payload;
  try {
    payload = JSON.parse(document.getElementById('ph-payload-input')?.value || '{}');
  } catch (err) {
    if (out) out.innerHTML = `<span class="text-red-300 font-bold">JSON inválido: ${escapeHtml(err.message)}</span>`;
    return;
  }
  const res = await apiFetch('/policy-hub/evaluate', {
    method: 'POST',
    body: JSON.stringify({ domain_key, payload }),
  });
  const d = await res.json().catch(() => ({}));
  if (!out) return;
  if (!res.ok) {
    out.innerHTML = `<span class="text-red-300">${escapeHtml(d.detail || 'Erro na avaliação.')}</span>`;
    return;
  }
  const badgeCls = d.decision === 'ALLOW'
    ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
    : (d.decision === 'REQUIRE_4EYES' ? 'bg-amber-500/20 text-amber-300 border-amber-500/40' : 'bg-red-500/20 text-red-300 border-red-500/40');
  out.innerHTML = `
    <div class="flex items-center justify-between gap-2 mb-1.5">
      <span class="px-2 py-0.5 rounded-full border font-extrabold text-[10.5px] ${badgeCls}">${escapeHtml(d.decision)}</span>
      <span class="text-[9.5px] font-mono text-gray-500">SHA256: ${escapeHtml(d.decision_receipt_sha256)}</span>
    </div>
    ${(d.violations || []).length
      ? `<ul class="space-y-0.5 text-red-200 text-[10.5px] mb-1.5">${d.violations.map(v => `<li>⛔ ${escapeHtml(v)}</li>`).join('')}</ul>`
      : '<div class="text-emerald-300 font-semibold mb-1.5">✅ Nenhuma violação detectada.</div>'}
    <div class="text-[10px] text-gray-400"><b>Remediação:</b> ${escapeHtml(d.remediation)}</div>
  `;
}

async function loadPlatformDocsTab() {
  const res = await apiFetch('/policy-hub/docs');
  if (!res.ok) return;
  const d = await res.json();
  state.platformDocs = d.sections || [];
  state.docsCategories = ['Todas', ...(d.categories || [])];
  state.activeDocsCategory = state.activeDocsCategory || 'Todas';
  renderDocsCategories();
  filterPlatformDocs();
}

function renderDocsCategories() {
  const el = document.getElementById('docs-category-pills');
  if (!el) return;
  const active = state.activeDocsCategory || 'Todas';
  el.innerHTML = (state.docsCategories || []).map(c => `
    <button type="button" onclick="state.activeDocsCategory='${escapeJsAttr(c)}'; renderDocsCategories(); filterPlatformDocs();" class="px-3 py-1 rounded-full border font-bold text-[11px] transition ${active === c ? 'bg-cyan-500 text-black border-cyan-400' : 'bg-gray-900 text-gray-300 border-gray-700 hover:border-cyan-500/40'}">${escapeHtml(c)}</button>
  `).join('');
}

function filterPlatformDocs() {
  const grid = document.getElementById('docs-sections-grid');
  if (!grid) return;
  const cat = state.activeDocsCategory || 'Todas';
  const q = (document.getElementById('docs-search-input')?.value || '').trim().toLowerCase();
  const items = (state.platformDocs || []).filter(s => {
    if (cat !== 'Todas' && s.category !== cat) return false;
    if (!q) return true;
    return `${s.title} ${s.summary} ${s.workflow} ${s.category} ${(s.agents || []).join(' ')}`.toLowerCase().includes(q);
  });
  grid.innerHTML = items.map(s => `
    <div class="glass-card rounded-2xl p-4 border border-gray-800 hover:border-cyan-500/40 transition flex flex-col justify-between gap-3">
      <div class="space-y-1.5">
        <div class="flex items-center justify-between gap-2">
          <span class="font-bold text-white text-[13px]">${escapeHtml(s.icon)} ${escapeHtml(s.title)}</span>
          <span class="px-2 py-0.5 rounded bg-gray-800 text-gray-300 text-[9.5px] font-semibold shrink-0">${escapeHtml(s.category)}</span>
        </div>
        <p class="text-[11px] text-gray-300 leading-relaxed">${escapeHtml(s.summary)}</p>
        <div class="p-2.5 rounded-xl bg-gray-950/90 border border-gray-800/80 text-[10.5px] text-cyan-200">
          <b class="text-cyan-400">Como operar:</b> ${escapeHtml(s.workflow)}
        </div>
      </div>
      <div class="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-gray-800/70">
        <div class="flex flex-wrap gap-1">${(s.agents || []).map(a => `<button type="button" onclick="runRecommendedAgent('${escapeJsAttr(a)}')" class="px-1.5 py-0.5 rounded bg-amber-500/15 hover:bg-amber-500 hover:text-black border border-amber-500/35 text-amber-200 font-mono text-[9.5px] font-bold">🤖 ${escapeHtml(a)}</button>`).join('')}</div>
        <button type="button" onclick="switchTab('${escapeJsAttr(s.tab)}')" class="px-3 py-1 rounded-lg bg-cyan-600/25 hover:bg-cyan-600 text-cyan-200 hover:text-white text-[10.5px] font-bold">Abrir Módulo →</button>
      </div>
    </div>
  `).join('') || '<div class="col-span-full text-center text-gray-500 py-8">Nenhum módulo encontrado para esta busca.</div>';
}

/* ---------- Boot ---------- */
window.addEventListener('DOMContentLoaded', async () => {
  const langSel = document.getElementById('lang-selector');
  const tzSel = document.getElementById('tz-selector');
  if (langSel) langSel.value = window.pantheraLocale.lang;
  if (tzSel) tzSel.value = window.pantheraLocale.tz;
  applyTranslations();
  await checkHealthAndProfile();
  await Promise.all([loadDashboardSummary(), loadConnectors(), loadOrgContextSelector(), loadRoleNotifications(), loadActiveMeshFlow('cockpit')]);
  applyTranslations();
  lucide.createIcons();
});
