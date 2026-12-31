import React from 'react';
import {
  Activity,
  Bot,
  Building2,
  ClipboardCheck,
  CloudCog,
  Cpu,
  DatabaseZap,
  DraftingCompass,
  FileSpreadsheet,
  Globe2,
  GraduationCap,
  Hand,
  LayoutDashboard,
  Network,
  PlugZap,
  ScrollText,
  Share2,
  Shield,
  ShieldCheck,
  Target,
  Ticket,
  UserCog,
} from 'lucide-react';
import { useApp } from '@/context/AppContext';
import { TAB_LABEL_KEY } from '@/i18n/translations';
import type { TabId } from '@/types/api';

interface NavGroup {
  labelKey: string;
  items: Array<{ id: TabId; icon: React.ComponentType<{ className?: string }>; color: string }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    labelKey: 'navOverview',
    items: [
      { id: 'cockpit', icon: LayoutDashboard, color: 'text-amber-400' },
      { id: 'orgs', icon: Building2, color: 'text-amber-400' },
      { id: 'spatial', icon: Hand, color: 'text-cyan-400' },
    ],
  },
  {
    labelKey: 'navOps',
    items: [
      { id: 'blue', icon: Shield, color: 'text-blue-400' },
      { id: 'red', icon: Target, color: 'text-red-400' },
      { id: 'csma', icon: Network, color: 'text-emerald-400' },
      { id: 'mesh', icon: Share2, color: 'text-amber-400' },
    ],
  },
  {
    labelKey: 'navAutonomy',
    items: [
      { id: 'agents', icon: Bot, color: 'text-amber-400' },
      { id: 'itsm', icon: Ticket, color: 'text-pink-400' },
      { id: 'archlab', icon: DraftingCompass, color: 'text-cyan-400' },
    ],
  },
  {
    labelKey: 'navArch',
    items: [
      { id: 'arch', icon: Cpu, color: 'text-purple-400' },
      { id: 'sase', icon: CloudCog, color: 'text-sky-400' },
      { id: 'connectors', icon: PlugZap, color: 'text-amber-400' },
      { id: 'ingest', icon: DatabaseZap, color: 'text-amber-400' },
    ],
  },
  {
    labelKey: 'navGov',
    items: [
      { id: 'regulatory', icon: Globe2, color: 'text-cyan-400' },
      { id: 'grc', icon: ClipboardCheck, color: 'text-emerald-400' },
      { id: 'resilience', icon: ShieldCheck, color: 'text-emerald-400' },
      { id: 'academy', icon: GraduationCap, color: 'text-amber-400' },
      { id: 'iam', icon: UserCog, color: 'text-indigo-400' },
      { id: 'audit', icon: ScrollText, color: 'text-cyan-400' },
      { id: 'reports', icon: FileSpreadsheet, color: 'text-amber-400' },
    ],
  },
];

export const Sidebar: React.FC = () => {
  const { activeTab, setActiveTab, t } = useApp();

  return (
    <aside className="w-60 shrink-0 hidden lg:flex flex-col border-r border-gray-800/80 bg-[#070b14]/95 px-3 py-4 overflow-y-auto">
      <div className="flex items-center gap-2.5 px-2 pb-4 border-b border-gray-800/80">
        <img
          src="/assets/panthera-logo.jpg"
          alt="Panthera onca"
          className="w-9 h-9 rounded-xl object-cover border border-amber-500/40"
        />
        <div className="min-w-0">
          <div className="font-extrabold text-sm text-white leading-tight">
            Panthera <span className="text-amber-400">onca</span>
          </div>
          <div className="text-[10px] text-amber-300/80 font-mono">React + TS • v2027.2</div>
        </div>
      </div>

      <nav className="flex-1 mt-3 space-y-4">
        {NAV_GROUPS.map((grp) => (
          <div key={grp.labelKey} className="space-y-0.5">
            <div className="px-2.5 pb-1 text-[10px] font-bold uppercase tracking-wider text-gray-500">
              {t(grp.labelKey)}
            </div>
            {grp.items.map(({ id, icon: Icon, color }) => {
              const active = activeTab === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setActiveTab(id)}
                  className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-xl text-xs font-medium transition text-left ${
                    active
                      ? 'bg-amber-500/15 text-amber-200 border border-amber-500/40 font-bold'
                      : 'text-gray-300 hover:bg-gray-800/70 border border-transparent'
                  }`}
                >
                  <Icon className={`w-4 h-4 shrink-0 ${color}`} />
                  <span className="truncate">{t(TAB_LABEL_KEY[id])}</span>
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      <div className="mt-4 pt-3 border-t border-gray-800/80 px-2 flex items-center gap-1.5 text-[10px] text-gray-400">
        <Activity className="w-3.5 h-3.5 text-emerald-400" />
        <span>20 Views • MIT Open Core</span>
      </div>
    </aside>
  );
};
