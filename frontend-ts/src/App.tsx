import React from 'react';
import { Sidebar } from '@/components/Sidebar';
import { TopBar } from '@/components/TopBar';
import { ToastContainer } from '@/components/ToastContainer';
import { useApp } from '@/context/AppContext';
import { CockpitView } from '@/views/CockpitView';
import { OrganizationsView } from '@/views/OrganizationsView';
import { SpatialView } from '@/views/SpatialView';
import { ArchLabView } from '@/views/ArchLabView';
import { AgentsView } from '@/views/AgentsView';
import { ResilienceVaultView } from '@/views/ResilienceVaultView';
import { AcademyView } from '@/views/AcademyView';
import { ReportsView } from '@/views/ReportsView';
import { RegulatoryView } from '@/views/RegulatoryView';
import { DomainView } from '@/views/DomainView';

export const App: React.FC = () => {
  const { activeTab } = useApp();

  const renderView = () => {
    switch (activeTab) {
      case 'cockpit':
        return <CockpitView />;
      case 'orgs':
        return <OrganizationsView />;
      case 'spatial':
        return <SpatialView />;
      case 'archlab':
        return <ArchLabView />;
      case 'agents':
        return <AgentsView />;
      case 'resilience':
        return <ResilienceVaultView />;
      case 'academy':
        return <AcademyView />;
      case 'regulatory':
        return <RegulatoryView />;
      case 'reports':
        return <ReportsView />;
      default:
        return <DomainView tabId={activeTab} />;
    }
  };

  return (
    <div className="min-h-screen flex bg-[#060911] text-gray-100">
      <Sidebar />
      <div className="flex-1 flex flex-col min-w-0">
        <TopBar />
        <main className="flex-1 p-5 sm:p-6 max-w-[1440px] w-full mx-auto">{renderView()}</main>
        <footer className="border-t border-gray-800/70 px-6 py-3 text-[11px] text-gray-500 flex justify-between">
          <span>Panthera onca © 2027 • Cybersecurity Mesh Operating Platform</span>
          <span>MIT License</span>
        </footer>
      </div>
      <ToastContainer />
    </div>
  );
};

export default App;
