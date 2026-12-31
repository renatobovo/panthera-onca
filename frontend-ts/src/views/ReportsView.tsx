import React, { useEffect, useState } from 'react';
import { apiFetch, buildExportUrl } from '@/api/client';
import type { ReportCatalogItem } from '@/types/api';

export const ReportsView: React.FC = () => {
  const [reports, setReports] = useState<ReportCatalogItem[]>([]);
  const [search, setSearch] = useState('');

  useEffect(() => {
    void apiFetch<{ reports: ReportCatalogItem[] }>('/reports/catalog')
      .then((d) => setReports(d.reports))
      .catch(() => {});
  }, []);

  const filtered = reports.filter(
    (r) =>
      r.title.toLowerCase().includes(search.toLowerCase()) ||
      r.group.toLowerCase().includes(search.toLowerCase()) ||
      r.key.toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap justify-between items-center gap-2">
        <div>
          <h1 className="text-xl font-extrabold text-white">Central de Relatórios ({reports.length})</h1>
          <p className="text-xs text-gray-400">
            CSV (CWE-1236 sanitizado), JSON, Markdown e HTML/PDF imprimível.
          </p>
        </div>
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Buscar relatório..."
          className="bg-gray-950 border border-gray-700 rounded-xl px-3 py-1.5 text-xs text-white w-64"
        />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
        {filtered.map((rep) => (
          <div key={rep.key} className="glass-panel rounded-2xl p-4 space-y-3">
            <div>
              <div className="text-[10px] uppercase font-bold text-amber-400">{rep.group}</div>
              <div className="font-bold text-white text-sm mt-0.5">{rep.title}</div>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {rep.formats.map((fmt) => (
                <a
                  key={fmt}
                  href={buildExportUrl(rep.key, fmt)}
                  target="_blank"
                  rel="noreferrer"
                  className="px-2.5 py-1 rounded-lg bg-gray-800 hover:bg-amber-500 hover:text-black text-[10.5px] font-bold uppercase transition"
                >
                  {fmt}
                </a>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
