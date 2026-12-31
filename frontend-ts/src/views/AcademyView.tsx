import React, { useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import type { AcademyCourse } from '@/types/api';

export const AcademyView: React.FC = () => {
  const [courses, setCourses] = useState<AcademyCourse[]>([]);
  const [category, setCategory] = useState('');

  useEffect(() => {
    const qs = category ? `?category=${encodeURIComponent(category)}` : '';
    void apiFetch<AcademyCourse[]>(`/academy/courses${qs}`).then(setCourses).catch(() => {});
  }, [category]);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-extrabold text-white">Panthera Academy — Cursos & Cultura</h1>
        <p className="text-xs text-gray-400">
          10 cursos interativos com quizzes corrigidos no servidor e certificados PDF verificáveis.
        </p>
      </div>

      <div className="flex flex-wrap gap-1.5 text-xs">
        {[
          ['', 'Todos'],
          ['Conceitos Atuais', 'Conceitos Atuais'],
          ['Uso por Papel', 'Uso por Papel'],
        ].map(([k, lbl]) => (
          <button
            key={k || 'all'}
            type="button"
            onClick={() => setCategory(k)}
            className={`px-3 py-1 rounded-full font-semibold ${
              category === k ? 'bg-amber-500 text-black font-bold' : 'bg-gray-800 text-gray-300 hover:bg-gray-700'
            }`}
          >
            {lbl}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
        {courses.map((c) => (
          <div key={c.course_code} className="glass-panel rounded-2xl p-4 space-y-2.5 flex flex-col justify-between">
            <div className="space-y-1.5">
              <div className="flex justify-between">
                <span className="px-2 py-0.5 rounded bg-gray-800 text-amber-300 text-[10px] font-bold">
                  {c.category}
                </span>
                <span className="text-[10px] font-mono text-cyan-300">{c.difficulty}</span>
              </div>
              <div className="font-bold text-white text-sm">{c.title}</div>
              <p className="text-[11px] text-gray-400">{c.summary}</p>
            </div>
            <div className="space-y-1.5 pt-2 border-t border-gray-800">
              <div className="flex justify-between text-[10px] font-mono">
                <span className="text-gray-400">
                  ⏱ {c.duration_minutes}m • 📚 {c.lessons_count} aulas
                </span>
                <span className="text-emerald-400">{c.progress_pct}%</span>
              </div>
              <div className="w-full h-1.5 bg-gray-800 rounded-full overflow-hidden">
                <div className="h-full bg-amber-500" style={{ width: `${Math.min(100, c.progress_pct)}%` }} />
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
