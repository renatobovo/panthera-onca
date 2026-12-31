import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import { useApp } from '@/context/AppContext';
import { formatDateTimeTz } from '@/i18n/translations';
import type { SpatialCard, SpatialItem, SpatialTimelineFrame } from '@/types/api';

export const SpatialView: React.FC = () => {
  const { setActiveTab, pushToast, locale, timezone } = useApp();
  const [cards, setCards] = useState<SpatialCard[]>([]);
  const [frames, setFrames] = useState<SpatialTimelineFrame[]>([]);
  const [frameIdx, setFrameIdx] = useState(0);
  const [selected, setSelected] = useState<{ card: SpatialCard; item: SpatialItem } | null>(null);
  const [dismissed, setDismissed] = useState<string[]>([]);
  const [predictiveOnly, setPredictiveOnly] = useState(false);

  const loadBoard = useCallback(async () => {
    const b = await apiFetch<{ cards: SpatialCard[] }>('/spatial/board');
    setCards(b.cards);
  }, []);

  const loadTimeline = useCallback(async () => {
    const qs = predictiveOnly ? '?predictive_only=true&limit=60' : '?limit=60';
    const tl = await apiFetch<{ frames: SpatialTimelineFrame[] }>(`/spatial/timeline${qs}`);
    setFrames(tl.frames);
    setFrameIdx(Math.max(0, tl.frames.length - 1));
  }, [predictiveOnly]);

  useEffect(() => {
    void loadBoard().catch(() => {});
  }, [loadBoard]);

  useEffect(() => {
    void loadTimeline().catch(() => {});
  }, [loadTimeline]);

  const currentFrame = frames[frameIdx] ?? null;

  const triggerAgent = async (code: string) => {
    try {
      await apiFetch(`/agents/${encodeURIComponent(code)}/run`, { method: 'POST' });
      pushToast(`Agente ${code} executado!`, 'success');
      void loadBoard();
    } catch (e) {
      pushToast(e instanceof Error ? e.message : 'Erro ao acionar agente.', 'error');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-extrabold text-white">Sala de Operação Espacial (XR Híbrida)</h1>
          <p className="text-xs text-gray-400">
            Seleção direta de itens, ações contextuais por tema e linha do tempo forense (MediaPipe/WebXR-ready).
          </p>
        </div>
        <div className="flex flex-wrap gap-2 text-xs">
          <label className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-cyan-950/40 border border-cyan-500/35 text-cyan-200 cursor-pointer">
            <input
              type="checkbox"
              checked={predictiveOnly}
              onChange={(e) => setPredictiveOnly(e.target.checked)}
              className="accent-cyan-400"
            />
            Somente Pre-Risk
          </label>
          {dismissed.length > 0 && (
            <button
              type="button"
              onClick={() => setDismissed([])}
              className="px-3 py-1.5 rounded-lg bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 font-bold"
            >
              ↺ Restaurar ({dismissed.length})
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {cards
          .filter((c) => !dismissed.includes(c.card_id))
          .map((card) => (
            <div
              key={card.card_id}
              className={`glass-panel rounded-2xl overflow-hidden flex flex-col ${
                card.predictive ? 'border-cyan-500/40' : 'border-gray-800'
              }`}
            >
              <div className="px-3.5 py-2.5 border-b border-gray-800 flex justify-between items-center bg-gray-950/70">
                <span className="font-bold text-white text-xs">{card.title}</span>
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-mono text-gray-400">{card.badge}</span>
                  <button
                    type="button"
                    onClick={() => setDismissed((prev) => [...prev, card.card_id])}
                    className="text-red-300 hover:text-white text-xs font-bold"
                    title="Descartar"
                  >
                    ✕
                  </button>
                </div>
              </div>
              <div className="p-3 space-y-1.5 flex-1">
                {card.items.map((item) => {
                  const isSel = selected?.item.ref_id === item.ref_id && selected?.card.card_id === card.card_id;
                  return (
                    <button
                      key={`${card.card_id}-${item.ref_id}`}
                      type="button"
                      onClick={() => setSelected({ card, item })}
                      className={`w-full text-left p-2 rounded-xl border text-[11px] transition ${
                        isSel
                          ? 'border-amber-400 bg-amber-500/15'
                          : 'border-gray-800 bg-gray-950/80 hover:border-cyan-500/50'
                      }`}
                    >
                      <div className="font-semibold text-gray-100">{item.label}</div>
                      <div className="text-[10px] font-mono text-gray-400">{item.meta}</div>
                    </button>
                  );
                })}
                {card.items.length === 0 && (
                  <div className="text-[11px] text-gray-500 italic py-2">Sem itens ativos.</div>
                )}
              </div>
            </div>
          ))}
      </div>

      {/* Theme Action Bar */}
      <div className="glass-panel rounded-2xl p-4 border border-amber-500/35 flex flex-wrap items-center justify-between gap-3 text-xs">
        {selected ? (
          <>
            <div className="space-y-0.5">
              <div className="text-[10px] uppercase font-bold text-amber-300">
                {selected.card.title} • {selected.item.ref_id}
              </div>
              <div className="font-bold text-white text-sm">{selected.item.title_full}</div>
              <div className="text-[10.5px] font-mono text-gray-400">{selected.item.meta}</div>
            </div>
            <div className="flex flex-wrap gap-2">
              {selected.card.theme === 'incidents' && (
                <button
                  type="button"
                  onClick={() => void triggerAgent('AGT-BLUE-01')}
                  className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white font-bold"
                >
                  🛡️ Acionar Blue SOAR
                </button>
              )}
              {selected.card.theme === 'cves' && (
                <button
                  type="button"
                  onClick={() => void triggerAgent('AGT-RED-01')}
                  className="px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-black font-bold"
                >
                  🎯 Acionar Red CTEM
                </button>
              )}
              {selected.card.theme === 'itdr' && (
                <button
                  type="button"
                  onClick={() => void triggerAgent('AGT-ITDR-01')}
                  className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold"
                >
                  🧬 Acionar ITDR
                </button>
              )}
              <button
                type="button"
                onClick={() => setActiveTab(selected.item.source_tab)}
                className="px-3 py-1.5 rounded-lg bg-amber-500/20 border border-amber-500/40 text-amber-200 font-bold"
              >
                Abrir Origem →
              </button>
            </div>
          </>
        ) : (
          <div className="text-gray-400">
            Selecione qualquer item acima para exibir os botões de ação contextuais do tema.
          </div>
        )}
      </div>

      {/* Forensic Timeline Scrubber */}
      <div className="glass-panel rounded-2xl p-4 space-y-3 border border-amber-500/25">
        <div className="flex justify-between items-center text-xs">
          <span className="font-bold text-white">Linha do Tempo & Scrubbing Forense</span>
          <span className="font-mono text-amber-300">
            {frames.length ? `${frameIdx + 1} / ${frames.length}` : '0 / 0'}
          </span>
        </div>
        <input
          type="range"
          min={0}
          max={Math.max(0, frames.length - 1)}
          value={frameIdx}
          onChange={(e) => setFrameIdx(Number(e.target.value))}
          className="w-full accent-amber-500"
        />
        {currentFrame && (
          <div className="p-3 rounded-xl bg-gray-950 border border-gray-800 text-xs space-y-1">
            <div className="flex flex-wrap gap-2 text-[10px] font-mono text-gray-400">
              <span className="text-amber-400 font-bold">{currentFrame.frame_id}</span>
              <span className="text-cyan-300">{currentFrame.source}</span>
              <span>{currentFrame.severity}</span>
              <span>{formatDateTimeTz(currentFrame.timestamp, locale, timezone)}</span>
            </div>
            <div className="font-bold text-white">{currentFrame.title}</div>
            <div className="text-gray-300 text-[11px]">{currentFrame.detail}</div>
          </div>
        )}
      </div>
    </div>
  );
};
