import React from 'react';
import { useApp } from '@/context/AppContext';

export const ToastContainer: React.FC = () => {
  const { toasts, dismissToast } = useApp();
  if (!toasts.length) return null;

  return (
    <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2 max-w-sm pointer-events-none">
      {toasts.map((toast) => {
        const cls =
          toast.kind === 'success'
            ? 'border-emerald-500/50 bg-emerald-950/90 text-emerald-100'
            : toast.kind === 'error'
              ? 'border-red-500/50 bg-red-950/90 text-red-100'
              : 'border-amber-500/50 bg-gray-950/95 text-amber-100';
        return (
          <button
            key={toast.id}
            type="button"
            onClick={() => dismissToast(toast.id)}
            className={`pointer-events-auto text-left px-3.5 py-2.5 rounded-xl border text-xs shadow-2xl transition ${cls}`}
          >
            {toast.message}
          </button>
        );
      })}
    </div>
  );
};
