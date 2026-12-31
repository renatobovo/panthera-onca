import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiFetch } from '@/api/client';
import { translate } from '@/i18n/translations';
import type { HealthResponse, Locale, Organization, TabId } from '@/types/api';

export interface ToastItem {
  id: number;
  message: string;
  kind: 'info' | 'success' | 'error';
}

interface AppContextValue {
  activeTab: TabId;
  setActiveTab: (tab: TabId) => void;
  locale: Locale;
  setLocale: (loc: Locale) => void;
  timezone: string;
  setTimezone: (tz: string) => void;
  activeOrgCode: string;
  setActiveOrgCode: (code: string) => void;
  organizations: Organization[];
  refreshOrganizations: () => Promise<void>;
  health: HealthResponse | null;
  t: (key: string) => string;
  toasts: ToastItem[];
  pushToast: (message: string, kind?: 'info' | 'success' | 'error') => void;
  dismissToast: (id: number) => void;
}

const AppContext = createContext<AppContextValue | null>(null);

export const AppProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [activeTab, setActiveTab] = useState<TabId>('cockpit');
  const [locale, setLocaleState] = useState<Locale>(
    () => (localStorage.getItem('panthera_lang') as Locale) || 'pt-BR'
  );
  const [timezone, setTimezoneState] = useState<string>(
    () => localStorage.getItem('panthera_tz') || 'America/Sao_Paulo'
  );
  const [activeOrgCode, setActiveOrgCodeState] = useState<string>(
    () => localStorage.getItem('panthera_org_code') || ''
  );
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const pushToast = useCallback((message: string, kind: 'info' | 'success' | 'error' = 'info') => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev.slice(-3), { id, message, kind }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 3600);
  }, []);

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const setLocale = useCallback((loc: Locale) => {
    setLocaleState(loc);
    localStorage.setItem('panthera_lang', loc);
  }, []);

  const setTimezone = useCallback((tz: string) => {
    setTimezoneState(tz);
    localStorage.setItem('panthera_tz', tz);
  }, []);

  const setActiveOrgCode = useCallback((code: string) => {
    setActiveOrgCodeState(code);
    localStorage.setItem('panthera_org_code', code);
  }, []);

  const refreshOrganizations = useCallback(async () => {
    try {
      const list = await apiFetch<Organization[]>('/organizations/');
      setOrganizations(list);
    } catch {
      // handled softly in UI
    }
  }, []);

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  useEffect(() => {
    fetch('/health')
      .then((r) => r.json())
      .then((h: HealthResponse) => setHealth(h))
      .catch(() => setHealth(null));
    void refreshOrganizations();
  }, [refreshOrganizations]);

  const t = useCallback((key: string) => translate(locale, key), [locale]);

  return (
    <AppContext.Provider
      value={{
        activeTab,
        setActiveTab,
        locale,
        setLocale,
        timezone,
        setTimezone,
        activeOrgCode,
        setActiveOrgCode,
        organizations,
        refreshOrganizations,
        health,
        t,
        toasts,
        pushToast,
        dismissToast,
      }}
    >
      {children}
    </AppContext.Provider>
  );
};

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useApp must be used inside AppProvider');
  return ctx;
}
