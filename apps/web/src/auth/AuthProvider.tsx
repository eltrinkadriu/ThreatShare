import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import type { Session } from '@supabase/supabase-js';
import { api, type MeResponse } from '../lib/api';
import { supabase } from '../lib/supabase';

const ACTIVE_ORG_KEY = 'threatshare.activeOrg';

interface AuthState {
  loading: boolean;
  session: Session | null;
  me: MeResponse | null;
  meError: string | null;
  /** Explicit organization context for org-scoped pages; always one of the user's active memberships. */
  activeOrgId: string | null;
  setActiveOrgId: (id: string) => void;
  refreshMe: () => Promise<void>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);
  const [me, setMe] = useState<MeResponse | null>(null);
  const [meError, setMeError] = useState<string | null>(null);
  const [activeOrgId, setActiveOrg] = useState<string | null>(() => localStorage.getItem(ACTIVE_ORG_KEY));

  useEffect(() => {
    if (!supabase) {
      setLoading(false);
      return;
    }
    void supabase.auth.getSession().then(({ data }) => {
      setSession(data.session);
      if (!data.session) setLoading(false);
    });
    const { data } = supabase.auth.onAuthStateChange((_event, s) => {
      setSession(s);
      if (!s) {
        setMe(null);
        setLoading(false);
      }
    });
    return () => data.subscription.unsubscribe();
  }, []);

  const refreshMe = useCallback(async () => {
    try {
      const data = await api<MeResponse>('GET', '/api/v1/me');
      setMe(data);
      setMeError(null);
    } catch (e) {
      setMeError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  const userId = session?.user.id;
  useEffect(() => {
    if (userId) void refreshMe();
  }, [userId, refreshMe]);

  // Keep the active organization valid: it must be an active membership.
  useEffect(() => {
    if (!me) return;
    const active = me.memberships.filter((m) => m.status === 'active');
    if (!active.some((m) => m.organization.id === activeOrgId)) {
      const next = active[0]?.organization.id ?? null;
      setActiveOrg(next);
      if (next) localStorage.setItem(ACTIVE_ORG_KEY, next);
      else localStorage.removeItem(ACTIVE_ORG_KEY);
    }
  }, [me, activeOrgId]);

  const value = useMemo<AuthState>(
    () => ({
      loading,
      session,
      me,
      meError,
      activeOrgId,
      setActiveOrgId: (id) => {
        setActiveOrg(id);
        localStorage.setItem(ACTIVE_ORG_KEY, id);
      },
      refreshMe,
      signOut: async () => {
        localStorage.removeItem(ACTIVE_ORG_KEY);
        await supabase?.auth.signOut();
      },
    }),
    [loading, session, me, meError, activeOrgId, refreshMe],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
