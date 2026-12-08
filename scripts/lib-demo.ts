/**
 * Shared helpers for scripts/e2e.ts and scripts/seed-demo.ts: Supabase test users (service role,
 * server-side only) and a tiny authenticated client for the ThreatShare API.
 */
import { createClient, type SupabaseClient } from '@supabase/supabase-js';

export function requireEnv(...keys: string[]) {
  const missing = keys.filter((k) => !process.env[k]);
  if (missing.length) {
    console.error(`Missing in .env: ${missing.join(', ')}`);
    process.exit(2);
  }
}

const authOpts = { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false };

export function adminClient(): SupabaseClient {
  return createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!, { auth: authOpts });
}

/** Create the user (email confirmed) or reset its password if it already exists. */
export async function ensureUser(admin: SupabaseClient, email: string, password: string, displayName: string): Promise<string> {
  const created = await admin.auth.admin.createUser({ email, password, email_confirm: true, user_metadata: { display_name: displayName } });
  if (!created.error) return created.data.user!.id;
  for (let page = 1; page < 20; page++) {
    const { data, error } = await admin.auth.admin.listUsers({ page, perPage: 200 });
    if (error) throw error;
    const u = data.users.find((x) => x.email?.toLowerCase() === email.toLowerCase());
    if (u) {
      const upd = await admin.auth.admin.updateUserById(u.id, { password, email_confirm: true });
      if (upd.error) throw upd.error;
      return u.id;
    }
    if (data.users.length < 200) break;
  }
  throw created.error;
}

/** Sign in with the publishable key (as the browser would) and return the access token. */
export async function signIn(email: string, password: string): Promise<string> {
  const c = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!, { auth: authOpts });
  const { data, error } = await c.auth.signInWithPassword({ email, password });
  if (error || !data.session) throw new Error(`sign-in failed for ${email}: ${error?.message}`);
  return data.session.access_token;
}

export interface ApiResult<T = any> {
  status: number;
  body: T;
}

export function apiClient(baseUrl: string, token: string) {
  return async <T = any>(method: 'GET' | 'POST' | 'PATCH' | 'DELETE', path: string, body?: unknown): Promise<ApiResult<T>> => {
    const res = await fetch(`${baseUrl}${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: unknown = text;
    try {
      parsed = text ? JSON.parse(text) : undefined;
    } catch {
      /* non-JSON body */
    }
    return { status: res.status, body: parsed as T };
  };
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
