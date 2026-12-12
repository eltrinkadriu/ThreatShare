import { useState, type FormEvent } from 'react';
import { Navigate } from 'react-router';
import { useAuth } from '../auth/AuthProvider';
import { supabase } from '../lib/supabase';
import { Alert, Button, Field, Input } from '../components/ui';
import { Icon } from '../components/icons';
import { Brand } from '../components/Layout';

const FEATURES = [
  ['review', 'Four-eyes review before anything is shared'],
  ['database', 'Tamper-evident registration in BCBCTI'],
  ['lock', 'TLP-aware, group-scoped sharing'],
] as const;

// Synthetic accounts from `pnpm seed:demo`; shown only by the dev server, never in a production build.
const DEMO_PASSWORD = 'ThreatShare-demo-2026';
const DEMO_LOGINS = [
  ['demo-anna@threatshare-demo.example.test', 'Org A analyst'],
  ['demo-alice@threatshare-demo.example.test', 'Org A owner'],
  ['demo-bob@threatshare-demo.example.test', 'Org B owner'],
  ['demo-carol@threatshare-demo.example.test', 'Org C owner'],
] as const;

export function LoginPage() {
  const { session } = useAuth();
  const [mode, setMode] = useState<'signin' | 'signup'>('signin');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (session) return <Navigate to="/" replace />;

  const emailError = email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()) ? 'Enter a valid email address' : undefined;
  const passwordError = mode === 'signup' && password && password.length < 10 ? 'Use at least 10 characters' : undefined;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!supabase || emailError || passwordError) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      if (mode === 'signin') {
        const { error } = await supabase.auth.signInWithPassword({ email: email.trim(), password });
        if (error) setError(error.message === 'Invalid login credentials' ? 'Wrong email or password.' : error.message);
      } else {
        const { data, error } = await supabase.auth.signUp({
          email: email.trim(),
          password,
          options: {
            data: displayName.trim() ? { display_name: displayName.trim() } : {},
            emailRedirectTo: window.location.origin,
          },
        });
        if (error) setError(error.message);
        else if (!data.session) setNotice('Account created. Confirm your email from the link we sent, then sign in.');
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-screen lg:grid-cols-2">
      {/* Brand panel */}
      <div className="relative hidden overflow-hidden bg-[#0b0b1f] p-12 text-white lg:flex lg:flex-col">
        <div className="pointer-events-none absolute -top-40 -left-40 h-128 w-128 rounded-full bg-indigo-600/40 blur-3xl" />
        <div className="pointer-events-none absolute -right-32 -bottom-40 h-112 w-112 rounded-full bg-violet-600/30 blur-3xl" />
        <div
          className="pointer-events-none absolute inset-0 opacity-[0.07]"
          style={{
            backgroundImage: 'linear-gradient(#fff 1px, transparent 1px), linear-gradient(90deg, #fff 1px, transparent 1px)',
            backgroundSize: '40px 40px',
          }}
        />
        <div className="relative flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-white/10 ring-1 ring-white/20">
            <Icon name="shield" className="h-5 w-5" />
          </div>
          <span className="text-lg font-semibold tracking-tight">ThreatShare</span>
        </div>
        <div className="relative mt-auto max-w-md">
          <h2 className="text-4xl leading-tight font-semibold tracking-tight">
            Share threat intelligence you can <span className="text-indigo-300">prove</span>.
          </h2>
          <p className="mt-4 text-base text-white/60">
            Peer-reviewed indicators, anchored on-chain and verifiable by every partner in your trust network.
          </p>
          <ul className="mt-10 space-y-4 text-sm">
            {FEATURES.map(([icon, text]) => (
              <li key={text} className="flex items-center gap-3 text-white/80">
                <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-white/10 ring-1 ring-white/15">
                  <Icon name={icon} className="h-4 w-4" />
                </span>
                {text}
              </li>
            ))}
          </ul>
        </div>
        <div className="relative mt-auto pt-12 text-xs text-white/40">Trusted Cyber Threat Intelligence Network</div>
      </div>

      {/* Form */}
      <div className="flex items-center justify-center px-4 py-12">
        <div className="w-full max-w-sm">
          <div className="lg:hidden">
            <Brand />
          </div>
          <h1 className="mt-8 text-2xl font-semibold tracking-tight lg:mt-0">
            {mode === 'signin' ? 'Welcome back' : 'Create your account'}
          </h1>
          <p className="mt-1 mb-8 text-sm text-muted">
            {mode === 'signin' ? 'Sign in to your ThreatShare workspace.' : 'Join your organization on ThreatShare.'}
          </p>

          {!supabase && (
            <div className="mb-4">
              <Alert>Supabase is not configured. Set VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY in .env.</Alert>
            </div>
          )}

          <div className="mb-6 grid grid-cols-2 rounded-lg bg-surface-2 p-1 text-sm ring-1 ring-line">
            {(['signin', 'signup'] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => {
                  setMode(m);
                  setError(null);
                  setNotice(null);
                }}
                className={`rounded-md px-3 py-1.5 font-medium transition ${mode === m ? 'bg-surface text-fg shadow-sm' : 'text-muted hover:text-fg'}`}
              >
                {m === 'signin' ? 'Sign in' : 'Create account'}
              </button>
            ))}
          </div>

          <form onSubmit={submit} className="space-y-4" noValidate>
            {mode === 'signup' && (
              <Field label="Display name" hint="Shown to members of your organizations">
                <Input value={displayName} onChange={(e) => setDisplayName(e.target.value)} maxLength={100} autoComplete="name" />
              </Field>
            )}
            <Field label="Email" error={emailError}>
              <Input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                autoComplete="email"
                placeholder="you@company.com"
                required
              />
            </Field>
            <Field label="Password" error={passwordError}>
              <Input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete={mode === 'signin' ? 'current-password' : 'new-password'}
                placeholder="••••••••••"
                required
              />
            </Field>
            {error && <Alert>{error}</Alert>}
            {notice && <Alert tone="success">{notice}</Alert>}
            <Button
              type="submit"
              className="w-full py-2.5"
              disabled={busy || !supabase || !email || !password || !!emailError || !!passwordError}
            >
              {busy ? 'Please wait…' : mode === 'signin' ? 'Sign in' : 'Create account'}
            </Button>
          </form>

          {import.meta.env.DEV && mode === 'signin' && (
            <div className="mt-8 rounded-lg bg-surface-2 p-4 text-sm ring-1 ring-line">
              <p className="font-medium">Demo logins</p>
              <p className="mt-1 text-muted">
                Password: <code className="select-all">{DEMO_PASSWORD}</code>
              </p>
              <ul className="mt-3 space-y-1">
                {DEMO_LOGINS.map(([demoEmail, role]) => (
                  <li key={demoEmail}>
                    <button
                      type="button"
                      onClick={() => {
                        setEmail(demoEmail);
                        setPassword(DEMO_PASSWORD);
                        setError(null);
                      }}
                      className="w-full rounded-md px-2 py-1.5 text-left transition hover:bg-surface"
                    >
                      <span className="block font-medium">{role}</span>
                      <span className="block text-xs break-all text-muted">{demoEmail}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
