import { BrowserRouter, Navigate, Outlet, Route, Routes, useLocation } from 'react-router';
import { AuthProvider, useAuth } from './auth/AuthProvider';
import { Layout } from './components/Layout';
import { Alert, Button } from './components/ui';
import { DashboardPage } from './pages/DashboardPage';
import { LoginPage } from './pages/LoginPage';
import { OnboardingPage } from './pages/OnboardingPage';
import { OrganizationPage } from './pages/OrganizationPage';
import { SharedThreatPage } from './pages/SharedThreatPage';
import { SharingPage } from './pages/SharingPage';
import { StatusPage } from './pages/StatusPage';
import { SubmitThreatPage } from './pages/SubmitThreatPage';
import { ThreatDetailPage } from './pages/ThreatDetailPage';
import { ThreatsPage } from './pages/ThreatsPage';
import { VerificationPage } from './pages/VerificationPage';

/** Requires a signed-in user. Route guards are UX only; the API enforces access. */
function RequireAuth() {
  const { loading, session, me, meError, refreshMe, signOut } = useAuth();
  const location = useLocation();

  if (loading) return <div className="p-8 text-sm text-muted">Loading…</div>;
  if (!session) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  // Just signed in: wait for memberships, or Home would send everyone to onboarding.
  if (!me && !meError) return <div className="p-8 text-sm text-muted">Loading…</div>;
  if (meError && !me) {
    return (
      <div className="mx-auto mt-16 max-w-md space-y-4 px-4">
        <Alert>Could not load your account: {meError}</Alert>
        <div className="flex gap-2">
          <Button onClick={() => void refreshMe()}>Retry</Button>
          <Button variant="secondary" onClick={() => void signOut()}>
            Sign out
          </Button>
        </div>
      </div>
    );
  }
  return <Outlet />;
}

/** Sends users without an active organization to onboarding. */
function Home() {
  const { me } = useAuth();
  const hasOrg = me?.memberships.some((m) => m.status === 'active');
  return <Navigate to={hasOrg ? '/dashboard' : '/onboarding'} replace />;
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route element={<RequireAuth />}>
            <Route element={<Layout />}>
              <Route index element={<Home />} />
              <Route path="/onboarding" element={<OnboardingPage />} />
              <Route path="/organization" element={<OrganizationPage />} />
              <Route path="/threats" element={<ThreatsPage />} />
              <Route path="/threats/new" element={<SubmitThreatPage />} />
              <Route path="/threats/:threatId" element={<ThreatDetailPage />} />
              <Route path="/dashboard" element={<DashboardPage />} />
              <Route path="/shared/:shareId" element={<SharedThreatPage />} />
              <Route path="/sharing" element={<SharingPage />} />
              <Route path="/verification" element={<VerificationPage />} />
              <Route path="/review" element={<ThreatsPage reviewQueue key="review" />} />
              <Route path="/status" element={<StatusPage />} />
            </Route>
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
