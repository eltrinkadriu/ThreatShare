import { useNavigate } from 'react-router';
import { useAuth } from '../auth/AuthProvider';
import { CreateOrganizationForm } from '../components/CreateOrganizationForm';
import { PendingInvitations } from '../components/PendingInvitations';
import { Card } from '../components/ui';

/** First-login onboarding: accept an invitation or create an organization. */
export function OnboardingPage() {
  const { refreshMe, setActiveOrgId } = useAuth();
  const navigate = useNavigate();

  return (
    <div className="mx-auto max-w-xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Set up your organization</h1>
        <p className="mt-1 text-sm text-muted">
          Every report in ThreatShare belongs to an organization. Accept an invitation from a colleague, or create a new
          organization and invite your team.
        </p>
      </div>
      <PendingInvitations />
      <Card title="Create an organization">
        <CreateOrganizationForm
          onCreated={async (org) => {
            await refreshMe();
            setActiveOrgId(org.id);
            navigate('/organization');
          }}
        />
      </Card>
    </div>
  );
}
