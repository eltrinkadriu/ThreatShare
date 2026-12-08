import { Navigate, useNavigate } from 'react-router';
import { useAuth } from '../auth/AuthProvider';
import { submitNewThreat, ThreatForm } from '../components/ThreatForm';
import { Card } from '../components/ui';

export function SubmitThreatPage() {
  const { activeOrgId } = useAuth();
  const navigate = useNavigate();
  if (!activeOrgId) return <Navigate to="/onboarding" replace />;

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Submit threat</h1>
        <p className="mt-1 text-sm text-muted">
          The report is stored as version 1 with its STIX 2.1 bundle and waits for review by another member.
        </p>
      </div>
      <Card>
        <ThreatForm
          orgId={activeOrgId}
          submitLabel="Submit for review"
          onSubmit={async (payload) => {
            const { threat } = await submitNewThreat(activeOrgId, payload);
            navigate(`/threats/${threat.id}`);
          }}
        />
      </Card>
    </div>
  );
}
