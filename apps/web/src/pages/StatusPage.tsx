import { useCallback, useEffect, useState } from 'react';
import type { HealthDependency } from '@threatshare/shared';
import { Button, StatusBadge } from '../components/ui';

interface DepsResponse {
  status: 'ok' | 'degraded';
  dependencies: HealthDependency[];
}

export function StatusPage() {
  const [api, setApi] = useState<'checking' | 'ok' | 'down'>('checking');
  const [deps, setDeps] = useState<DepsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setError(null);
    try {
      const h = await fetch('/api/v1/health');
      setApi(h.ok ? 'ok' : 'down');
      const d = await fetch('/api/v1/health/dependencies');
      setDeps(d.ok ? ((await d.json()) as DepsResponse) : null);
    } catch (e) {
      setApi('down');
      setDeps(null);
      setError((e as Error).message);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return (
    <div>
      <h1 className="mb-6 text-2xl font-semibold tracking-tight">System status</h1>
      <section className="rounded-xl border border-line bg-surface shadow-sm">
        <div className="flex items-center justify-between border-b border-line px-4 py-3">
          <h2 className="text-sm font-medium text-fg">Services</h2>
          <Button variant="secondary" onClick={() => void refresh()}>
            Refresh
          </Button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase tracking-wide text-subtle">
              <tr>
                <th className="px-4 py-2 font-medium">Component</th>
                <th className="px-4 py-2 font-medium">Status</th>
                <th className="px-4 py-2 font-medium">Detail</th>
                <th className="px-4 py-2 text-right font-medium">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              <tr>
                <td className="px-4 py-2">ThreatShare API</td>
                <td className="px-4 py-2">
                  <StatusBadge
                    status={api === 'ok' ? 'verified' : api === 'checking' ? 'pending' : 'failed'}
                    label={api === 'ok' ? 'reachable' : api === 'checking' ? 'checking' : 'unreachable'}
                  />
                </td>
                <td className="px-4 py-2 text-muted">{error ?? '/api/v1/health'}</td>
                <td className="px-4 py-2 text-right text-subtle">—</td>
              </tr>
              {deps?.dependencies.map((d) => (
                <tr key={d.name}>
                  <td className="px-4 py-2 font-mono text-xs">{d.name}</td>
                  <td className="px-4 py-2">
                    <StatusBadge status={d.ok ? 'verified' : 'failed'} label={d.ok ? 'reachable' : 'unreachable'} />
                  </td>
                  <td className="px-4 py-2 text-muted">{d.detail}</td>
                  <td className="px-4 py-2 text-right text-subtle">{d.latencyMs} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <p className="mt-4 text-xs text-subtle">
        “Reachable” only means the service answered. It is not a registration or integrity verification result.
      </p>
    </div>
  );
}
