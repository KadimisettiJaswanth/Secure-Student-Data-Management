import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import client, { describeError } from '../api/client';

const SEVERITY = {
  critical: 'bg-rose-100 text-rose-700',
  high: 'bg-amber-100 text-amber-700',
  medium: 'bg-sky-100 text-sky-700',
};

const ALERT_KINDS = { tamper: 'Tampering', high_risk: 'High risk', policy_change: 'Policy change' };

const when = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

// Admin view of open alerts (high-risk requests, tampering) and the background integrity job
export const SecurityPanel = () => {
  const queryClient = useQueryClient();
  const alerts = useQuery({
    queryKey: ['alerts', 'open'],
    queryFn: () => client.get('/alerts', { params: { resolved: false, limit: 10 } }).then((r) => r.data),
    refetchInterval: 30_000,
  });
  const integrity = useQuery({
    queryKey: ['integrity'],
    queryFn: () => client.get('/integrity').then((r) => r.data),
  });

  const resolve = useMutation({
    mutationFn: (id) => client.post(`/alerts/${id}/resolve`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['alerts'] }),
  });
  const runCheck = useMutation({
    mutationFn: () => client.post('/integrity/run').then((r) => r.data),
    onSuccess: (data) => {
      queryClient.setQueryData(['integrity'], data);
      queryClient.invalidateQueries({ queryKey: ['alerts'] });
    },
  });

  const run = integrity.data;
  const items = alerts.data?.items || [];

  return (
    <div className="grid gap-6 lg:grid-cols-3">
      <section className="clay-panel p-5 lg:col-span-2">
        <div className="flex items-center justify-between gap-3">
          <h2 className="text-sm font-semibold">Security alerts</h2>
          <span className="text-xs text-slate-500">{alerts.data?.total ?? 0} open</span>
        </div>
        {alerts.isError && <p className="mt-3 text-sm text-rose-700">{describeError(alerts.error)}</p>}
        {items.length === 0 && !alerts.isLoading && (
          <p className="mt-4 text-sm text-slate-500">No open alerts. High-risk requests and tampered files show up here.</p>
        )}
        <ul className="mt-3 space-y-3">
          {items.map((a) => (
            <li key={a.id} className="rounded-2xl bg-white/70 px-4 py-3">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold ${SEVERITY[a.severity] || SEVERITY.medium}`}>
                    {ALERT_KINDS[a.kind] || a.kind} · {a.severity}
                  </span>
                  <p className="mt-1.5 text-sm text-slate-800">{a.message}</p>
                  {a.details?.reasons && <p className="mt-1 text-xs text-slate-500">Why: {a.details.reasons.join('; ')}</p>}
                  <p className="mt-1 text-xs text-slate-400">{when(a.created_at)}</p>
                </div>
                <button onClick={() => resolve.mutate(a.id)} disabled={resolve.isPending} className="clay-chip !text-xs">
                  Mark resolved
                </button>
              </div>
            </li>
          ))}
        </ul>
      </section>

      <section className="clay-panel p-5">
        <h2 className="text-sm font-semibold">File integrity check</h2>
        <p className="mt-1 text-xs text-slate-500">Re-hashes every stored file against its Layer 2 commitment every 10 minutes.</p>
        {run ? (
          <dl className="mt-4 space-y-1.5 text-sm">
            <div className="flex justify-between"><dt className="text-slate-500">Last run</dt><dd>{when(run.finished_at)}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-500">Files checked</dt><dd>{run.checked}</dd></div>
            <div className="flex justify-between">
              <dt className="text-slate-500">Result</dt>
              <dd className={run.status === 'ok' ? 'text-emerald-700 font-medium' : 'text-rose-700 font-medium'}>
                {run.status === 'ok' ? 'All intact' : run.status}
              </dd>
            </div>
          </dl>
        ) : (
          <p className="mt-4 text-sm text-slate-500">Not run yet since the server started.</p>
        )}
        {runCheck.isError && <p className="mt-2 text-sm text-rose-700">{describeError(runCheck.error)}</p>}
        <button onClick={() => runCheck.mutate()} disabled={runCheck.isPending} className="clay-button mt-4">
          {runCheck.isPending ? 'Checking…' : 'Run check now'}
        </button>
      </section>
    </div>
  );
};

export default SecurityPanel;
