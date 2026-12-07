import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import client, { describeError } from '../api/client';
import VerifyResult from '../components/VerifyResult';

const PAGE_SIZE = 25;
const short = (h) => (h ? `${h.slice(0, 10)}…${h.slice(-6)}` : '—');
const when = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });

const DECISION = {
  allow: 'bg-emerald-100 text-emerald-700',
  step_up: 'bg-amber-100 text-amber-700',
  deny: 'bg-rose-100 text-rose-700',
};
const MODE = {
  individual: ['Individual', 'bg-indigo-100 text-indigo-700'],
  pending: ['Waiting for batch', 'bg-slate-200 text-slate-600'],
  batched: ['Merkle batch', 'bg-sky-100 text-sky-700'],
};

const Badge = ({ cls, children }) => (
  <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold whitespace-nowrap ${cls}`}>{children}</span>
);

export const Audit = () => {
  const queryClient = useQueryClient();
  const [mode, setMode] = useState('');
  const [decision, setDecision] = useState('');
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState(null); // request id whose verification is shown
  const [results, setResults] = useState({});

  const params = { mode: mode || undefined, decision: decision || undefined, limit: PAGE_SIZE, offset: page * PAGE_SIZE };
  const entries = useQuery({
    queryKey: ['audit', params],
    queryFn: () => client.get('/audit/entries', { params }).then((r) => r.data),
    placeholderData: (prev) => prev,
    refetchInterval: 20_000,
  });
  const batches = useQuery({
    queryKey: ['audit-batches'],
    queryFn: () => client.get('/audit/batches', { params: { limit: 5 } }).then((r) => r.data),
  });
  const pending = useQuery({
    queryKey: ['audit', 'pending-count'],
    queryFn: () => client.get('/audit/entries', { params: { mode: 'pending', limit: 1 } }).then((r) => r.data.total),
    refetchInterval: 20_000,
  });

  const anchor = useMutation({
    mutationFn: () => client.post('/audit/batches/flush').then((r) => r.data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['audit'] });
      queryClient.invalidateQueries({ queryKey: ['audit-batches'] });
    },
  });
  const verify = useMutation({
    mutationFn: (id) => client.get(`/audit/entries/${id}/verify`).then((r) => r.data),
    onSuccess: (data) => setResults((prev) => ({ ...prev, [data.request_id]: data })),
    onError: (err, id) => setResults((prev) => ({ ...prev, [id]: { verified: false, explanation: describeError(err) } })),
  });

  const total = entries.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Audit trail</h1>
        <p className="text-sm text-slate-500 mt-1">
          Every access and its Layer 2 entry. Routine low-risk reads of low-sensitivity records are anchored together as
          a Merkle batch; everything else is logged individually. Verify any entry against the chain.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <section className="clay-panel p-5">
          <h2 className="text-sm font-semibold">Merkle batching</h2>
          <p className="mt-2 text-3xl font-bold">{pending.data ?? '—'}</p>
          <p className="text-sm text-slate-500">reads waiting for the next batch</p>
          {anchor.isError && <p className="mt-2 text-sm text-rose-700">{describeError(anchor.error)}</p>}
          {anchor.isSuccess && (
            <p className="mt-2 text-sm text-emerald-700">
              {anchor.data ? `Anchored ${anchor.data.count} entries in one transaction.` : 'Nothing was waiting.'}
            </p>
          )}
          <button onClick={() => anchor.mutate()} disabled={anchor.isPending} className="clay-button mt-4">
            {anchor.isPending ? 'Anchoring…' : 'Anchor pending now'}
          </button>
        </section>

        <section className="clay-panel p-5 lg:col-span-2 overflow-x-auto">
          <h2 className="text-sm font-semibold">Recent batches</h2>
          {(batches.data || []).length === 0 ? (
            <p className="mt-3 text-sm text-slate-500">No batches anchored yet.</p>
          ) : (
            <table className="mt-2 w-full text-sm">
              <thead>
                <tr className="text-left text-slate-500">
                  <th className="py-1.5 pr-3 font-medium">Batch</th><th className="py-1.5 pr-3 font-medium">Entries</th>
                  <th className="py-1.5 pr-3 font-medium">Gas</th><th className="py-1.5 pr-3 font-medium">Root</th>
                  <th className="py-1.5 font-medium">Anchored</th>
                </tr>
              </thead>
              <tbody>
                {batches.data.map((b) => (
                  <tr key={b.id} className="border-t border-slate-200/70">
                    <td className="py-1.5 pr-3">#{b.chain_batch_id}</td>
                    <td className="py-1.5 pr-3">{b.count}</td>
                    <td className="py-1.5 pr-3">{b.gas_used.toLocaleString()} <span className="text-slate-400">({Math.round(b.gas_used / b.count).toLocaleString()}/read)</span></td>
                    <td className="py-1.5 pr-3 font-mono text-xs">{short(b.merkle_root)}</td>
                    <td className="py-1.5 whitespace-nowrap text-slate-600">{when(b.anchored_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </div>

      <div className="clay-panel p-5 space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <select value={mode} onChange={(e) => { setMode(e.target.value); setPage(0); }} className="clay-input !w-full sm:!w-52">
            <option value="">Any Layer 2 mode</option>
            <option value="individual">Individual</option>
            <option value="pending">Waiting for batch</option>
            <option value="batched">Merkle batch</option>
          </select>
          <select value={decision} onChange={(e) => { setDecision(e.target.value); setPage(0); }} className="clay-input !w-full sm:!w-44">
            <option value="">Any decision</option>
            <option value="allow">Allow</option>
            <option value="step_up">Step-up</option>
            <option value="deny">Deny</option>
          </select>
          <span className="ml-auto text-sm text-slate-500">{total} entr{total === 1 ? 'y' : 'ies'}</span>
        </div>
        {entries.isError && <p className="text-sm text-rose-700">{describeError(entries.error)}</p>}

        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500">
                <th className="px-3 py-2 font-medium">Time</th>
                <th className="px-3 py-2 font-medium">Who</th>
                <th className="px-3 py-2 font-medium">Record</th>
                <th className="px-3 py-2 font-medium">Decision</th>
                <th className="px-3 py-2 font-medium">Layer 2</th>
                <th className="px-3 py-2 font-medium text-right">Check</th>
              </tr>
            </thead>
            <tbody>
              {(entries.data?.items || []).map((e) => (
                <React.Fragment key={e.id}>
                  <tr className="border-t border-slate-200/70 align-top">
                    <td className="px-3 py-3 whitespace-nowrap text-slate-600">{when(e.created_at)}</td>
                    <td className="px-3 py-3">
                      <div className="font-medium">{e.user_name}</div>
                      <div className="text-slate-500">{e.user_role.replace('_', ' ')}</div>
                    </td>
                    <td className="px-3 py-3">
                      <div>{e.record_label}</div>
                      <div className="text-slate-500">{e.action}</div>
                    </td>
                    <td className="px-3 py-3">
                      <Badge cls={DECISION[e.decision]}>{e.decision.replace('_', '-')}</Badge>
                      {e.risk_score != null && <div className="mt-1 text-xs text-slate-500">risk {Math.round(e.risk_score * 100)}%</div>}
                      {e.l1_reason && e.l1_reason !== 'allowed' && <div className="text-xs text-slate-500">{e.l1_reason.replace(/_/g, ' ')}</div>}
                    </td>
                    <td className="px-3 py-3">
                      <Badge cls={MODE[e.l2_mode]?.[1]}>{MODE[e.l2_mode]?.[0] || e.l2_mode}</Badge>
                      <div className="mt-1 font-mono text-xs text-slate-500">{short(e.l2_tx_hash)}</div>
                    </td>
                    <td className="px-3 py-3 text-right">
                      <button
                        onClick={() => { setOpen(open === e.id ? null : e.id); if (!results[e.id]) verify.mutate(e.id); }}
                        className="clay-chip !text-xs"
                      >
                        {open === e.id ? 'Hide' : 'Verify'}
                      </button>
                    </td>
                  </tr>
                  {open === e.id && (
                    <tr>
                      <td colSpan={6} className="px-3 pb-4">
                        {results[e.id] ? <VerifyResult result={results[e.id]} /> : <p className="text-sm text-slate-500">Checking the chain…</p>}
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              ))}
              {entries.data && entries.data.items.length === 0 && (
                <tr><td colSpan={6} className="px-3 py-8 text-center text-slate-500">No entries yet.</td></tr>
              )}
            </tbody>
          </table>
        </div>

        {pages > 1 && (
          <div className="flex items-center justify-end gap-3 text-sm text-slate-500">
            <button disabled={page === 0} onClick={() => setPage((p) => p - 1)} className="clay-chip">Previous</button>
            <span>Page {page + 1} of {pages}</span>
            <button disabled={page + 1 >= pages} onClick={() => setPage((p) => p + 1)} className="clay-chip">Next</button>
          </div>
        )}
      </div>
    </div>
  );
};

export default Audit;
