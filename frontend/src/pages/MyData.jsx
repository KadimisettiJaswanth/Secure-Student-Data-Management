import React, { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import client, { describeError } from '../api/client';
import VerifyResult from '../components/VerifyResult';
import { ROLE_LABELS } from '../utils/constants';

const PAGE_SIZE = 15;
const TYPES = ['marks', 'attendance', 'personal'];
const DURATIONS = [[24, '1 day'], [72, '3 days'], [168, '7 days'], [720, '30 days']];
const when = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const hours = (h) => (h % 24 === 0 ? `${h / 24} day${h === 24 ? '' : 's'}` : `${h} hours`);

const DECISION = {
  allow: ['Opened', 'bg-emerald-100 text-emerald-700', 'bg-emerald-500'],
  step_up: ['Extra check asked', 'bg-amber-100 text-amber-700', 'bg-amber-400'],
  deny: ['Blocked', 'bg-rose-100 text-rose-700', 'bg-rose-500'],
};
const ACTIONS = { read: 'opened', write: 'uploaded', delete: 'erased' };
const OTHER_ACTIONS = {
  write: ['Uploaded', 'bg-sky-100 text-sky-700', 'bg-sky-500'],
  delete: ['Erased', 'bg-slate-200 text-slate-700', 'bg-slate-500'],
};

// ------------------------------------------------------------------
// Requests from staff, with their purpose
// ------------------------------------------------------------------

const IncomingRequests = () => {
  const queryClient = useQueryClient();
  const requests = useQuery({
    queryKey: ['share-requests', 'pending'],
    queryFn: () => client.get('/share-requests', { params: { status: 'pending' } }).then((r) => r.data),
    refetchInterval: 30_000,
  });
  const decide = useMutation({
    mutationFn: ({ id, action }) => client.post(`/share-requests/${id}/${action}`).then((r) => r.data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['share-requests'] });
      queryClient.invalidateQueries({ queryKey: ['grants'] });
    },
  });

  const items = requests.data || [];
  if (!items.length && !decide.isError) return null;
  return (
    <section className="clay-panel p-5 border-2 border-indigo-200/70">
      <h2 className="text-sm font-semibold">Requests for your records</h2>
      <p className="text-sm text-slate-500 mt-0.5">Approving gives read access for the stated time only. You can revoke it any time.</p>
      {decide.isError && <p className="mt-2 text-sm text-rose-700">{describeError(decide.error)}</p>}
      <ul className="mt-3 space-y-3">
        {items.map((r) => (
          <li key={r.id} className="rounded-2xl bg-white/70 px-4 py-3 flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="text-sm">
                <span className="font-semibold">{r.requester.name}</span>
                <span className="text-slate-500"> · {ROLE_LABELS[r.requester.role]}{r.requester.department && `, ${r.requester.department}`}</span>
              </p>
              <p className="text-sm text-slate-700 mt-0.5">
                wants to read your <span className="font-medium">{r.record_type}</span> for {hours(r.duration_hours)}
              </p>
              <p className="mt-1.5 text-sm italic text-slate-600">“{r.purpose}”</p>
              <p className="mt-1 text-xs text-slate-400">{when(r.created_at)}</p>
            </div>
            <div className="flex gap-2">
              <button onClick={() => decide.mutate({ id: r.id, action: 'decline' })} disabled={decide.isPending} className="clay-chip !text-xs">
                Decline
              </button>
              <button onClick={() => decide.mutate({ id: r.id, action: 'approve' })} disabled={decide.isPending} className="clay-button !w-auto px-4 !py-2 !text-xs">
                Approve
              </button>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
};

// ------------------------------------------------------------------
// Who has access (grants on Layer 1) + share with someone
// ------------------------------------------------------------------

const StaffPicker = ({ value, onChange }) => {
  const [q, setQ] = useState('');
  const [debounced, setDebounced] = useState('');
  useEffect(() => {
    const t = setTimeout(() => setDebounced(q.trim()), 250);
    return () => clearTimeout(t);
  }, [q]);
  const results = useQuery({
    queryKey: ['directory', debounced],
    queryFn: () => client.get('/directory/staff', { params: { q: debounced } }).then((r) => r.data),
    enabled: debounced.length >= 2,
  });

  if (value) {
    return (
      <div className="clay-input flex items-center justify-between">
        <span>{value.name} <span className="text-slate-500">· {ROLE_LABELS[value.role]}{value.department && `, ${value.department}`}</span></span>
        <button type="button" onClick={() => onChange(null)} className="text-xs text-indigo-600 hover:underline">Change</button>
      </div>
    );
  }
  return (
    <div className="relative">
      <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search staff by name or department" className="clay-input" />
      {debounced.length >= 2 && results.data && (
        <ul className="absolute z-10 mt-2 w-full rounded-2xl bg-white shadow-lg ring-1 ring-slate-200 overflow-hidden">
          {results.data.length === 0 && <li className="px-4 py-2.5 text-sm text-slate-500">No staff found.</li>}
          {results.data.map((u) => (
            <li key={u.id}>
              <button type="button" onClick={() => onChange(u)} className="w-full text-left px-4 py-2.5 text-sm hover:bg-indigo-50">
                {u.name} <span className="text-slate-500">· {ROLE_LABELS[u.role]}{u.department && `, ${u.department}`}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
};

const ShareForm = ({ studentId, onDone }) => {
  const queryClient = useQueryClient();
  const [person, setPerson] = useState(null);
  const [type, setType] = useState('marks');
  const [duration, setDuration] = useState(168);
  const share = useMutation({
    mutationFn: () => client.post('/grants', {
      user_id: person.id, student_id: studentId, record_type: type, expires_in_hours: duration,
    }).then((r) => r.data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['grants'] });
      onDone();
    },
  });

  return (
    <form onSubmit={(e) => { e.preventDefault(); share.mutate(); }} className="mt-4 rounded-2xl bg-white/60 p-4 space-y-3">
      <StaffPicker value={person} onChange={setPerson} />
      <div className="grid gap-3 sm:grid-cols-2">
        <select value={type} onChange={(e) => setType(e.target.value)} className="clay-input">
          {TYPES.map((t) => <option key={t} value={t}>{t[0].toUpperCase() + t.slice(1)}</option>)}
        </select>
        <select value={duration} onChange={(e) => setDuration(Number(e.target.value))} className="clay-input">
          {DURATIONS.map(([h, label]) => <option key={h} value={h}>For {label}</option>)}
        </select>
      </div>
      {share.isError && <p className="text-sm text-rose-700">{describeError(share.error)}</p>}
      <div className="flex gap-3">
        <button type="button" onClick={onDone} className="clay-chip flex-1">Cancel</button>
        <button type="submit" disabled={!person || share.isPending} className="clay-button flex-1">
          {share.isPending ? 'Writing to Layer 1…' : 'Share read access'}
        </button>
      </div>
    </form>
  );
};

const Sharing = ({ studentId }) => {
  const queryClient = useQueryClient();
  const [adding, setAdding] = useState(false);
  const grants = useQuery({ queryKey: ['grants'], queryFn: () => client.get('/grants').then((r) => r.data) });
  const revoke = useMutation({
    mutationFn: (id) => client.delete(`/grants/${id}`).then((r) => r.data),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['grants'] }),
  });
  const active = (grants.data || []).filter((g) => g.active);

  return (
    <section className="clay-panel p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">Who you have shared with</h2>
          <p className="text-sm text-slate-500 mt-0.5">Extra access beyond what staff roles allow. Stored on Layer 1.</p>
        </div>
        {!adding && <button onClick={() => setAdding(true)} className="clay-chip !text-xs">Share with someone</button>}
      </div>
      {adding && <ShareForm studentId={studentId} onDone={() => setAdding(false)} />}
      {grants.isError && <p className="mt-3 text-sm text-rose-700">{describeError(grants.error)}</p>}
      {revoke.isError && <p className="mt-3 text-sm text-rose-700">{describeError(revoke.error)}</p>}
      {grants.data && active.length === 0 && <p className="mt-4 text-sm text-slate-500">You haven't shared any records.</p>}
      <ul className="mt-3 divide-y divide-slate-200/70">
        {active.map((g) => (
          <li key={g.grant_id} className="py-3 flex flex-wrap items-center justify-between gap-3 text-sm">
            <div>
              <span className="font-medium">{g.grantee?.name || 'Unknown user'}</span>
              <span className="text-slate-500"> · {ROLE_LABELS[g.grantee?.role] || ''} can read your {g.record_type}</span>
              <div className="text-xs text-slate-500">{g.expires_at ? `until ${when(g.expires_at)}` : 'no expiry'} · grant #{g.grant_id}</div>
            </div>
            <button onClick={() => revoke.mutate(g.grant_id)} disabled={revoke.isPending} className="clay-chip !text-xs !text-rose-700">
              Revoke now
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
};

// ------------------------------------------------------------------
// Who accessed my data (timeline, each entry verifiable on Layer 2)
// ------------------------------------------------------------------

const AccessTimeline = () => {
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState(null);
  const [results, setResults] = useState({});
  const log = useQuery({
    queryKey: ['my-access-log', page],
    queryFn: () => client.get('/me/access-log', { params: { limit: PAGE_SIZE, offset: page * PAGE_SIZE } }).then((r) => r.data),
    placeholderData: (prev) => prev,
    refetchInterval: 30_000,
  });
  const verify = useMutation({
    mutationFn: (id) => client.get(`/audit/entries/${id}/verify`).then((r) => r.data),
    onSuccess: (data) => setResults((prev) => ({ ...prev, [data.request_id]: data })),
    onError: (err, id) => setResults((prev) => ({ ...prev, [id]: { verified: false, explanation: describeError(err) } })),
  });
  const total = log.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <section className="clay-panel p-5">
      <h2 className="text-sm font-semibold">Who accessed your data</h2>
      <p className="text-sm text-slate-500 mt-0.5">
        Every request for your records, including blocked ones. Each entry is on the Layer 2 audit chain; press Verify to check it hasn't been changed.
      </p>
      {log.isError && <p className="mt-3 text-sm text-rose-700">{describeError(log.error)}</p>}
      {log.data && total === 0 && <p className="mt-4 text-sm text-slate-500">Nobody has requested your records yet.</p>}

      <ol className="mt-4 relative border-l-2 border-slate-200 ml-2 space-y-4">
        {(log.data?.items || []).map((e) => {
          const [label, badge, dot] = OTHER_ACTIONS[e.action] || DECISION[e.decision] || DECISION.allow;
          return (
            <li key={e.id} className="pl-5 relative">
              <span className={`absolute -left-[7px] top-1.5 h-3 w-3 rounded-full ring-4 ring-[var(--clay-surface)] ${dot}`} />
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0 text-sm">
                  <p>
                    <span className="font-semibold">{e.is_me ? 'You' : e.user_name}</span>
                    {!e.is_me && <span className="text-slate-500"> · {ROLE_LABELS[e.user_role] || e.user_role}</span>}
                    <span className="text-slate-700"> {e.action === 'read' && e.decision !== 'allow' ? 'tried to open' : ACTIONS[e.action] || e.action} your {e.record_label}</span>
                  </p>
                  <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                    <span className={`rounded-full px-2 py-0.5 font-semibold ${badge}`}>{label}</span>
                    <span>{when(e.created_at)}</span>
                    {e.l2_mode === 'batched' && <span>· in a Merkle batch</span>}
                    {e.l2_mode === 'pending' && <span>· waiting for the next batch</span>}
                  </div>
                  {e.purpose && <p className="mt-1 text-xs text-slate-600">Purpose: {e.purpose}</p>}
                  {e.note && <p className="mt-0.5 text-xs text-slate-500">{e.decision === 'deny' ? 'Blocked because ' : ''}{e.note}</p>}
                </div>
                <button
                  onClick={() => { setOpen(open === e.id ? null : e.id); if (!results[e.id]) verify.mutate(e.id); }}
                  className="clay-chip !text-xs"
                >
                  {open === e.id ? 'Hide' : 'Verify'}
                </button>
              </div>
              {open === e.id && (
                <div className="mt-2">
                  {results[e.id] ? <VerifyResult result={results[e.id]} /> : <p className="text-sm text-slate-500">Checking the chain…</p>}
                </div>
              )}
            </li>
          );
        })}
      </ol>

      {pages > 1 && (
        <div className="mt-4 flex items-center justify-end gap-3 text-sm text-slate-500">
          <button disabled={page === 0} onClick={() => setPage((p) => p - 1)} className="clay-chip">Newer</button>
          <span>Page {page + 1} of {pages}</span>
          <button disabled={page + 1 >= pages} onClick={() => setPage((p) => p + 1)} className="clay-chip">Older</button>
        </div>
      )}
    </section>
  );
};

export const MyData = () => {
  const me = useQuery({
    queryKey: ['students', 'me'],
    queryFn: () => client.get('/students', { params: { limit: 1 } }).then((r) => r.data.items[0] || null),
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">My data</h1>
        <p className="text-sm text-slate-500 mt-1">See who opened your records and why, and decide who else may read them.</p>
      </div>
      <IncomingRequests />
      <div className="grid gap-6 lg:grid-cols-5">
        <div className="lg:col-span-3"><AccessTimeline /></div>
        <div className="lg:col-span-2">{me.data && <Sharing studentId={me.data.id} />}</div>
      </div>
    </div>
  );
};

export default MyData;
