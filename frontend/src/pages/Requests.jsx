import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import client, { describeError } from '../api/client';

const TYPES = ['marks', 'attendance', 'personal'];
const DURATIONS = [[24, '1 day'], [72, '3 days'], [168, '7 days'], [720, '30 days']];
const when = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const hours = (h) => (h % 24 === 0 ? `${h / 24} day${h === 24 ? '' : 's'}` : `${h} hours`);

const STATUS = {
  pending: ['Waiting for the student', 'bg-slate-200 text-slate-600'],
  approved: ['Approved', 'bg-emerald-100 text-emerald-700'],
  declined: ['Declined', 'bg-rose-100 text-rose-700'],
  cancelled: ['Withdrawn', 'bg-slate-100 text-slate-500'],
};

const RequestForm = () => {
  const queryClient = useQueryClient();
  const [form, setForm] = useState({ roll_no: '', record_type: 'marks', purpose: '', duration_hours: 168 });
  const set = (key) => (e) => setForm((f) => ({ ...f, [key]: key === 'duration_hours' ? Number(e.target.value) : e.target.value }));
  const send = useMutation({
    mutationFn: () => client.post('/share-requests', form).then((r) => r.data),
    onSuccess: () => {
      setForm((f) => ({ ...f, roll_no: '', purpose: '' }));
      queryClient.invalidateQueries({ queryKey: ['share-requests'] });
    },
  });
  const purposeOk = form.purpose.trim().length >= 10;

  return (
    <form onSubmit={(e) => { e.preventDefault(); send.mutate(); }} className="clay-panel p-5 space-y-3">
      <div>
        <h2 className="text-sm font-semibold">Ask a student for access</h2>
        <p className="text-sm text-slate-500 mt-0.5">
          For records your role doesn't cover. The student sees your purpose and decides; every read is logged.
        </p>
      </div>
      <label className="block">
        <span className="text-xs font-medium text-slate-600">Student roll number</span>
        <input required value={form.roll_no} onChange={set('roll_no')} placeholder="e.g. 23CSE001" className="clay-input mt-1" />
      </label>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="block">
          <span className="text-xs font-medium text-slate-600">Records</span>
          <select value={form.record_type} onChange={set('record_type')} className="clay-input mt-1">
            {TYPES.map((t) => <option key={t} value={t}>{t[0].toUpperCase() + t.slice(1)}</option>)}
          </select>
        </label>
        <label className="block">
          <span className="text-xs font-medium text-slate-600">For how long</span>
          <select value={form.duration_hours} onChange={set('duration_hours')} className="clay-input mt-1">
            {DURATIONS.map(([h, label]) => <option key={h} value={h}>{label}</option>)}
          </select>
        </label>
      </div>
      <label className="block">
        <span className="text-xs font-medium text-slate-600">Purpose (the student sees this)</span>
        <textarea
          required rows={3} maxLength={500} value={form.purpose} onChange={set('purpose')}
          placeholder="e.g. Checking eligibility for the placement drive on 12 Nov"
          className="clay-input mt-1 resize-none"
        />
        <span className="text-xs text-slate-400">{purposeOk ? `${form.purpose.length}/500` : 'At least 10 characters'}</span>
      </label>
      {send.isError && <p className="text-sm text-rose-700">{describeError(send.error)}</p>}
      {send.isSuccess && <p className="text-sm text-emerald-700">Request sent to {send.data.student.name}.</p>}
      <button type="submit" disabled={!purposeOk || !form.roll_no.trim() || send.isPending} className="clay-button">
        {send.isPending ? 'Sending…' : 'Send request'}
      </button>
    </form>
  );
};

const MyRequests = () => {
  const queryClient = useQueryClient();
  const requests = useQuery({
    queryKey: ['share-requests', 'mine'],
    queryFn: () => client.get('/share-requests').then((r) => r.data),
    refetchInterval: 30_000,
  });
  const cancel = useMutation({
    mutationFn: (id) => client.post(`/share-requests/${id}/cancel`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['share-requests'] }),
  });
  const items = requests.data || [];

  return (
    <section className="clay-panel p-5">
      <h2 className="text-sm font-semibold">Your requests</h2>
      {requests.isError && <p className="mt-3 text-sm text-rose-700">{describeError(requests.error)}</p>}
      {requests.data && items.length === 0 && <p className="mt-3 text-sm text-slate-500">No requests yet.</p>}
      <ul className="mt-3 space-y-3">
        {items.map((r) => {
          const [label, cls] = STATUS[r.status] || [r.status, ''];
          return (
            <li key={r.id} className="rounded-2xl bg-white/70 px-4 py-3 text-sm">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                  <p>
                    <span className="font-medium">{r.student.name}</span>
                    <span className="text-slate-500"> ({r.student.roll_no}) · {r.record_type} · {hours(r.duration_hours)}</span>
                  </p>
                  <p className="mt-1 italic text-slate-600">“{r.purpose}”</p>
                  <p className="mt-1 text-xs text-slate-400">
                    Sent {when(r.created_at)}{r.decided_at && ` · ${r.status} ${when(r.decided_at)}`}
                    {r.grant_id && ` · grant #${r.grant_id} on Layer 1`}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold whitespace-nowrap ${cls}`}>{label}</span>
                  {r.status === 'pending' && (
                    <button onClick={() => cancel.mutate(r.id)} disabled={cancel.isPending} className="clay-chip !text-xs">Withdraw</button>
                  )}
                </div>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
};

const SharedWithMe = () => {
  const grants = useQuery({ queryKey: ['grants'], queryFn: () => client.get('/grants').then((r) => r.data) });
  const active = (grants.data || []).filter((g) => g.active);
  return (
    <section className="clay-panel p-5">
      <h2 className="text-sm font-semibold">Shared with you</h2>
      <p className="text-sm text-slate-500 mt-0.5">Active grants on Layer 1. These records also appear on the <Link to="/records" className="text-indigo-600 hover:underline">Records</Link> page.</p>
      {grants.isError && <p className="mt-3 text-sm text-rose-700">{describeError(grants.error)}</p>}
      {grants.data && active.length === 0 && <p className="mt-3 text-sm text-slate-500">Nothing is shared with you right now.</p>}
      <ul className="mt-3 divide-y divide-slate-200/70">
        {active.map((g) => (
          <li key={g.grant_id} className="py-2.5 text-sm">
            <span className="font-medium">{g.student.name}</span>
            <span className="text-slate-500"> ({g.student.roll_no}) · {g.record_type}</span>
            <div className="text-xs text-slate-500">{g.expires_at ? `until ${when(g.expires_at)}` : 'no expiry'}</div>
          </li>
        ))}
      </ul>
    </section>
  );
};

export const Requests = () => (
  <div className="space-y-6">
    <div>
      <h1 className="text-2xl font-bold">Access requests</h1>
      <p className="text-sm text-slate-500 mt-1">Request records outside your role with a stated purpose. Students approve or decline.</p>
    </div>
    <div className="grid gap-6 lg:grid-cols-5">
      <div className="lg:col-span-2 space-y-6">
        <RequestForm />
        <SharedWithMe />
      </div>
      <div className="lg:col-span-3"><MyRequests /></div>
    </div>
  </div>
);

export default Requests;
