import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import client, { describeError } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { ROLES, ROLE_LABELS } from '../utils/constants';

const TYPES = ['marks', 'attendance', 'personal'];
const ROLE_ORDER = ['faculty', 'advisor', 'exam_cell', 'admin'];
const ACTIONS = ['read', 'write', 'share'];
const ACTION_STYLE = {
  read: 'bg-sky-100 text-sky-700',
  write: 'bg-violet-100 text-violet-700',
  share: 'bg-indigo-100 text-indigo-700',
};

const Cell = ({ policy, canEdit }) => {
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(policy.actions);
  const save = useMutation({
    mutationFn: () => client.put(`/policies/${policy.role}/${policy.record_type}`, { actions: draft }).then((r) => r.data),
    onSuccess: () => {
      setEditing(false);
      queryClient.invalidateQueries({ queryKey: ['policies'] });
      queryClient.invalidateQueries({ queryKey: ['records'] });
    },
  });

  if (editing) {
    return (
      <div className="space-y-2">
        <div className="flex flex-wrap gap-3">
          {ACTIONS.map((a) => (
            <label key={a} className="flex items-center gap-1.5 text-xs">
              <input
                type="checkbox" checked={draft.includes(a)}
                onChange={(e) => setDraft((d) => (e.target.checked ? [...d, a] : d.filter((x) => x !== a)))}
                className="accent-indigo-600"
              />
              {a}
            </label>
          ))}
        </div>
        {save.isError && <p className="text-xs text-rose-700">{describeError(save.error)}</p>}
        <div className="flex gap-2">
          <button onClick={() => { setEditing(false); setDraft(policy.actions); save.reset(); }} className="clay-chip !text-xs !py-1">Cancel</button>
          <button onClick={() => save.mutate()} disabled={save.isPending} className="clay-button !w-auto !py-1 px-3 !text-xs">
            {save.isPending ? 'Saving…' : 'Save to Layer 1'}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {policy.actions.length === 0 && <span className="text-xs text-slate-400">no access</span>}
      {policy.actions.map((a) => (
        <span key={a} className={`rounded-full px-2 py-0.5 text-xs font-semibold ${ACTION_STYLE[a]}`}>{a}</span>
      ))}
      {policy.same_department && policy.actions.length > 0 && (
        <span className="rounded-full px-2 py-0.5 text-xs font-medium bg-amber-50 text-amber-800 ring-1 ring-amber-200">own department</span>
      )}
      {canEdit && policy.editable && (
        <button onClick={() => { setDraft(policy.actions); setEditing(true); }} className="ml-1 text-xs text-indigo-600 hover:underline">
          Edit
        </button>
      )}
    </div>
  );
};

export const Policies = () => {
  const { user } = useAuth();
  const isAdmin = user?.role === ROLES.ADMIN;
  const policies = useQuery({ queryKey: ['policies'], queryFn: () => client.get('/policies').then((r) => r.data) });
  const byKey = Object.fromEntries((policies.data || []).map((p) => [`${p.role}:${p.record_type}`, p]));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Access policies</h1>
        <p className="text-sm text-slate-500 mt-1">
          What each role may do with each type of record, read live from the Layer 1 smart contract. Every request
          to open a record is checked against these rules first, then risk-scored.
        </p>
      </div>

      {policies.isError && <div className="clay-panel p-5 text-sm text-rose-700">{describeError(policies.error)}</div>}

      {policies.data && (
        <section className="clay-panel p-5 overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500">
                <th className="py-2 pr-4 font-medium">Role</th>
                {TYPES.map((t) => <th key={t} className="py-2 pr-4 font-medium capitalize">{t}</th>)}
              </tr>
            </thead>
            <tbody>
              {ROLE_ORDER.map((role) => (
                <tr key={role} className="border-t border-slate-200/70 align-top">
                  <td className="py-3 pr-4 font-medium whitespace-nowrap">
                    {ROLE_LABELS[role]}
                    {role === 'admin' && <div className="text-xs font-normal text-slate-400">locked</div>}
                  </td>
                  {TYPES.map((t) => (
                    <td key={t} className="py-3 pr-4 min-w-44">
                      {byKey[`${role}:${t}`] && <Cell policy={byKey[`${role}:${t}`]} canEdit={isAdmin} />}
                    </td>
                  ))}
                </tr>
              ))}
              <tr className="border-t border-slate-200/70 align-top">
                <td className="py-3 pr-4 font-medium">{ROLE_LABELS.student}</td>
                <td colSpan={3} className="py-3 text-slate-600">
                  Read their own records only, through a personal grant issued when each record is uploaded. Students
                  can share read access for a limited time from <span className="font-medium">My data</span>.
                </td>
              </tr>
            </tbody>
          </table>
        </section>
      )}

      <section className="grid gap-4 sm:grid-cols-3 text-sm">
        <div className="clay-panel p-4">
          <h2 className="font-semibold">Own department</h2>
          <p className="mt-1 text-slate-500">Faculty see marks only for students of their own department (an attribute rule on Layer 1).</p>
        </div>
        <div className="clay-panel p-4">
          <h2 className="font-semibold">Grants</h2>
          <p className="mt-1 text-slate-500">A student's approval adds time-limited read access for one person, on top of these rules. Revoking works at once.</p>
        </div>
        <div className="clay-panel p-4">
          <h2 className="font-semibold">Changes</h2>
          <p className="mt-1 text-slate-500">
            {isAdmin
              ? 'Editing a policy needs a fresh 2-step code, is written to Layer 1 and raises a security alert for the record.'
              : 'Only administrators can change policies; each change is written to Layer 1 and logged.'}
          </p>
        </div>
      </section>
    </div>
  );
};

export default Policies;
