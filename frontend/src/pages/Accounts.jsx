import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import client, { describeError as apiError } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { ROLES, ROLE_LABELS } from '../utils/constants';

const PAGE_SIZE = 20;
const DEPARTMENTS = ['CSE', 'ECE', 'MECH', 'Administration', 'Examinations'];

// Readable temporary password, e.g. "Kite-4821-Moss"
const tempPassword = () => {
  const words = ['Kite', 'Moss', 'Reef', 'Pine', 'Lark', 'Opal', 'Fern', 'Dune', 'Wren', 'Iris'];
  const pick = () => words[crypto.getRandomValues(new Uint32Array(1))[0] % words.length];
  const num = String(crypto.getRandomValues(new Uint32Array(1))[0] % 10000).padStart(4, '0');
  return `${pick()}-${num}-${pick()}`;
};

const emptyForm = () => ({
  name: '',
  email: '',
  role: ROLES.STUDENT,
  department: 'CSE',
  password: tempPassword(),
  roll_no: '',
  year: 1,
  advisor_id: '',
});

const Field = ({ label, children, hint }) => (
  <label className="block">
    <span className="block text-sm font-medium text-slate-600 mb-1.5 ml-1">{label}</span>
    {children}
    {hint && <span className="block text-xs text-slate-400 mt-1 ml-1">{hint}</span>}
  </label>
);

const CreateAccountForm = ({ onDone }) => {
  const [form, setForm] = useState(emptyForm);
  const [error, setError] = useState('');
  const queryClient = useQueryClient();
  const isStudent = form.role === ROLES.STUDENT;
  const set = (key) => (e) => setForm((f) => ({ ...f, [key]: e.target.value }));

  const advisors = useQuery({
    queryKey: ['users', { role: 'advisor' }],
    queryFn: () => client.get('/users', { params: { role: 'advisor', limit: 200 } }).then((r) => r.data.items),
    enabled: isStudent,
  });

  const create = useMutation({
    mutationFn: () => {
      const base = { name: form.name, email: form.email, department: form.department, password: form.password };
      return isStudent
        ? client.post('/students', {
            ...base,
            roll_no: form.roll_no,
            year: Number(form.year),
            advisor_id: form.advisor_id || null,
          })
        : client.post('/users', { ...base, role: form.role });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] });
      onDone({ email: form.email, password: form.password });
    },
    onError: (err) => setError(apiError(err)),
  });

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        setError('');
        create.mutate();
      }}
      className="clay-panel p-6 space-y-5"
    >
      <h2 className="text-lg font-semibold">New account</h2>
      {error && <p className="rounded-xl bg-rose-50 px-4 py-2.5 text-sm text-rose-700">{error}</p>}

      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Full name">
          <input required value={form.name} onChange={set('name')} className="clay-input" />
        </Field>
        <Field label="Email">
          <input required type="email" value={form.email} onChange={set('email')} placeholder="name@college.edu" className="clay-input" />
        </Field>
        <Field label="Role">
          <select value={form.role} onChange={set('role')} className="clay-input">
            {Object.values(ROLES).map((r) => (
              <option key={r} value={r}>{ROLE_LABELS[r]}</option>
            ))}
          </select>
        </Field>
        <Field label="Department">
          <input required list="departments" value={form.department} onChange={set('department')} className="clay-input" />
          <datalist id="departments">
            {DEPARTMENTS.map((d) => <option key={d} value={d} />)}
          </datalist>
        </Field>

        {isStudent && (
          <>
            <Field label="Roll number">
              <input required value={form.roll_no} onChange={set('roll_no')} placeholder="23CSE051" className="clay-input" />
            </Field>
            <Field label="Year">
              <select value={form.year} onChange={set('year')} className="clay-input">
                {[1, 2, 3, 4].map((y) => <option key={y} value={y}>Year {y}</option>)}
              </select>
            </Field>
            <Field label="Advisor">
              <select value={form.advisor_id} onChange={set('advisor_id')} className="clay-input">
                <option value="">No advisor</option>
                {(advisors.data || []).map((a) => (
                  <option key={a.id} value={a.id}>{a.name} ({a.department})</option>
                ))}
              </select>
            </Field>
          </>
        )}

        <Field label="Temporary password" hint="Share it with the person; they set up 2-step sign-in at first login.">
          <div className="flex gap-2">
            <input required minLength={8} value={form.password} onChange={set('password')} className="clay-input font-mono" />
            <button type="button" onClick={() => setForm((f) => ({ ...f, password: tempPassword() }))} className="clay-chip shrink-0">
              New
            </button>
          </div>
        </Field>
      </div>

      <div className="flex flex-wrap gap-3 justify-end">
        <button type="button" onClick={() => onDone(null)} className="clay-chip">Cancel</button>
        <button type="submit" disabled={create.isPending} className="clay-button !w-auto px-6">
          {create.isPending ? 'Creating…' : 'Create account'}
        </button>
      </div>
    </form>
  );
};

const StatusBadge = ({ user }) => {
  const locked = user.locked_until && new Date(user.locked_until) > new Date();
  const [label, cls] =
    user.status !== 'active'
      ? ['Disabled', 'bg-slate-200 text-slate-600']
      : locked
      ? ['Locked', 'bg-amber-100 text-amber-700']
      : ['Active', 'bg-emerald-100 text-emerald-700'];
  return <span className={`rounded-full px-2.5 py-1 text-xs font-semibold ${cls}`}>{label}</span>;
};

export const Accounts = () => {
  const { user: me } = useAuth();
  const queryClient = useQueryClient();
  const [search, setSearch] = useState('');
  const [role, setRole] = useState('');
  const [page, setPage] = useState(0);
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState(null);
  const [actionError, setActionError] = useState('');

  const params = { q: search || undefined, role: role || undefined, limit: PAGE_SIZE, offset: page * PAGE_SIZE };
  const users = useQuery({
    queryKey: ['users', params],
    queryFn: () => client.get('/users', { params }).then((r) => r.data),
    placeholderData: (prev) => prev,
  });

  const action = useMutation({
    mutationFn: ({ kind, id }) =>
      kind === 'reset-mfa'
        ? client.post(`/users/${id}/reset-mfa`)
        : client.patch(`/users/${id}`, { status: kind === 'disable' ? 'disabled' : 'active' }),
    onSuccess: () => {
      setActionError('');
      queryClient.invalidateQueries({ queryKey: ['users'] });
    },
    onError: (err) => setActionError(apiError(err)),
  });

  const total = users.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Accounts</h1>
          <p className="text-sm text-slate-500 mt-1">Create accounts for staff and students and manage access.</p>
        </div>
        {!creating && (
          <button onClick={() => { setCreating(true); setCreated(null); }} className="clay-button !w-auto px-5">
            + New account
          </button>
        )}
      </div>

      {created && (
        <div className="clay-panel p-5 border-l-4 border-emerald-400">
          <p className="font-semibold text-emerald-700">Account created</p>
          <p className="mt-1 text-sm text-slate-600">
            Give these details to the person. On first sign-in they'll scan a QR code to set up 2-step sign-in.
          </p>
          <p className="mt-3 text-sm">
            Email: <code className="font-mono">{created.email}</code>
            <br />
            Temporary password: <code className="font-mono">{created.password}</code>
          </p>
        </div>
      )}

      {creating && (
        <CreateAccountForm
          onDone={(result) => {
            setCreating(false);
            setCreated(result);
          }}
        />
      )}

      <div className="clay-panel p-5 space-y-4">
        <div className="flex flex-wrap gap-3">
          <input
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(0); }}
            placeholder="Search name or email"
            className="clay-input !w-full sm:!w-72"
          />
          <select value={role} onChange={(e) => { setRole(e.target.value); setPage(0); }} className="clay-input !w-full sm:!w-48">
            <option value="">All roles</option>
            {Object.values(ROLES).map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}
          </select>
        </div>

        {actionError && <p className="rounded-xl bg-rose-50 px-4 py-2.5 text-sm text-rose-700">{actionError}</p>}
        {users.isError && <p className="text-sm text-rose-700">{apiError(users.error)}</p>}

        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500">
                <th className="px-3 py-2 font-medium">Name</th>
                <th className="px-3 py-2 font-medium">Role</th>
                <th className="px-3 py-2 font-medium">Department</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">2-step</th>
                <th className="px-3 py-2 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {(users.data?.items || []).map((u) => (
                <tr key={u.id} className="border-t border-slate-200/70">
                  <td className="px-3 py-3">
                    <div className="font-medium">{u.name}</div>
                    <div className="text-slate-500">{u.email}</div>
                  </td>
                  <td className="px-3 py-3">{ROLE_LABELS[u.role]}</td>
                  <td className="px-3 py-3">{u.department}</td>
                  <td className="px-3 py-3"><StatusBadge user={u} /></td>
                  <td className="px-3 py-3 text-slate-600">{u.mfa_enabled ? 'On' : 'Not set up'}</td>
                  <td className="px-3 py-3">
                    {u.id !== me?.id && (
                      <div className="flex justify-end gap-2">
                        <button
                          disabled={action.isPending}
                          onClick={() => action.mutate({ kind: 'reset-mfa', id: u.id })}
                          className="clay-chip !text-xs whitespace-nowrap"
                          title="For a lost phone. Also unlocks the account."
                        >
                          Reset 2-step
                        </button>
                        <button
                          disabled={action.isPending}
                          onClick={() => action.mutate({ kind: u.status === 'active' ? 'disable' : 'enable', id: u.id })}
                          className={`clay-chip !text-xs ${u.status === 'active' ? '!text-rose-600' : '!text-emerald-700'}`}
                        >
                          {u.status === 'active' ? 'Disable' : 'Enable'}
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
              {users.data && users.data.items.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-3 py-8 text-center text-slate-500">No accounts match.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="flex items-center justify-between text-sm text-slate-500">
          <span>{total} account{total === 1 ? '' : 's'}</span>
          <div className="flex items-center gap-3">
            <button disabled={page === 0} onClick={() => setPage((p) => p - 1)} className="clay-chip">Previous</button>
            <span>Page {page + 1} of {pages}</span>
            <button disabled={page + 1 >= pages} onClick={() => setPage((p) => p + 1)} className="clay-chip">Next</button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Accounts;
