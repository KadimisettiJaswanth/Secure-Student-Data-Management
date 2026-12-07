import React from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';
import { ROLES, ROLE_LABELS } from '../utils/constants';
import { useQuery } from '@tanstack/react-query';
import client from '../api/client';

const Shortcut = ({ title, text, to, label, highlight = false }) => (
  <section className={`clay-panel p-5 flex flex-wrap items-center justify-between gap-4 ${highlight ? 'border-2 border-indigo-200' : ''}`}>
    <div>
      <h2 className="text-sm font-semibold">{title}</h2>
      <p className="text-sm text-slate-500 mt-0.5">{text}</p>
    </div>
    <Link to={to} className="clay-button !w-auto px-5 text-center">{label}</Link>
  </section>
);

export const Dashboard = () => {
  const { user } = useAuth();
  const isStudent = user?.role === ROLES.STUDENT;
  const isStaff = [ROLES.FACULTY, ROLES.ADVISOR, ROLES.EXAM_CELL].includes(user?.role);
  const pending = useQuery({
    queryKey: ['share-requests', 'pending'],
    queryFn: () => client.get('/share-requests', { params: { status: 'pending' } }).then((r) => r.data),
    enabled: isStudent,
  });
  const waiting = pending.data?.length || 0;

  const details = [
    ['Name', user?.name],
    ['Email', user?.email],
    ['Role', ROLE_LABELS[user?.role] || user?.role],
    ['Department', user?.department],
  ];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Welcome, {user?.name}</h1>
        <p className="text-sm text-slate-500 mt-1">
          Every record request is checked against your permissions before any data is shown.
        </p>
      </div>

      <section className="clay-panel overflow-hidden">
        <h2 className="px-5 py-3.5 border-b border-slate-200/70 text-sm font-semibold">Your account</h2>
        <dl className="divide-y divide-slate-200/60">
          {details.map(([label, value]) => (
            <div key={label} className="px-5 py-3 grid grid-cols-3 gap-4 text-sm">
              <dt className="text-slate-500">{label}</dt>
              <dd className="col-span-2">{value || '—'}</dd>
            </div>
          ))}
        </dl>
      </section>

      {isStudent && (
        <Shortcut
          highlight={waiting > 0}
          title={waiting > 0 ? `${waiting} request${waiting === 1 ? '' : 's'} for your records` : 'Your data'}
          text={waiting > 0 ? 'Staff asked to read your records. See why, then approve or decline.' : 'See who opened your records and why, and choose who else may read them.'}
          to="/my-data" label={waiting > 0 ? 'Review requests' : 'Open my data'}
        />
      )}
      {isStaff && (
        <Shortcut title="Need records outside your role?" text="Ask the student for time-limited access, stating your purpose."
                  to="/requests" label="Request access" />
      )}
      {user?.role === ROLES.ADMIN && (
        <>
          <Shortcut title="Security centre" text="Decisions, risk scores and alerts from the access pipeline." to="/security" label="Open security centre" />
          <Shortcut title="Manage accounts" text="Create accounts for staff and students, disable access or reset 2-step sign-in."
                    to="/accounts" label="Open accounts" />
        </>
      )}

      <p className="text-sm text-slate-500">
        Check whether all services are running on the{' '}
        <Link to="/status" className="text-indigo-600 hover:underline">
          system status
        </Link>{' '}
        page.
      </p>
    </div>
  );
};

export default Dashboard;
