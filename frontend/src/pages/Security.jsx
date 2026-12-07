import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import client, { describeError } from '../api/client';
import SecurityPanel from '../components/SecurityPanel';
import { ROLE_LABELS } from '../utils/constants';

// Decisions are states, so they use the status palette (good / warning / critical), always with a
// legend, tooltips and a table view; never colour alone.
const SERIES = [
  { key: 'allow', label: 'Allowed', color: '#0ca30c' },
  { key: 'step_up', label: 'Step-up', color: '#fab219' },
  { key: 'deny', label: 'Denied', color: '#d03b3b' },
];
const ACCENT = '#6d72f5';
const GRID = '#e1e0d9';
const AXIS = '#c3c2b7';
const SURFACE = '#f7f8fe'; // 2px gap between stacked segments
const TICK = { fill: '#64748b', fontSize: 12 };
const RANGES = [7, 14, 30];

const pct = (n, total) => (total ? `${((100 * n) / total).toFixed(1)}%` : '—');
const dayLabel = (iso) => new Date(`${iso}T00:00:00`).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });

const Tile = ({ label, value, note }) => (
  <div className="clay-panel p-4">
    <p className="text-xs font-medium text-slate-500">{label}</p>
    <p className="mt-1 text-2xl font-bold tabular-nums">{value}</p>
    {note && <p className="text-xs text-slate-500 mt-0.5">{note}</p>}
  </div>
);

const Legend = ({ items = SERIES }) => (
  <div className="flex flex-wrap gap-4 text-xs text-slate-600">
    {items.map((s) => (
      <span key={s.key} className="flex items-center gap-1.5">
        <span className="h-2.5 w-2.5 rounded-sm" style={{ background: s.color }} />
        {s.label}
      </span>
    ))}
  </div>
);

const ChartTooltip = ({ active, payload, label, labelFormatter, series = SERIES }) => {
  if (!active || !payload?.length) return null;
  const row = payload[0].payload;
  const total = series.reduce((sum, s) => sum + (row[s.key] || 0), 0);
  return (
    <div className="rounded-xl bg-white px-3 py-2 text-xs shadow-lg ring-1 ring-slate-200">
      <p className="font-semibold text-slate-800">{labelFormatter ? labelFormatter(label) : label}</p>
      {series.map((s) => (
        <p key={s.key} className="mt-0.5 flex items-center gap-1.5 text-slate-600">
          <span className="h-2 w-2 rounded-sm" style={{ background: s.color }} />
          {s.label}: <span className="font-semibold text-slate-800 tabular-nums">{row[s.key] || 0}</span>
        </p>
      ))}
      {series.length > 1 && <p className="mt-1 text-slate-500">Total {total}</p>}
    </div>
  );
};

const StackedBars = ({ data, xKey, xFormatter, height = 240, layout = 'horizontal' }) => {
  const vertical = layout === 'vertical';
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} layout={layout} margin={{ top: 8, right: 8, left: vertical ? 8 : -16, bottom: 0 }} barCategoryGap="22%">
        <CartesianGrid stroke={GRID} vertical={vertical} horizontal={!vertical} />
        {/* recharts only sees direct children, so no fragments here */}
        {vertical
          ? <XAxis type="number" allowDecimals={false} tick={TICK} axisLine={{ stroke: AXIS }} tickLine={false} />
          : <XAxis dataKey={xKey} tickFormatter={xFormatter} tick={TICK} axisLine={{ stroke: AXIS }} tickLine={false} interval="preserveStartEnd" />}
        {vertical
          ? <YAxis type="category" dataKey={xKey} tickFormatter={xFormatter} tick={TICK} axisLine={{ stroke: AXIS }} tickLine={false} width={90} />
          : <YAxis allowDecimals={false} tick={TICK} axisLine={false} tickLine={false} />}
        <Tooltip cursor={{ fill: 'rgba(109,114,245,0.08)' }} content={<ChartTooltip labelFormatter={xFormatter} />} />
        {SERIES.map((s) => (
          <Bar key={s.key} dataKey={s.key} name={s.label} stackId="d" fill={s.color} stroke={SURFACE} strokeWidth={2} isAnimationActive={false} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  );
};

const Card = ({ title, subtitle, legend = true, className = '', children }) => (
  <section className={`clay-panel p-5 ${className}`}>
    <div className="flex flex-wrap items-start justify-between gap-2">
      <div>
        <h2 className="text-sm font-semibold">{title}</h2>
        {subtitle && <p className="text-xs text-slate-500 mt-0.5">{subtitle}</p>}
      </div>
      {legend && <Legend />}
    </div>
    <div className="mt-4">{children}</div>
  </section>
);

const DecisionTable = ({ rows, first, format = (v) => v }) => (
  <div className="overflow-x-auto">
    <table className="w-full text-sm tabular-nums">
      <thead>
        <tr className="text-left text-slate-500">
          <th className="py-1.5 pr-3 font-medium">{first}</th>
          {SERIES.map((s) => <th key={s.key} className="py-1.5 pr-3 font-medium text-right">{s.label}</th>)}
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.key} className="border-t border-slate-200/70">
            <td className="py-1.5 pr-3">{format(r.key)}</td>
            {SERIES.map((s) => <td key={s.key} className="py-1.5 pr-3 text-right">{r[s.key]}</td>)}
          </tr>
        ))}
      </tbody>
    </table>
  </div>
);

const binLabel = (b) => `${Math.round(b.from * 100)}–${Math.round(b.to * 100)}%`;
const roleLabel = (r) => ROLE_LABELS[r] || r;

export const Security = () => {
  const [days, setDays] = useState(14);
  const [tables, setTables] = useState(false);
  const stats = useQuery({
    queryKey: ['security-stats', days],
    queryFn: () => client.get('/security/stats', { params: { days } }).then((r) => r.data),
    placeholderData: (prev) => prev,
    refetchInterval: 30_000,
  });
  const s = stats.data;
  const histogram = (s?.risk_histogram || []).map((b) => ({ ...b, bin: binLabel(b) }));
  const l2Total = s ? s.layer2.individual + s.layer2.pending + s.layer2.batched : 0;
  const openAlerts = s ? Object.values(s.open_alerts).reduce((a, b) => a + b, 0) : 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Security centre</h1>
          <p className="text-sm text-slate-500 mt-1">How the Zero Trust pipeline decided on record requests, and what needs attention.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {RANGES.map((d) => (
            <button
              key={d} onClick={() => setDays(d)}
              className={`clay-chip !text-xs ${days === d ? '!bg-indigo-100 !text-indigo-700 font-semibold' : ''}`}
            >
              Last {d} days
            </button>
          ))}
          <button onClick={() => setTables((t) => !t)} className="clay-chip !text-xs">{tables ? 'Show charts' : 'Show as tables'}</button>
        </div>
      </div>

      {stats.isError && <div className="clay-panel p-5 text-sm text-rose-700">{describeError(stats.error)}</div>}

      {s && (
        <>
          <div className="grid gap-4 grid-cols-2 lg:grid-cols-5">
            <Tile label="Record requests" value={s.totals.all.toLocaleString()} note={`last ${s.days} days`} />
            <Tile label="Denied" value={pct(s.totals.deny, s.totals.all)} note={`${s.totals.deny} requests`} />
            <Tile label="Asked for step-up" value={pct(s.totals.step_up, s.totals.all)} note={`${s.totals.step_up} requests`} />
            <Tile label="Pipeline latency (p95)" value={s.latency_ms.p95 != null ? `${s.latency_ms.p95} ms` : '—'}
                  note={s.latency_ms.p50 != null ? `median ${s.latency_ms.p50} ms` : 'no allowed reads yet'} />
            <Tile label="Open alerts" value={openAlerts} note={Object.entries(s.open_alerts).map(([k, n]) => `${n} ${k.replace('_', ' ')}`).join(', ') || 'none'} />
          </div>

          <Card title="Decisions per day" subtitle="Every request to open a record, after the Layer 1 check and the risk score">
            {tables
              ? <DecisionTable first="Day" rows={s.per_day.map((d) => ({ ...d, key: d.date }))} format={dayLabel} />
              : <StackedBars data={s.per_day} xKey="date" xFormatter={dayLabel} />}
          </Card>

          <div className="grid gap-6 lg:grid-cols-2">
            <Card title="Risk score distribution" subtitle="Low scores are allowed, the middle band asks for a 2-step code, the top is denied">
              {tables
                ? <DecisionTable first="Risk score" rows={histogram.map((b) => ({ ...b, key: b.bin }))} />
                : <StackedBars data={histogram} xKey="bin" />}
            </Card>
            <Card title="Decisions by role" subtitle="Who is being stopped">
              {s.per_role.length === 0 ? <p className="text-sm text-slate-500">No requests in this period.</p> : tables
                ? <DecisionTable first="Role" rows={s.per_role.map((r) => ({ ...r, key: r.role }))} format={roleLabel} />
                : <StackedBars data={s.per_role} xKey="role" xFormatter={roleLabel} layout="vertical" height={Math.max(160, 48 * s.per_role.length)} />}
            </Card>
          </div>

          <div className="grid gap-6 lg:grid-cols-5">
            <Card title="Most common risk reasons" subtitle="From the model's SHAP explanations" legend={false} className="lg:col-span-3">
              {s.top_reasons.length === 0 ? <p className="text-sm text-slate-500">No risky requests in this period.</p> : tables ? (
                <table className="w-full text-sm tabular-nums">
                  <tbody>
                    {s.top_reasons.map((r) => (
                      <tr key={r.reason} className="border-t border-slate-200/70 first:border-0">
                        <td className="py-1.5 pr-3">{r.reason}</td><td className="py-1.5 text-right">{r.count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <ResponsiveContainer width="100%" height={Math.max(140, 36 * s.top_reasons.length)}>
                  <BarChart data={s.top_reasons} layout="vertical" margin={{ top: 0, right: 16, left: 8, bottom: 0 }} barCategoryGap="28%">
                    <CartesianGrid stroke={GRID} horizontal={false} />
                    <XAxis type="number" allowDecimals={false} tick={TICK} axisLine={{ stroke: AXIS }} tickLine={false} />
                    <YAxis type="category" dataKey="reason" tick={TICK} axisLine={{ stroke: AXIS }} tickLine={false} width={190} />
                    <Tooltip cursor={{ fill: 'rgba(109,114,245,0.08)' }}
                             content={<ChartTooltip series={[{ key: 'count', label: 'Requests', color: ACCENT }]} />} />
                    <Bar dataKey="count" fill={ACCENT} radius={[0, 4, 4, 0]} isAnimationActive={false} />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </Card>

            <section className="clay-panel p-5 lg:col-span-2">
              <h2 className="text-sm font-semibold">Layer 2 audit entries</h2>
              <p className="text-xs text-slate-500 mt-0.5">How each request reached the audit chain</p>
              <dl className="mt-4 space-y-3 text-sm">
                {[
                  ['Logged individually', s.layer2.individual, 'denials, step-ups, sensitive reads'],
                  ['In Merkle batches', s.layer2.batched, `${s.layer2.batches} batch${s.layer2.batches === 1 ? '' : 'es'} anchored`],
                  ['Waiting for a batch', s.layer2.pending, 'anchored within 5 minutes'],
                ].map(([label, n, note]) => (
                  <div key={label}>
                    <div className="flex justify-between"><dt>{label}</dt><dd className="font-semibold tabular-nums">{n} <span className="font-normal text-slate-500">({pct(n, l2Total)})</span></dd></div>
                    <p className="text-xs text-slate-500">{note}</p>
                  </div>
                ))}
                {s.layer2.batched_entries > 0 && (
                  <p className="rounded-xl bg-white/70 px-3 py-2 text-xs text-slate-600">
                    Batching cost {Math.round(s.layer2.batch_gas / s.layer2.batched_entries).toLocaleString()} gas per read,
                    against about 140,600 for logging each read on its own.
                  </p>
                )}
              </dl>
            </section>
          </div>
        </>
      )}

      <SecurityPanel />
    </div>
  );
};

export default Security;
