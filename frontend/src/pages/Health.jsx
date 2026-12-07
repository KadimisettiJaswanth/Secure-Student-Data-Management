import React, { useState, useEffect } from 'react';
import client from '../api/client';

// Keys match the "checks" object returned by GET /health
const SERVICES = [
  { key: 'database', name: 'Database', detail: 'PostgreSQL' },
  { key: 'storage', name: 'File storage', detail: 'MinIO / S3 bucket' },
  { key: 'layer1', name: 'Access policy chain', detail: 'Layer 1 · port 8545' },
  { key: 'layer2', name: 'Audit chain', detail: 'Layer 2 · port 8546' },
];

const StatusText = ({ value }) => {
  if (value === undefined) return <span className="text-slate-400">Unknown</span>;
  if (value === 'ok') return <span className="text-emerald-700">Running</span>;
  return <span className="text-rose-700">{value}</span>;
};

export const Health = () => {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [lastChecked, setLastChecked] = useState(null);

  const fetchHealth = async () => {
    setLoading(true);
    try {
      const res = await client.get('/health');
      setData(res.data);
      setError(null);
    } catch (err) {
      setData(null);
      setError(err.message || 'Cannot reach the server');
    } finally {
      setLoading(false);
      setLastChecked(new Date().toLocaleTimeString());
    }
  };

  useEffect(() => {
    fetchHealth();
    const interval = setInterval(fetchHealth, 15000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="space-y-6 max-w-3xl">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">System status</h1>
          <p className="text-sm text-slate-500 mt-1">
            {lastChecked ? `Last checked at ${lastChecked}` : 'Checking…'}
          </p>
        </div>
        <button
          onClick={fetchHealth}
          disabled={loading}
          className="clay-chip"
        >
          {loading ? 'Checking…' : 'Refresh'}
        </button>
      </div>

      <div className="clay-panel overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-slate-500 border-b border-slate-200/70">
              <th className="px-5 py-3 font-medium">Service</th>
              <th className="px-5 py-3 font-medium">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200/60">
            <tr>
              <td className="px-5 py-3">
                API server
                <div className="text-slate-500">FastAPI · port 8000</div>
              </td>
              <td className="px-5 py-3">
                {data ? (
                  <span className="text-emerald-700">Running</span>
                ) : (
                  <span className="text-rose-700">{error ? 'Not reachable' : 'Checking…'}</span>
                )}
              </td>
            </tr>
            {SERVICES.map((svc) => (
              <tr key={svc.key}>
                <td className="px-5 py-3">
                  {svc.name}
                  <div className="text-slate-500">{svc.detail}</div>
                </td>
                <td className="px-5 py-3">
                  <StatusText value={data?.checks?.[svc.key]} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {error && (
        <p className="text-sm text-slate-600">
          Start the API from the <code className="bg-indigo-50 px-1 rounded">backend</code> folder
          with <code className="bg-indigo-50 px-1 rounded">uvicorn app.main:app --reload --port 8000</code>.
        </p>
      )}
    </div>
  );
};

export default Health;
