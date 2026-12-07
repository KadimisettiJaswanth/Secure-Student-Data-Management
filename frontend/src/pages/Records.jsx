import React, { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import client, { describeError } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { ROLES } from '../utils/constants';

const PAGE_SIZE = 20;
const TYPE_LABELS = { marks: 'Marks', attendance: 'Attendance', personal: 'Personal' };
// Mirrors UPLOAD_TYPES in backend/app/services/record_service.py
const UPLOAD_TYPES = {
  [ROLES.ADMIN]: ['marks', 'attendance', 'personal'],
  [ROLES.EXAM_CELL]: ['marks', 'attendance'],
};
const ACCEPT = '.pdf,.csv,.xlsx,.txt,.json';

const formatSize = (bytes) =>
  bytes == null ? '—' : bytes < 1024 ? `${bytes} B` : bytes < 1048576 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1048576).toFixed(1)} MB`;

const formatDate = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

const SensitivityBadge = ({ level }) => {
  const cls = { low: 'bg-emerald-100 text-emerald-700', medium: 'bg-amber-100 text-amber-700', high: 'bg-rose-100 text-rose-700' }[level];
  return <span className={`rounded-full px-2.5 py-1 text-xs font-semibold ${cls}`}>{level}</span>;
};

// Search-as-you-type student selector
const StudentPicker = ({ value, onChange }) => {
  const [query, setQuery] = useState('');
  const [debounced, setDebounced] = useState('');
  useEffect(() => {
    const t = setTimeout(() => setDebounced(query), 250);
    return () => clearTimeout(t);
  }, [query]);

  const results = useQuery({
    queryKey: ['students', 'search', debounced],
    queryFn: () => client.get('/students', { params: { q: debounced || undefined, limit: 8 } }).then((r) => r.data.items),
    enabled: !value,
  });

  if (value) {
    return (
      <div className="clay-input flex items-center justify-between">
        <span>
          <span className="font-medium">{value.name}</span> <span className="text-slate-500">· {value.roll_no} · {value.department}</span>
        </span>
        <button type="button" onClick={() => onChange(null)} className="text-xs font-semibold text-indigo-600 hover:text-indigo-800">
          Change
        </button>
      </div>
    );
  }
  return (
    <div>
      <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search by name or roll number" className="clay-input" />
      <div className="mt-2 max-h-56 overflow-y-auto rounded-2xl bg-white/70">
        {(results.data || []).map((s) => (
          <button
            type="button"
            key={s.id}
            onClick={() => onChange(s)}
            className="w-full text-left px-4 py-2.5 text-sm hover:bg-indigo-50 border-b border-slate-100 last:border-0"
          >
            <span className="font-medium">{s.name}</span> <span className="text-slate-500">· {s.roll_no} · {s.department}</span>
          </button>
        ))}
        {results.data?.length === 0 && <p className="px-4 py-3 text-sm text-slate-500">No students found.</p>}
      </div>
    </div>
  );
};

const UploadForm = ({ role, onUploaded }) => {
  const types = UPLOAD_TYPES[role];
  const [student, setStudent] = useState(null);
  const [type, setType] = useState(types[0]);
  const [sensitivity, setSensitivity] = useState('');
  const [file, setFile] = useState(null);
  const [fileKey, setFileKey] = useState(0); // resets the file input after upload
  const [error, setError] = useState('');

  const upload = useMutation({
    mutationFn: () => {
      const form = new FormData();
      form.append('student_id', student.id);
      form.append('type', type);
      if (sensitivity) form.append('sensitivity', sensitivity);
      form.append('file', file);
      return client.post('/records/upload', form, { headers: { 'Content-Type': 'multipart/form-data' } }).then((r) => r.data);
    },
    onSuccess: (data) => {
      setFile(null);
      setFileKey((k) => k + 1);
      onUploaded(data);
    },
    onError: (err) => setError(describeError(err)),
  });

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        setError('');
        upload.mutate();
      }}
      className="clay-panel p-6 space-y-4"
    >
      <div>
        <h2 className="text-lg font-semibold">Upload a record</h2>
        <p className="text-sm text-slate-500">
          The file is encrypted before it is stored. Uploading again for the same student and type adds a new version.
        </p>
      </div>
      {error && <p className="rounded-xl bg-rose-50 px-4 py-2.5 text-sm text-rose-700">{error}</p>}

      <label className="block">
        <span className="block text-sm font-medium text-slate-600 mb-1.5 ml-1">Student</span>
        <StudentPicker value={student} onChange={setStudent} />
      </label>

      <div className="grid gap-4 sm:grid-cols-2">
        <label className="block">
          <span className="block text-sm font-medium text-slate-600 mb-1.5 ml-1">Record type</span>
          <select value={type} onChange={(e) => setType(e.target.value)} className="clay-input">
            {types.map((t) => <option key={t} value={t}>{TYPE_LABELS[t]}</option>)}
          </select>
        </label>
        <label className="block">
          <span className="block text-sm font-medium text-slate-600 mb-1.5 ml-1">Sensitivity</span>
          <select value={sensitivity} onChange={(e) => setSensitivity(e.target.value)} className="clay-input">
            <option value="">Default for this type</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
          </select>
        </label>
      </div>

      <label className="block">
        <span className="block text-sm font-medium text-slate-600 mb-1.5 ml-1">File (PDF, CSV, XLSX, TXT or JSON, up to 10 MB)</span>
        <input
          key={fileKey}
          type="file"
          accept={ACCEPT}
          required
          onChange={(e) => setFile(e.target.files[0] || null)}
          className="clay-input file:mr-3 file:rounded-lg file:border-0 file:bg-indigo-100 file:px-3 file:py-1.5 file:text-sm file:font-semibold file:text-indigo-700"
        />
      </label>

      <div className="flex justify-end">
        <button type="submit" disabled={!student || !file || upload.isPending} className="clay-button !w-auto px-6">
          {upload.isPending ? 'Encrypting and uploading…' : 'Encrypt and upload'}
        </button>
      </div>
    </form>
  );
};

const UploadResult = ({ record, onClose }) => (
  <div className="clay-panel p-5 border-l-4 border-emerald-400">
    <div className="flex items-start justify-between gap-4">
      <div>
        <p className="font-semibold text-emerald-700">Stored encrypted</p>
        <p className="mt-1 text-sm text-slate-600">
          {TYPE_LABELS[record.type]} for {record.student_name} ({record.student_roll_no}), version {record.version}.
        </p>
      </div>
      <button onClick={onClose} className="text-sm text-slate-500 hover:text-slate-800">Close</button>
    </div>
    <dl className="mt-3 grid gap-2 text-sm">
      <div className="flex flex-wrap gap-x-2"><dt className="text-slate-500">Storage key:</dt><dd className="font-mono break-all">{record.s3_key}</dd></div>
      <div className="flex flex-wrap gap-x-2"><dt className="text-slate-500">Ciphertext SHA-256:</dt><dd className="font-mono break-all">{record.ciphertext_sha256}</dd></div>
      <div className="flex flex-wrap gap-x-2"><dt className="text-slate-500">Layer 2 commit tx:</dt><dd className="font-mono break-all">{record.l2_tx_hash || '—'}</dd></div>
    </dl>
  </div>
);

const ShredConfirm = ({ record, onDone }) => {
  const queryClient = useQueryClient();
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  const shred = useMutation({
    mutationFn: () => client.delete(`/records/${record.id}`, { params: { reason } }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['records'] });
      onDone();
    },
    onError: (err) => setError(describeError(err)),
  });
  return (
    <div className="rounded-2xl bg-rose-50 p-4 space-y-3">
      <p className="text-sm text-rose-800">
        <b>Permanently erase</b> {record.filename} (v{record.version})? The key is destroyed, so the file can never be
        recovered. The entry stays in the history.
      </p>
      {error && <p className="text-sm text-rose-700">{error}</p>}
      <div className="flex flex-wrap gap-2">
        <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Reason (e.g. GDPR erasure request)" className="clay-input !py-2 flex-1 min-w-48" />
        <button onClick={onDone} className="clay-chip">Cancel</button>
        <button disabled={reason.trim().length < 3 || shred.isPending} onClick={() => shred.mutate()} className="clay-chip !text-rose-600">
          {shred.isPending ? 'Erasing…' : 'Erase'}
        </button>
      </div>
    </div>
  );
};

export const Records = () => {
  const { user } = useAuth();
  const canUpload = Boolean(UPLOAD_TYPES[user?.role]);
  const isAdmin = user?.role === ROLES.ADMIN;
  const queryClient = useQueryClient();

  const [type, setType] = useState('');
  const [page, setPage] = useState(0);
  const [uploaded, setUploaded] = useState(null);
  const [shredding, setShredding] = useState(null);
  const [downloadError, setDownloadError] = useState('');
  const [downloading, setDownloading] = useState(null);

  const params = { type: type || undefined, limit: PAGE_SIZE, offset: page * PAGE_SIZE };
  const records = useQuery({
    queryKey: ['records', params],
    queryFn: () => client.get('/records', { params }).then((r) => r.data),
    placeholderData: (prev) => prev,
  });

  const download = async (record) => {
    setDownloadError('');
    setDownloading(record.id);
    try {
      // The full Zero Trust pipeline runs here; a step-up prompt may appear on the way
      const res = await client.get(`/records/${record.id}`, { responseType: 'blob' });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = record.filename || `record-${record.id}`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      if (err.message === 'cancelled' || err.response?.data?.detail === 'step_up_required') {
        setDownloadError(`${record.filename}: not opened (the extra check was cancelled).`);
        return;
      }
      const reasons = err.response?.data?.reasons;
      const why = reasons?.length ? ` Why: ${reasons.join('; ')}.` : '';
      setDownloadError(`${record.filename}: ${describeError(err)}${why}`);
    } finally {
      setDownloading(null);
    }
  };

  const total = records.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Records</h1>
        <p className="text-sm text-slate-500 mt-1">
          {canUpload
            ? 'Upload marks and attendance. Files are stored encrypted and checked for tampering on every download.'
            : 'Records you are allowed to see. Every download is checked on the access chain, risk-scored, verified against the audit chain and logged.'}
        </p>
      </div>

      {uploaded && <UploadResult record={uploaded} onClose={() => setUploaded(null)} />}
      {canUpload && (
        <UploadForm
          role={user.role}
          onUploaded={(data) => {
            setUploaded(data);
            queryClient.invalidateQueries({ queryKey: ['records'] });
          }}
        />
      )}

      <div className="clay-panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <select value={type} onChange={(e) => { setType(e.target.value); setPage(0); }} className="clay-input !w-full sm:!w-52">
            <option value="">All types</option>
            {Object.entries(TYPE_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <span className="text-sm text-slate-500">{total} record{total === 1 ? '' : 's'}</span>
        </div>

        {downloadError && <p className="rounded-xl bg-rose-50 px-4 py-2.5 text-sm text-rose-700">{downloadError}</p>}
        {records.isError && <p className="text-sm text-rose-700">{describeError(records.error)}</p>}

        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500">
                <th className="px-3 py-2 font-medium">Student</th>
                <th className="px-3 py-2 font-medium">Type</th>
                <th className="px-3 py-2 font-medium">File</th>
                <th className="px-3 py-2 font-medium">Sensitivity</th>
                <th className="px-3 py-2 font-medium">Uploaded</th>
                <th className="px-3 py-2 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {(records.data?.items || []).map((r) => (
                <React.Fragment key={r.id}>
                  <tr className="border-t border-slate-200/70">
                    <td className="px-3 py-3">
                      <div className="font-medium">{r.student_name}</div>
                      <div className="text-slate-500">{r.student_roll_no}</div>
                    </td>
                    <td className="px-3 py-3">{TYPE_LABELS[r.type]} <span className="text-slate-400">v{r.version}</span></td>
                    <td className="px-3 py-3">
                      <div className={r.shredded_at ? 'line-through text-slate-400' : ''}>{r.filename || '—'}</div>
                      <div className="text-slate-500">{formatSize(r.size_bytes)}</div>
                    </td>
                    <td className="px-3 py-3"><SensitivityBadge level={r.sensitivity} /></td>
                    <td className="px-3 py-3 text-slate-600 whitespace-nowrap">{formatDate(r.created_at)}</td>
                    <td className="px-3 py-3">
                      {r.shredded_at ? (
                        <p className="text-right text-xs text-slate-500">Erased {formatDate(r.shredded_at)}</p>
                      ) : (
                        <div className="flex justify-end gap-2">
                          <button disabled={downloading === r.id} onClick={() => download(r)} className="clay-chip !text-xs">
                            {downloading === r.id ? 'Checking…' : 'Download'}
                          </button>
                          {isAdmin && (
                            <button onClick={() => setShredding(r.id)} className="clay-chip !text-xs !text-rose-600">
                              Erase
                            </button>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                  {shredding === r.id && (
                    <tr>
                      <td colSpan={6} className="px-3 pb-3">
                        <ShredConfirm record={r} onDone={() => setShredding(null)} />
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              ))}
              {records.data && records.data.items.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-3 py-8 text-center text-slate-500">
                    No records yet.{canUpload ? ' Upload one above.' : ''}
                  </td>
                </tr>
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

export default Records;
