import React, { useEffect, useRef, useState } from 'react';
import client, { describeError, setStepUpHandler } from '../api/client';

// Opens automatically when the API answers 401 step_up_required, then the API client repeats
// the original request with the elevated token. The token lasts 5 minutes and is reused.
export const StepUpProvider = ({ children }) => {
  const [prompt, setPrompt] = useState(null); // { risk_score, reasons, resolve, reject }
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const cached = useRef(null); // { token, expiresAt }

  useEffect(() => {
    setStepUpHandler((info) => {
      if (cached.current && cached.current.expiresAt > Date.now() + 10_000) {
        return Promise.resolve(cached.current.token);
      }
      return new Promise((resolve, reject) => {
        setCode('');
        setError('');
        setPrompt({ ...info, resolve, reject });
      });
    });
    return () => setStepUpHandler(null);
  }, []);

  const cancel = () => {
    prompt?.reject(new Error('cancelled'));
    setPrompt(null);
  };

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const res = await client.post('/auth/step-up', { code });
      cached.current = { token: res.data.elevated_token, expiresAt: Date.now() + res.data.expires_in * 1000 };
      prompt.resolve(res.data.elevated_token);
      setPrompt(null);
    } catch (err) {
      setError(describeError(err, 'That code is not valid.'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {children}
      {prompt && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/25 backdrop-blur-sm px-4" role="dialog" aria-modal="true">
          <form onSubmit={submit} className="clay-card w-full max-w-sm p-7">
            <span className="inline-block rounded-full bg-amber-100 px-3 py-1 text-xs font-semibold text-amber-700">
              Extra check{prompt.risk_score != null && ` · risk ${Math.round(prompt.risk_score * 100)}%`}
            </span>
            <h2 className="mt-3 text-xl font-bold">Confirm it's you</h2>
            <p className="mt-1 text-sm text-slate-500">{prompt.risk_score != null ? 'This request looks a bit unusual:' : 'This is a sensitive action:'}</p>
            <ul className="mt-2 space-y-1 text-sm text-slate-700 list-disc pl-5">
              {(prompt.reasons?.length ? prompt.reasons : ['unusual activity']).map((r) => <li key={r}>{r}</li>)}
            </ul>
            <p className="mt-3 text-sm text-slate-500">Enter the current code from your authenticator app to continue.</p>
            {error && <p role="alert" className="mt-3 rounded-xl bg-rose-50 px-3 py-2 text-sm text-rose-700">{error}</p>}
            <input
              autoFocus
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              placeholder="000000"
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
              className="clay-input mt-4 text-center !text-2xl tracking-[0.5em] font-mono"
            />
            <div className="mt-5 flex gap-3">
              <button type="button" onClick={cancel} className="clay-chip flex-1">Cancel</button>
              <button type="submit" disabled={busy || code.length !== 6} className="clay-button flex-1">
                {busy ? 'Checking…' : 'Confirm'}
              </button>
            </div>
          </form>
        </div>
      )}
    </>
  );
};

export default StepUpProvider;
