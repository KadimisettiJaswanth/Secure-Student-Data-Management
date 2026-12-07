import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { QRCodeSVG } from 'qrcode.react';
import { useAuth } from '../hooks/useAuth';
import client, { describeError } from '../api/client';
import { APP_NAME } from '../utils/constants';

// Accounts created by backend/scripts/seed.py. Only listed in development builds.
const DEMO_PASSWORD = 'ChangeMe@123';
const DEMO_ACCOUNTS = [
  ['Administrator', 'admin@college.edu'],
  ['Exam cell', 'examcell@college.edu'],
  ['Faculty (CSE)', 'faculty1@college.edu'],
  ['Advisor (CSE)', 'advisor1@college.edu'],
  ['Student', 'student01@college.edu'],
];

const FEATURES = [
  ['🔐', 'Two-step sign-in', 'Your password plus a code from your phone.'],
  ['🛡️', 'Checked on every request', 'Access is verified each time a record is opened.'],
  ['📜', 'Tamper-evident history', 'Every access is recorded and cannot be altered.'],
];

const Logo = () => (
  <div className="flex items-center gap-3">
    <div className="clay-button !w-11 !py-0 h-11 flex items-center justify-center text-sm font-bold">SR</div>
    <span className="font-semibold text-slate-800 text-lg">{APP_NAME}</span>
  </div>
);

const StepLabel = ({ step, total, title }) => (
  <span className="inline-block rounded-full bg-indigo-100/80 px-3 py-1 text-xs font-semibold text-indigo-600">
    Step {step} of {total} · {title}
  </span>
);

const CodeInput = ({ value, onChange, autoFocus }) => (
  <input
    id="code"
    inputMode="numeric"
    autoComplete="one-time-code"
    pattern="[0-9]{6}"
    maxLength={6}
    required
    autoFocus={autoFocus}
    placeholder="000000"
    value={value}
    onChange={(e) => onChange(e.target.value.replace(/\D/g, ''))}
    className="clay-input text-center !text-2xl tracking-[0.5em] font-mono"
  />
);

export const Login = () => {
  // step: 'password' -> 'verify' (MFA already set up) or 'setup' (first sign-in)
  const [step, setStep] = useState('password');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [code, setCode] = useState('');
  const [token, setToken] = useState(null); // mfa_token or setup_token from step 1
  const [setup, setSetup] = useState(null); // { secret, otpauth_uri }
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [showHelp, setShowHelp] = useState(false);

  const { login } = useAuth();
  const navigate = useNavigate();

  const run = async (action, fallback) => {
    setError('');
    setLoading(true);
    try {
      await action();
    } catch (err) {
      setError(describeError(err, fallback));
    } finally {
      setLoading(false);
    }
  };

  const finish = (session) => {
    login(session);
    navigate('/');
  };

  const handlePassword = (e) => {
    e.preventDefault();
    run(async () => {
      const res = await client.post('/auth/login', { email, password });
      setCode('');
      if (res.data.mfa_required) {
        setToken(res.data.mfa_token);
        setStep('verify');
      } else {
        const auth = { headers: { Authorization: `Bearer ${res.data.setup_token}` } };
        const setupRes = await client.post('/auth/mfa/setup', null, auth);
        setToken(res.data.setup_token);
        setSetup(setupRes.data);
        setStep('setup');
      }
    }, 'Incorrect email or password.');
  };

  const handleVerify = (e) => {
    e.preventDefault();
    run(async () => {
      const res = await client.post('/auth/mfa/verify', { mfa_token: token, code });
      finish(res.data);
    }, 'That code is not valid.');
  };

  const handleEnable = (e) => {
    e.preventDefault();
    run(async () => {
      const auth = { headers: { Authorization: `Bearer ${token}` } };
      const res = await client.post('/auth/mfa/enable', { code }, auth);
      finish(res.data);
    }, 'That code is not valid.');
  };

  const backToPassword = () => {
    setStep('password');
    setToken(null);
    setSetup(null);
    setCode('');
    setError('');
  };

  const fillDemo = (demoEmail) => {
    setEmail(demoEmail);
    setPassword(DEMO_PASSWORD);
    setError('');
  };

  return (
    <div className="relative min-h-screen overflow-hidden bg-gradient-to-br from-indigo-50 via-violet-50 to-sky-50">
      {/* Decorative clay blobs */}
      <div aria-hidden="true" className="pointer-events-none absolute inset-0">
        <div className="clay-blob absolute -top-16 -left-20 w-72 h-72 bg-gradient-to-br from-indigo-200 to-violet-300 opacity-70" />
        <div className="clay-blob absolute bottom-[-6rem] left-[30%] w-80 h-80 bg-gradient-to-br from-sky-200 to-indigo-200 opacity-60 rotate-45" />
        <div className="clay-blob absolute top-24 right-[-5rem] w-56 h-56 bg-gradient-to-br from-pink-200 to-violet-200 opacity-60 -rotate-12" />
      </div>

      <div className="relative min-h-screen max-w-6xl mx-auto px-4 sm:px-6 py-8 flex flex-col lg:flex-row lg:items-center gap-10">
        {/* Left: introduction (desktop) */}
        <section className="hidden lg:flex flex-1 flex-col justify-center pr-6">
          <Logo />
          <h1 className="mt-12 text-4xl font-bold text-slate-800 leading-tight">
            Secure access to
            <br />
            <span className="bg-gradient-to-r from-indigo-500 to-violet-500 bg-clip-text text-transparent">
              student records
            </span>
          </h1>
          <p className="mt-4 max-w-md text-slate-600">
            Marks, attendance and personal details are stored encrypted. Only people with the right
            permission can open them.
          </p>
          <ul className="mt-10 space-y-4 max-w-md">
            {FEATURES.map(([emoji, title, text]) => (
              <li key={title} className="clay-panel flex items-center gap-4 px-5 py-4">
                <span className="text-2xl" aria-hidden="true">{emoji}</span>
                <div>
                  <p className="text-sm font-semibold text-slate-800">{title}</p>
                  <p className="text-sm text-slate-500">{text}</p>
                </div>
              </li>
            ))}
          </ul>
        </section>

        {/* Right: form */}
        <section className="w-full max-w-md mx-auto lg:mx-0 flex flex-col justify-center">
          <div className="lg:hidden flex justify-center mb-8">
            <Logo />
          </div>

          <div className="clay-card p-8">
            {step === 'password' && (
              <>
                <StepLabel step={1} total={2} title="Password" />
                <h2 className="mt-3 text-2xl font-bold text-slate-800">Welcome back</h2>
                <p className="mt-1 text-sm text-slate-500">Sign in with your college email.</p>
              </>
            )}
            {step === 'verify' && (
              <>
                <StepLabel step={2} total={2} title="Verification" />
                <h2 className="mt-3 text-2xl font-bold text-slate-800">Enter your code</h2>
                <p className="mt-1 text-sm text-slate-500">
                  Open your authenticator app and enter the 6-digit code for{' '}
                  <span className="font-medium text-slate-700">{email}</span>.
                </p>
              </>
            )}
            {step === 'setup' && (
              <>
                <StepLabel step={2} total={2} title="One-time setup" />
                <h2 className="mt-3 text-2xl font-bold text-slate-800">Set up two-step sign-in</h2>
                <p className="mt-1 text-sm text-slate-500">
                  You only do this once. Use Google Authenticator, Microsoft Authenticator or a
                  similar app.
                </p>
              </>
            )}

            {error && (
              <div role="alert" className="mt-5 rounded-2xl bg-rose-50 px-4 py-3 text-sm text-rose-700 shadow-[inset_2px_2px_6px_rgba(244,63,94,0.12)]">
                {error}
              </div>
            )}

            {step === 'password' && (
              <form onSubmit={handlePassword} className="mt-6 space-y-5">
                <div>
                  <label htmlFor="email" className="block text-sm font-medium text-slate-600 mb-2 ml-1">
                    Email
                  </label>
                  <input
                    id="email"
                    type="email"
                    autoComplete="username"
                    autoFocus
                    required
                    placeholder="name@college.edu"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="clay-input"
                  />
                </div>
                <div>
                  <label htmlFor="password" className="block text-sm font-medium text-slate-600 mb-2 ml-1">
                    Password
                  </label>
                  <div className="relative">
                    <input
                      id="password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="current-password"
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="clay-input pr-16"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute inset-y-0 right-0 px-4 text-xs font-semibold text-indigo-500 hover:text-indigo-700"
                    >
                      {showPassword ? 'Hide' : 'Show'}
                    </button>
                  </div>
                </div>
                <button type="submit" disabled={loading} className="clay-button">
                  {loading ? 'Checking…' : 'Continue'}
                </button>
              </form>
            )}

            {step === 'verify' && (
              <form onSubmit={handleVerify} className="mt-6 space-y-5">
                <CodeInput value={code} onChange={setCode} autoFocus />
                <button type="submit" disabled={loading || code.length !== 6} className="clay-button">
                  {loading ? 'Verifying…' : 'Verify and sign in'}
                </button>
              </form>
            )}

            {step === 'setup' && setup && (
              <form onSubmit={handleEnable} className="mt-6 space-y-5">
                <div>
                  <p className="text-sm font-medium text-slate-600 ml-1">1. Scan this QR code with the app</p>
                  <div className="mt-3 flex justify-center">
                    <div className="clay-panel p-4 !bg-white">
                      <QRCodeSVG value={setup.otpauth_uri} size={160} level="M" />
                    </div>
                  </div>
                  <details className="mt-3 text-sm text-slate-500 ml-1">
                    <summary className="cursor-pointer hover:text-indigo-600">Can't scan? Enter a key instead</summary>
                    <code className="mt-2 block break-all rounded-xl bg-indigo-50 px-3 py-2 font-mono text-slate-700 tracking-wider">
                      {setup.secret.match(/.{1,4}/g).join(' ')}
                    </code>
                  </details>
                </div>
                <div>
                  <label htmlFor="code" className="block text-sm font-medium text-slate-600 mb-2 ml-1">
                    2. Enter the 6-digit code the app shows
                  </label>
                  <CodeInput value={code} onChange={setCode} />
                </div>
                <button type="submit" disabled={loading || code.length !== 6} className="clay-button">
                  {loading ? 'Verifying…' : 'Turn on and sign in'}
                </button>
              </form>
            )}

            {step !== 'password' ? (
              <button
                type="button"
                onClick={backToPassword}
                className="mt-5 w-full text-sm text-slate-500 hover:text-indigo-600"
              >
                ← Use a different account
              </button>
            ) : (
              <div className="mt-6 text-center text-sm text-slate-500">
                Don't have an account?{' '}
                <button
                  type="button"
                  onClick={() => setShowHelp((v) => !v)}
                  className="font-semibold text-indigo-600 hover:text-indigo-700"
                >
                  How to get one
                </button>
                {showHelp && (
                  <p className="mt-3 rounded-2xl bg-indigo-50/80 px-4 py-3 text-left text-slate-600">
                    Accounts are created by the college administrator, not by sign-up, so nobody can
                    give themselves access to student records. Ask the admin office for an account;
                    you'll get your email and a temporary password.
                  </p>
                )}
              </div>
            )}
          </div>

          {import.meta.env.DEV && step === 'password' && (
            <div className="clay-panel mt-6 p-5">
              <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Demo accounts · development only
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Click one to fill the form. Password for all: <code className="font-mono">{DEMO_PASSWORD}</code>
              </p>
              <div className="mt-3 flex flex-wrap gap-2">
                {DEMO_ACCOUNTS.map(([label, demoEmail]) => (
                  <button key={demoEmail} type="button" onClick={() => fillDemo(demoEmail)} className="clay-chip !text-xs">
                    {label}
                  </button>
                ))}
              </div>
            </div>
          )}

          <p className="mt-6 text-center text-sm text-slate-500">
            Having trouble?{' '}
            <Link to="/status" className="font-medium text-indigo-600 hover:underline">
              Check system status
            </Link>
          </p>
        </section>
      </div>
    </div>
  );
};

export default Login;
