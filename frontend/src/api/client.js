import axios from 'axios';
import { API_BASE_URL } from '../utils/constants';

const client = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
});

// A random ID per browser, so the backend can tell a new device from a known one
const deviceId = () => {
  let id = localStorage.getItem('device_id');
  if (!id) {
    // randomUUID only exists on https/localhost; fall back when opened via a LAN address
    id = crypto.randomUUID?.() ?? Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
      b.toString(16).padStart(2, '0')
    ).join('');
    localStorage.setItem('device_id', id);
  }
  return id;
};

export const saveSession = ({ access_token, refresh_token, user }) => {
  localStorage.setItem('access_token', access_token);
  localStorage.setItem('refresh_token', refresh_token);
  localStorage.setItem('user', JSON.stringify(user));
};

export const clearSession = () => {
  localStorage.removeItem('access_token');
  localStorage.removeItem('refresh_token');
  localStorage.removeItem('user');
};

client.interceptors.request.use((config) => {
  config.headers['X-Device-Id'] = deviceId();
  const token = localStorage.getItem('access_token');
  if (token && !config.headers.Authorization) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// Several requests can fail at once when the access token expires; refresh only once
let refreshing = null;

const refreshSession = async () => {
  const refresh_token = localStorage.getItem('refresh_token');
  if (!refresh_token) throw new Error('No refresh token');
  const res = await axios.post(`${API_BASE_URL}/auth/refresh`, { refresh_token });
  saveSession(res.data);
  return res.data.access_token;
};

// Set by <StepUpProvider>: asks the user for a TOTP code and resolves to an elevated token
let stepUpHandler = null;
export const setStepUpHandler = (fn) => {
  stepUpHandler = fn;
};

client.interceptors.response.use(
  (response) => response,
  async (error) => {
    const { config, response } = error;

    // File downloads use responseType 'blob', so error bodies arrive as a Blob; read them as JSON
    if (response?.data instanceof Blob && response.data.type.includes('json')) {
      try {
        response.data = JSON.parse(await response.data.text());
      } catch { /* leave as is */ }
    }

    // Medium-risk request: ask for a fresh code, then repeat the request with the elevated token
    if (response?.status === 401 && response.data?.detail === 'step_up_required' && stepUpHandler && !config._stepUp) {
      const elevated = await stepUpHandler(response.data).catch(() => null);
      if (!elevated) return Promise.reject(error); // user cancelled
      config._stepUp = true;
      config.headers['X-Step-Up-Token'] = elevated;
      return client(config);
    }

    const isAuthCall = config?.url?.startsWith('/auth/') && config.url !== '/auth/me';
    // Login errors, step-up prompts and already-retried requests are passed to the caller
    if (response?.status !== 401 || isAuthCall || config._retried || response.data?.detail === 'step_up_required') {
      return Promise.reject(error);
    }

    try {
      refreshing = refreshing || refreshSession();
      const token = await refreshing;
      config._retried = true;
      config.headers.Authorization = `Bearer ${token}`;
      return client(config);
    } catch {
      clearSession();
      if (window.location.pathname !== '/login') window.location.href = '/login';
      return Promise.reject(error);
    } finally {
      refreshing = null;
    }
  }
);

export default client;

// Turns an API error into a message for the user. Server problems (backend stopped, proxy
// error, crash) must never be shown as "wrong password", so they get their own message.
export const describeError = (err, fallback = 'Something went wrong. Try again.') => {
  const res = err?.response;
  if (!res || res.status >= 500) {
    return 'Cannot reach the API server. Make sure the backend is running (uvicorn app.main:app --port 8000).';
  }
  if (res.status === 429) return 'Too many attempts. Wait a minute and try again.';
  const detail = res.data?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) return detail.map((d) => `${d.loc?.at(-1)}: ${d.msg}`).join('; ');
  return fallback;
};
