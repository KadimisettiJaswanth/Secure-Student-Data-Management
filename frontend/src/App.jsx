import React, { Suspense, lazy } from 'react';
import { Routes, Route, Navigate, Outlet } from 'react-router-dom';
import Layout from './components/Layout';
import ProtectedRoute from './components/ProtectedRoute';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import Health from './pages/Health';
import Accounts from './pages/Accounts';
import Records from './pages/Records';
import Audit from './pages/Audit';
import MyData from './pages/MyData';
import Requests from './pages/Requests';
import Policies from './pages/Policies';
// Charts (recharts) load only when the security centre is opened
const Security = lazy(() => import('./pages/Security'));
import { ROLES } from './utils/constants';

const WithLayout = () => (
  <Layout>
    <Outlet />
  </Layout>
);

export const App = () => {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<WithLayout />}>
        {/* Public so the setup can be checked before anyone can sign in */}
        <Route path="/status" element={<Health />} />
        <Route element={<ProtectedRoute />}>
          <Route path="/" element={<Dashboard />} />
          <Route path="/records" element={<Records />} />
          <Route path="/policies" element={<Policies />} />
        </Route>
        <Route element={<ProtectedRoute allowedRoles={[ROLES.STUDENT]} />}>
          <Route path="/my-data" element={<MyData />} />
        </Route>
        <Route element={<ProtectedRoute allowedRoles={[ROLES.FACULTY, ROLES.ADVISOR, ROLES.EXAM_CELL]} />}>
          <Route path="/requests" element={<Requests />} />
        </Route>
        <Route element={<ProtectedRoute allowedRoles={[ROLES.ADMIN]} />}>
          <Route path="/accounts" element={<Accounts />} />
          <Route path="/audit" element={<Audit />} />
          <Route path="/security" element={<Suspense fallback={<p className="text-sm text-slate-500">Loading…</p>}><Security /></Suspense>} />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
};

export default App;
