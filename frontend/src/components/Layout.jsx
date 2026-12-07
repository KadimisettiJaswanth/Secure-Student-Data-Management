import React from 'react';
import { NavLink, Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';
import { APP_NAME, ROLES, ROLE_LABELS } from '../utils/constants';

// Only pages that exist are listed. `roles` limits a tab to those roles.
const NAV_ITEMS = [
  { name: 'Dashboard', path: '/' },
  { name: 'Records', path: '/records' },
  { name: 'My data', path: '/my-data', roles: [ROLES.STUDENT] },
  { name: 'Requests', path: '/requests', roles: [ROLES.FACULTY, ROLES.ADVISOR, ROLES.EXAM_CELL] },
  { name: 'Security', path: '/security', roles: [ROLES.ADMIN] },
  { name: 'Audit', path: '/audit', roles: [ROLES.ADMIN] },
  { name: 'Policies', path: '/policies' },
  { name: 'Accounts', path: '/accounts', roles: [ROLES.ADMIN] },
  { name: 'System status', path: '/status' },
];

export const Layout = ({ children }) => {
  const { user, isAuthenticated, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  const navItems = NAV_ITEMS.filter((item) => !item.roles || item.roles.includes(user?.role));

  return (
    <div className="min-h-screen flex flex-col bg-gradient-to-br from-indigo-50 via-[#eef1fb] to-sky-50">
      <header className="sticky top-0 z-10 px-4 sm:px-6 pt-4">
        <div className="clay-panel max-w-6xl mx-auto px-4 sm:px-5 py-3 flex flex-wrap items-center justify-between gap-3">
          <Link to="/" className="flex items-center gap-2.5 font-semibold text-slate-800">
            <span className="clay-button !w-8 !py-0 h-8 !rounded-xl flex items-center justify-center text-xs font-bold">
              SR
            </span>
            {APP_NAME}
          </Link>

          {isAuthenticated && (
            <nav className="order-last sm:order-none w-full sm:w-auto flex gap-1 overflow-x-auto">
              {navItems.map((item) => (
                <NavLink
                  key={item.path}
                  to={item.path}
                  end
                  className={({ isActive }) =>
                    `px-3.5 py-1.5 rounded-xl text-sm whitespace-nowrap transition ${
                      isActive
                        ? 'bg-indigo-100 text-indigo-700 font-semibold shadow-[inset_2px_2px_5px_rgba(99,102,241,0.18)]'
                        : 'text-slate-500 hover:text-slate-800'
                    }`
                  }
                >
                  {item.name}
                </NavLink>
              ))}
            </nav>
          )}

          {isAuthenticated ? (
            <div className="flex items-center gap-3 text-sm">
              <span className="text-slate-600 hidden md:inline">
                {user?.name} · <span className="text-indigo-600">{ROLE_LABELS[user?.role] || user?.role}</span>
              </span>
              <button onClick={handleLogout} className="clay-chip !py-1.5">
                Sign out
              </button>
            </div>
          ) : (
            <Link to="/login" className="clay-chip !py-1.5">
              Sign in
            </Link>
          )}
        </div>
      </header>

      <main className="flex-1 w-full max-w-6xl mx-auto px-4 sm:px-6 py-8">{children}</main>
    </div>
  );
};

export default Layout;
