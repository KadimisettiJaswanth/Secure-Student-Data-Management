import React, { createContext, useContext, useState } from 'react';
import client, { saveSession, clearSession } from '../api/client';

const AuthContext = createContext(null);

const loadUser = () => {
  try {
    return JSON.parse(localStorage.getItem('user'));
  } catch {
    return null;
  }
};

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(loadUser);

  // `session` is the response from /auth/mfa/verify or /auth/mfa/enable
  const login = (session) => {
    saveSession(session);
    setUser(session.user);
  };

  const logout = () => {
    const refresh_token = localStorage.getItem('refresh_token');
    if (refresh_token) {
      client.post('/auth/logout', { refresh_token }).catch(() => {});
    }
    clearSession();
    setUser(null);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        isAuthenticated: !!user && !!localStorage.getItem('access_token'),
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
