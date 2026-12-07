import React from 'react';

// Shows a message instead of a blank page if a screen crashes while rendering
export class ErrorBoundary extends React.Component {
  state = { error: null };

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    console.error('Screen crashed:', error, info.componentStack);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="min-h-screen flex items-center justify-center px-4">
        <div className="clay-card max-w-md w-full p-7">
          <h1 className="text-lg font-semibold">Something went wrong</h1>
          <p className="mt-2 text-sm text-slate-600">
            This page could not be displayed. Reload to try again; if it keeps happening, the
            browser console has the details.
          </p>
          <pre className="mt-4 text-xs bg-rose-50 rounded-xl p-3 overflow-x-auto text-rose-700">
            {String(this.state.error?.message || this.state.error)}
          </pre>
          <button
            onClick={() => window.location.reload()}
            className="clay-button mt-5"
          >
            Reload
          </button>
        </div>
      </div>
    );
  }
}

export default ErrorBoundary;
