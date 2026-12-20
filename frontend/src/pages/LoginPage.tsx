import React, { useEffect, useState } from 'react';
import { Eye, EyeOff, Loader2, ShieldAlert } from 'lucide-react';
import { YemScanLogo } from '../components/common/YemScanLogo';
import { sanitizeText } from '../utils/security';
import { AuthUser } from '../types/yemscan';
import { loginWithBackend, mapBackendUserToAuthUser } from '../services/yemscanApi';

interface LoginPageProps {
  onLoginSuccess: (user: AuthUser) => void;
  onGoToRegister: () => void;
  sessionExpiredNotice?: boolean;
}

export const LoginPage: React.FC<LoginPageProps> = ({
  onLoginSuccess,
  onGoToRegister,
  sessionExpiredNotice = false,
}) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [failedAttempts, setFailedAttempts] = useState(0);
  const [lockSeconds, setLockSeconds] = useState(0);
  const [errorState, setErrorState] = useState<string | null>(
    sessionExpiredNotice ? 'Your session has expired. Please log in again.' : null
  );

  useEffect(() => {
    if (lockSeconds <= 0) return;
    const tmr = window.setInterval(() => {
      setLockSeconds((s) => (s > 0 ? s - 1 : 0));
    }, 1000);
    return () => window.clearInterval(tmr);
  }, [lockSeconds]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;

    if (lockSeconds > 0) {
      setErrorState(`Too many attempts. Please wait ${lockSeconds}s before trying again.`);
      return;
    }

    const cleanUser = sanitizeText(username);
    if (!cleanUser || !password) {
      setErrorState('Please enter both your username and password.');
      return;
    }

    setSubmitting(true);
    setErrorState(null);

    try {
      const resp = await loginWithBackend(cleanUser, password);
      setPassword('');
      setFailedAttempts(0);
      onLoginSuccess(mapBackendUserToAuthUser(resp.user));
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Service Unavailable';
      const nextFails = failedAttempts + 1;
      setFailedAttempts(nextFails);
      if (nextFails >= 5) {
        setLockSeconds(30);
        setFailedAttempts(0);
        setErrorState('Too many failed attempts. Login temporarily locked for 30s.');
      } else {
        setErrorState(msg === 'Failed to fetch' ? 'Service Unavailable: Backend API unreachable.' : msg);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="min-h-screen flex flex-col justify-between text-white relative overflow-hidden"
      style={{
        backgroundColor: '#0B111E',
        backgroundImage:
          'radial-gradient(circle at 50% 25%, rgba(37, 99, 235, 0.16), transparent 60%), linear-gradient(rgba(30, 58, 138, 0.14) 1px, transparent 1px), linear-gradient(90deg, rgba(30, 58, 138, 0.14) 1px, transparent 1px)',
        backgroundSize: '100% 100%, 42px 42px, 42px 42px',
      }}
    >
      {/* Top Header */}
      <header className="w-full h-14 px-6 border-b border-white/10 bg-[#080D18]/80 backdrop-blur-sm flex items-center justify-between">
        <YemScanLogo size={28} />
        <span className="text-xs text-slate-400 hidden sm:inline">
          External Attack Surface &amp; Vulnerability Management
        </span>
      </header>

      {/* Centered Login Card */}
      <main className="flex-1 flex items-center justify-center p-4">
        <div
          className="w-full max-w-[400px] rounded-[10px] bg-[#131C2E]/95 border border-[#2563EB]/45 p-7"
          style={{ boxShadow: '0 0 36px rgba(37, 99, 235, 0.14)' }}
        >
          <div className="text-center mb-6">
            <h1 className="text-2xl font-bold text-white tracking-tight">Log In</h1>
            <p className="text-xs text-slate-400 mt-1.5">Log in to your YemScan account.</p>
          </div>

          {errorState && (
            <div className="mb-4 p-3 rounded-[6px] bg-red-950/60 border border-red-500/40 text-red-200 text-xs flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
              <span>{errorState}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="login-username" className="block text-xs font-medium text-slate-200 mb-1.5">
                Username
              </label>
              <input
                id="login-username"
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => {
                  setUsername(e.target.value);
                  setErrorState(null);
                }}
                placeholder="Enter your username"
                className="w-full px-3.5 py-2.5 text-sm rounded-[6px] bg-[#0B111E] border border-slate-700/80 text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
              />
            </div>

            <div>
              <label htmlFor="login-password" className="block text-xs font-medium text-slate-200 mb-1.5">
                Password
              </label>
              <div className="relative">
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    setErrorState(null);
                  }}
                  placeholder="Enter your password"
                  className="w-full px-3.5 py-2.5 pe-10 text-sm rounded-[6px] bg-[#0B111E] border border-slate-700/80 text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((s) => !s)}
                  aria-label={showPassword ? 'Hide Password' : 'Show Password'}
                  className="absolute top-2.5 right-3 text-slate-400 hover:text-slate-200"
                >
                  {showPassword ? <Eye className="w-4 h-4" /> : <EyeOff className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting || lockSeconds > 0}
              className="w-full py-2.5 text-sm font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 rounded-[6px] flex items-center justify-center gap-2 transition-colors"
            >
              {submitting && <Loader2 className="w-4 h-4 animate-spin" />}
              <span>{submitting ? 'Signing In...' : 'Log In'}</span>
            </button>
          </form>

          <div className="mt-5 text-center text-xs text-slate-400">
            Don&apos;t have an account?{' '}
            <button
              type="button"
              onClick={onGoToRegister}
              className="text-[#3B82F6] hover:text-blue-400 font-medium"
            >
              Create Account
            </button>
          </div>
        </div>
      </main>

      <footer className="py-3 text-center text-[11px] text-slate-500">
        YemScan Security Platform • Authorized External Assessment Only
      </footer>
    </div>
  );
};
