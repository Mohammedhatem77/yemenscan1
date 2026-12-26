import React, { useState } from 'react';
import { CheckCircle2, Eye, EyeOff, Loader2, ShieldAlert } from 'lucide-react';
import { YemScanLogo } from '../components/common/YemScanLogo';
import { sanitizeText } from '../utils/security';
import { registerWithBackend } from '../services/yemscanApi';

interface RegisterPageProps {
  onGoToLogin: () => void;
  onAccountCreated: (fullName: string, username: string) => void;
}

export const RegisterPage: React.FC<RegisterPageProps> = ({
  onGoToLogin,
  onAccountCreated,
}) => {
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const passwordStrength =
    password.length === 0
      ? null
      : password.length >= 10 && /[A-Z]/.test(password) && /\d/.test(password)
      ? { label: 'Strong', color: 'text-emerald-400' }
      : password.length >= 8
      ? { label: 'Moderate', color: 'text-amber-400' }
      : { label: 'Weak (min 8 chars)', color: 'text-red-400' };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;

    const cleanName = sanitizeText(fullName);
    const cleanUser = sanitizeText(username).toLowerCase();
    const cleanEmail = sanitizeText(email).toLowerCase();

    if (!cleanName || cleanName.length < 2) {
      setErrorMsg('Please enter your full name.');
      return;
    }
    if (!/^[a-z0-9_-]{3,50}$/.test(cleanUser)) {
      setErrorMsg('Username must be 3–50 characters (alphanumeric, _, -).');
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleanEmail)) {
      setErrorMsg('Please enter a valid email address.');
      return;
    }
    if (password.length < 8) {
      setErrorMsg('Password must be at least 8 characters according to server policy.');
      return;
    }
    if (password !== confirmPassword) {
      setErrorMsg('Password and Confirm Password do not match.');
      return;
    }

    setSubmitting(true);
    setErrorMsg(null);

    try {
      await registerWithBackend(cleanUser, cleanEmail, password, cleanName);
      onAccountCreated(cleanName, cleanUser);
      setPassword('');
      setConfirmPassword('');
      setSuccessMsg('Account created successfully. Redirecting to Log In...');
      window.setTimeout(() => {
        onGoToLogin();
      }, 1200);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Service Unavailable';
      setErrorMsg(msg === 'Failed to fetch' ? 'Service Unavailable: Backend API unreachable.' : msg);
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
          Authorized Scope &amp; Responsible Scanning Policy
        </span>
      </header>

      {/* Centered Create Account Card */}
      <main className="flex-1 flex items-center justify-center p-4">
        <div
          className="w-full max-w-[400px] rounded-[10px] bg-[#131C2E]/95 border border-[#2563EB]/45 p-7"
          style={{ boxShadow: '0 0 36px rgba(37, 99, 235, 0.14)' }}
        >
          <div className="text-center mb-5">
            <h1 className="text-2xl font-bold text-white tracking-tight">Create Account</h1>
            <p className="text-xs text-slate-400 mt-1.5">
              Create your YemScan account. Use this platform only on authorized external targets.
            </p>
          </div>

          {errorMsg && (
            <div className="mb-4 p-3 rounded-[6px] bg-red-950/60 border border-red-500/40 text-red-200 text-xs flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
              <span>{errorMsg}</span>
            </div>
          )}

          {successMsg && (
            <div className="mb-4 p-3 rounded-[6px] bg-emerald-950/60 border border-emerald-500/40 text-emerald-200 text-xs flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <span>{successMsg}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-3">
            <div>
              <label htmlFor="reg-fullname" className="block text-xs font-medium text-slate-200 mb-1">
                Full Name
              </label>
              <input
                id="reg-fullname"
                type="text"
                value={fullName}
                onChange={(e) => {
                  setFullName(e.target.value);
                  setErrorMsg(null);
                }}
                placeholder="Enter your full name"
                className="w-full px-3.5 py-2 text-sm rounded-[6px] bg-[#0B111E] border border-slate-700/80 text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
              />
            </div>

            <div>
              <label htmlFor="reg-username" className="block text-xs font-medium text-slate-200 mb-1">
                Username
              </label>
              <input
                id="reg-username"
                type="text"
                value={username}
                onChange={(e) => {
                  setUsername(e.target.value);
                  setErrorMsg(null);
                }}
                placeholder="Choose a username"
                className="w-full px-3.5 py-2 text-sm rounded-[6px] bg-[#0B111E] border border-slate-700/80 text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
              />
            </div>

            <div>
              <label htmlFor="reg-email" className="block text-xs font-medium text-slate-200 mb-1">
                Email
              </label>
              <input
                id="reg-email"
                type="email"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  setErrorMsg(null);
                }}
                placeholder="name@organization.ye"
                className="w-full px-3.5 py-2 text-sm rounded-[6px] bg-[#0B111E] border border-slate-700/80 text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label htmlFor="reg-password" className="text-xs font-medium text-slate-200">
                  Password
                </label>
                {passwordStrength && (
                  <span className={`text-[10px] font-semibold ${passwordStrength.color}`}>
                    {passwordStrength.label}
                  </span>
                )}
              </div>
              <div className="relative">
                <input
                  id="reg-password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    setErrorMsg(null);
                  }}
                  placeholder="Create a password"
                  className="w-full px-3.5 py-2 pe-10 text-sm rounded-[6px] bg-[#0B111E] border border-slate-700/80 text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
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

            <div>
              <label htmlFor="reg-confirm" className="block text-xs font-medium text-slate-200 mb-1">
                Confirm Password
              </label>
              <div className="relative">
                <input
                  id="reg-confirm"
                  type={showConfirm ? 'text' : 'password'}
                  value={confirmPassword}
                  onChange={(e) => {
                    setConfirmPassword(e.target.value);
                    setErrorMsg(null);
                  }}
                  placeholder="Re-enter your password"
                  className="w-full px-3.5 py-2 pe-10 text-sm rounded-[6px] bg-[#0B111E] border border-slate-700/80 text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
                />
                <button
                  type="button"
                  onClick={() => setShowConfirm((s) => !s)}
                  aria-label={showConfirm ? 'Hide Password' : 'Show Password'}
                  className="absolute top-2.5 right-3 text-slate-400 hover:text-slate-200"
                >
                  {showConfirm ? <Eye className="w-4 h-4" /> : <EyeOff className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2.5 text-sm font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 rounded-[6px] flex items-center justify-center gap-2 transition-colors mt-2"
            >
              {submitting && <Loader2 className="w-4 h-4 animate-spin" />}
              <span>{submitting ? 'Creating Account...' : 'Create Account'}</span>
            </button>
          </form>

          <div className="mt-4 text-center text-xs text-slate-400">
            Already have an account?{' '}
            <button
              type="button"
              onClick={onGoToLogin}
              className="text-[#3B82F6] hover:text-blue-400 font-medium"
            >
              Log In
            </button>
          </div>
        </div>
      </main>

      <footer className="py-3 text-center text-[11px] text-slate-500">
        Passwords processed server-side with Argon2id • No secrets stored in browser storage
      </footer>
    </div>
  );
};
