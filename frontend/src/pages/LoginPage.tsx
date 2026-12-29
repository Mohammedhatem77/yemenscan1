import React, { useEffect, useState } from 'react';
import { Eye, EyeOff, Languages, Loader2, ShieldAlert } from 'lucide-react';
import { YemScanLogo } from '../components/common/YemScanLogo';
import { sanitizeText } from '../utils/security';
import { AuthUser } from '../types/yemscan';
import { loginWithBackend, mapBackendUserToAuthUser } from '../services/yemscanApi';
import { useLanguage } from '../i18n';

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
  const { isAr, toggleLanguage, tr } = useLanguage();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [failedAttempts, setFailedAttempts] = useState(0);
  const [lockSeconds, setLockSeconds] = useState(0);
  const [errorState, setErrorState] = useState<string | null>(
    sessionExpiredNotice
      ? 'Your session has expired. Active background scans continue undisturbed; please log in again.'
      : null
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
      setErrorState('Invalid Input: Please enter both your username and password.');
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
        setErrorState('Too Many Attempts: Sign-in temporarily locked for 30s.');
      } else if (msg === 'Failed to fetch') {
        setErrorState('Service Unavailable: Unable to reach the YemScan authentication service.');
      } else {
        setErrorState(
          msg.toLowerCase().includes('disabled')
            ? 'Account Disabled: Contact a System Administrator.'
            : 'Invalid Credentials: Username or password is incorrect.'
        );
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="min-h-screen flex flex-col justify-between text-white relative overflow-hidden bg-[#090D16]"
      style={{
        backgroundImage:
          'radial-gradient(circle at 50% 24%, rgba(59, 130, 246, 0.13), transparent 58%), linear-gradient(rgba(30, 41, 59, 0.28) 1px, transparent 1px), linear-gradient(90deg, rgba(30, 41, 59, 0.28) 1px, transparent 1px)',
        backgroundSize: '100% 100%, 40px 40px, 40px 40px',
      }}
    >
      {/* Standalone Top Header (No Sidebar before authentication per Spec p.4) */}
      <header className="w-full h-[58px] px-6 border-b border-[#1E293B] bg-[#0B101C]/90 backdrop-blur-xs flex items-center justify-between">
        <YemScanLogo
          size={32}
          tagline={tr(
            'External Attack Surface & Vulnerability Assessment Platform',
            'منصة تقييم وفحص سطح الهجوم والثغرات للويب اليمني'
          )}
        />
        <div className="flex items-center gap-3">
          <span className="text-xs font-mono text-slate-400 hidden sm:inline">
            {tr('Authorized Scope Assessment', 'فحص النطاقات المصرح بها فقط')}
          </span>
          <button
            type="button"
            onClick={toggleLanguage}
            className="px-2.5 py-1.5 rounded-lg bg-[#111827] hover:bg-[#162033] border border-[#1E293B] text-xs font-semibold text-slate-200 inline-flex items-center gap-1.5"
          >
            <Languages className="w-3.5 h-3.5 text-[#38BDF8]" />
            <span>{isAr ? 'EN' : 'العربية'}</span>
          </button>
        </div>
      </header>

      {/* Centered Bento Login Card */}
      <main className="flex-1 flex items-center justify-center p-4">
        <div className="w-full max-w-[410px] bento-card p-7 border-[#1E293B]">
          <div className="text-center mb-6">
            <h1 className="text-2xl font-bold text-white tracking-tight">
              {tr('Log In', 'تسجيل الدخول')}
            </h1>
            <p className="text-xs text-slate-400 mt-1.5">
              {tr(
                'Sign in with your registered YemScan username to access your workspace.',
                'سجّل الدخول باسم المستخدم المسجل في YemScan للوصول إلى مساحة عملك.'
              )}
            </p>
          </div>

          {errorState && (
            <div className="mb-4 p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/35 text-red-200 text-xs flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 text-[#EF4444] shrink-0 mt-0.5" />
              <span>{errorState}</span>
            </div>
          )}

          {/* Single Form: Username + Password + Show/Hide (No Role Selector, No Remember Me, No Forgot Password per Spec p.4) */}
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="login-username" className="block text-xs font-medium text-slate-200 mb-1.5">
                {tr('Username', 'اسم المستخدم')}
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
                placeholder={tr('Enter your registered username', 'أدخل اسم المستخدم المسجل')}
                className="w-full px-3.5 py-2.5 text-sm rounded-lg bg-[#090D16] border border-[#1E293B] text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6] transition-colors"
              />
            </div>

            <div>
              <label htmlFor="login-password" className="block text-xs font-medium text-slate-200 mb-1.5">
                {tr('Password', 'كلمة المرور')}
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
                  placeholder={tr('Enter your password', 'أدخل كلمة المرور')}
                  className="w-full px-3.5 py-2.5 pe-10 text-sm rounded-lg bg-[#090D16] border border-[#1E293B] text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6] transition-colors"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((s) => !s)}
                  aria-label={showPassword ? 'Hide Password' : 'Show Password'}
                  className={`absolute top-2.5 ${isAr ? 'left-3' : 'right-3'} text-slate-400 hover:text-slate-200`}
                >
                  {showPassword ? <Eye className="w-4 h-4" /> : <EyeOff className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting || lockSeconds > 0}
              className="w-full py-2.5 text-sm font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 rounded-lg flex items-center justify-center gap-2 shadow-[0_0_20px_rgba(59,130,246,0.28)] transition-all"
            >
              {submitting && <Loader2 className="w-4 h-4 animate-spin" />}
              <span>
                {submitting ? tr('Signing In...', 'جاري الدخول...') : tr('Log In', 'تسجيل الدخول')}
              </span>
            </button>
          </form>

          <div className="mt-5 pt-4 border-t border-[#1E293B] text-center text-xs text-slate-400">
            {tr("Don't have an account?", 'ليس لديك حساب؟')}{' '}
            <button
              type="button"
              onClick={onGoToRegister}
              className="text-[#38BDF8] hover:text-white font-semibold transition-colors"
            >
              {tr('Create Account', 'إنشاء حساب جديد')}
            </button>
          </div>
        </div>
      </main>

      <footer className="py-3 text-center text-[11px] text-slate-500 border-t border-[#1E293B]/50 bg-[#0B101C]/60">
        YemScan Security Platform • Server-Managed Sessions • Authorized External Targets Only
      </footer>
    </div>
  );
};
