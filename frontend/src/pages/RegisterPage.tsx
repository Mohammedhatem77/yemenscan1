import React, { useState } from 'react';
import { CheckCircle2, Eye, EyeOff, Languages, Loader2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { YemScanLogo } from '../components/common/YemScanLogo';
import { sanitizeText } from '../utils/security';
import { registerWithBackend } from '../services/yemscanApi';
import { useLanguage } from '../i18n';

interface RegisterPageProps {
  onGoToLogin: () => void;
  onAccountCreated: (fullName: string, username: string) => void;
}

export const RegisterPage: React.FC<RegisterPageProps> = ({
  onGoToLogin,
  onAccountCreated,
}) => {
  const { isAr, toggleLanguage, tr } = useLanguage();
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const passwordStrength =
    password.length === 0
      ? null
      : password.length >= 10 && /[A-Z]/.test(password) && /\d/.test(password)
      ? { label: 'Strong', color: 'text-[#10B981]' }
      : password.length >= 8
      ? { label: 'Moderate', color: 'text-[#EAB308]' }
      : { label: 'Advisory: min 8 chars recommended', color: 'text-[#F87171]' };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;

    const cleanName = sanitizeText(fullName);
    const cleanUser = sanitizeText(username).toLowerCase();
    const cleanEmail = sanitizeText(email).toLowerCase();
    const nextFieldErrors: Record<string, string> = {};

    if (!cleanName || cleanName.length < 2) {
      nextFieldErrors.fullName = 'Full Name is required (at least 2 characters).';
    }
    if (!/^[a-z0-9_-]{3,50}$/.test(cleanUser)) {
      nextFieldErrors.username = 'Username must be 3–50 characters (letters, digits, _, -).';
    }
    if (cleanEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleanEmail)) {
      nextFieldErrors.email = 'Enter a valid email format.';
    }
    if (!password) {
      nextFieldErrors.password = 'Password is required.';
    }
    if (password !== confirmPassword) {
      nextFieldErrors.confirmPassword = 'Confirm Password does not match Password.';
    }

    if (Object.keys(nextFieldErrors).length > 0) {
      setFieldErrors(nextFieldErrors);
      return;
    }

    setSubmitting(true);
    setFieldErrors({});
    setErrorMsg(null);

    try {
      const effectiveEmail = cleanEmail || `${cleanUser}@yemscan.local`;
      await registerWithBackend(cleanUser, effectiveEmail, password, cleanName);
      onAccountCreated(cleanName, cleanUser);
      setPassword('');
      setConfirmPassword('');
      setSuccessMsg('Account created successfully. Redirecting to Log In...');
      // Spec p.5: Do NOT auto-login after registration; transition user to Log In
      window.setTimeout(() => {
        onGoToLogin();
      }, 1300);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Service Unavailable';
      setErrorMsg(
        msg === 'Failed to fetch'
          ? 'Service Unavailable: Backend registration API unreachable.'
          : msg
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="min-h-screen flex flex-col justify-between text-white relative overflow-hidden bg-[#090D16]"
      style={{
        backgroundImage:
          'radial-gradient(circle at 50% 22%, rgba(6, 182, 212, 0.12), transparent 58%), linear-gradient(rgba(30, 41, 59, 0.28) 1px, transparent 1px), linear-gradient(90deg, rgba(30, 41, 59, 0.28) 1px, transparent 1px)',
        backgroundSize: '100% 100%, 40px 40px, 40px 40px',
      }}
    >
      {/* Top Header */}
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
            {tr('Authorized Scope Policy', 'سياسة النطاق المصرح')}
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

      {/* Centered Create Account Bento Card */}
      <main className="flex-1 flex items-center justify-center p-4">
        <div className="w-full max-w-[430px] bento-card p-7 border-[#1E293B]">
          <div className="text-center mb-4">
            <h1 className="text-2xl font-bold text-white tracking-tight">
              {tr('Create Account', 'إنشاء حساب جديد')}
            </h1>
            <p className="text-xs text-slate-400 mt-1.5">
              {tr(
                'Register a personal User workspace account on YemScan.',
                'أنشئ حساب باحث أمني جديد للوصول إلى مساحة العمل في YemScan.'
              )}
            </p>
          </div>

          {/* Authorized Scope Notice (Spec p.5) */}
          <div className="mb-4 p-2.5 rounded-lg bg-[#0D1321] border border-[#1E293B] text-[11px] text-slate-300 flex items-start gap-2">
            <ShieldCheck className="w-4 h-4 text-[#06B6D4] shrink-0 mt-0.5" />
            <span>
              {tr(
                'Use YemScan strictly on external domains and web assets for which you hold explicit authorization.',
                'يُستخدم نظام YemScan حصريًا على النطاقات وأصول الويب الخارجية التي تملك تصريحًا رسميًا لفحصها.'
              )}
            </span>
          </div>

          {errorMsg && (
            <div className="mb-4 p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/35 text-red-200 text-xs flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 text-[#EF4444] shrink-0 mt-0.5" />
              <span>{errorMsg}</span>
            </div>
          )}

          {successMsg && (
            <div className="mb-4 p-3 rounded-lg bg-[#10B981]/15 border border-[#10B981]/40 text-emerald-200 text-xs flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 text-[#10B981] shrink-0 mt-0.5" />
              <span>{successMsg}</span>
            </div>
          )}

          {/* No Role Selector, No Admin Key, No Encryption Key Fields per Spec p.5 */}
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
                  setFieldErrors((p) => ({ ...p, fullName: '' }));
                }}
                placeholder="Enter your full name"
                className="w-full px-3.5 py-2 text-sm rounded-lg bg-[#090D16] border border-[#1E293B] text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
              />
              {fieldErrors.fullName && (
                <p className="mt-1 text-[11px] text-[#F87171]">{fieldErrors.fullName}</p>
              )}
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
                  setFieldErrors((p) => ({ ...p, username: '' }));
                }}
                placeholder="Choose a unique login username"
                className="w-full px-3.5 py-2 text-sm rounded-lg bg-[#090D16] border border-[#1E293B] text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
              />
              {fieldErrors.username && (
                <p className="mt-1 text-[11px] text-[#F87171]">{fieldErrors.username}</p>
              )}
            </div>

            <div>
              <label htmlFor="reg-email" className="block text-xs font-medium text-slate-200 mb-1">
                Contact Email <span className="text-slate-500 font-normal">(API schema)</span>
              </label>
              <input
                id="reg-email"
                type="email"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  setFieldErrors((p) => ({ ...p, email: '' }));
                }}
                placeholder="researcher@organization.ye"
                className="w-full px-3.5 py-2 text-sm rounded-lg bg-[#090D16] border border-[#1E293B] text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
              />
              {fieldErrors.email && (
                <p className="mt-1 text-[11px] text-[#F87171]">{fieldErrors.email}</p>
              )}
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label htmlFor="reg-password" className="text-xs font-medium text-slate-200">
                  Password
                </label>
                {passwordStrength && (
                  <span className={`text-[10.5px] font-semibold ${passwordStrength.color}`}>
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
                    setFieldErrors((p) => ({ ...p, password: '' }));
                  }}
                  placeholder="Create a strong password"
                  className="w-full px-3.5 py-2 pr-10 text-sm rounded-lg bg-[#090D16] border border-[#1E293B] text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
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
              {fieldErrors.password && (
                <p className="mt-1 text-[11px] text-[#F87171]">{fieldErrors.password}</p>
              )}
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
                    setFieldErrors((p) => ({ ...p, confirmPassword: '' }));
                  }}
                  placeholder="Re-enter your password"
                  className="w-full px-3.5 py-2 pr-10 text-sm rounded-lg bg-[#090D16] border border-[#1E293B] text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
                />
                <button
                  type="button"
                  onClick={() => setShowConfirm((s) => !s)}
                  aria-label={showConfirm ? 'Hide Confirm Password' : 'Show Confirm Password'}
                  className="absolute top-2.5 right-3 text-slate-400 hover:text-slate-200"
                >
                  {showConfirm ? <Eye className="w-4 h-4" /> : <EyeOff className="w-4 h-4" />}
                </button>
              </div>
              {fieldErrors.confirmPassword && (
                <p className="mt-1 text-[11px] text-[#F87171]">{fieldErrors.confirmPassword}</p>
              )}
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2.5 text-sm font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 rounded-lg flex items-center justify-center gap-2 shadow-[0_0_20px_rgba(59,130,246,0.25)] transition-all mt-2"
            >
              {submitting && <Loader2 className="w-4 h-4 animate-spin" />}
              <span>{submitting ? 'Creating Account...' : 'Create Account'}</span>
            </button>
          </form>

          <div className="mt-4 pt-3.5 border-t border-[#1E293B] text-center text-xs text-slate-400">
            Already have an account?{' '}
            <button
              type="button"
              onClick={onGoToLogin}
              className="text-[#38BDF8] hover:text-white font-semibold transition-colors"
            >
              Back to Log In
            </button>
          </div>
        </div>
      </main>

      <footer className="py-3 text-center text-[11px] text-slate-500 border-t border-[#1E293B]/50 bg-[#0B101C]/60">
        Argon2id Server-Side Hashing • Default Role Assigned by Server • No Browser Secret Storage
      </footer>
    </div>
  );
};
