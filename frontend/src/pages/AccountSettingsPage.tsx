import React, { useEffect, useState } from 'react';
import { CheckCircle2, Eye, EyeOff, Lock, LogOut, ShieldAlert, ShieldCheck, UserCog } from 'lucide-react';
import { AuthUser } from '../types/yemscan';
import { sanitizeText } from '../utils/security';
import { changeMyPassword, updateMyProfile } from '../services/yemscanApi';
import { useLanguage } from '../i18n';

interface AccountSettingsPageProps {
  user: AuthUser;
  onProfileUpdated: (updated: AuthUser) => void;
  onPasswordChanged: (message: string) => void;
  onLogout: () => void;
  onLogoutAll: () => void;
}

export const AccountSettingsPage: React.FC<AccountSettingsPageProps> = ({
  user,
  onProfileUpdated,
  onPasswordChanged,
  onLogout,
  onLogoutAll,
}) => {
  const { tr } = useLanguage();
  const [tab, setTab] = useState<'profile' | 'security'>('profile');
  const [fullName, setFullName] = useState(user.fullName);
  const [email, setEmail] = useState(user.email || '');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNew, setShowNew] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [savingProfile, setSavingProfile] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    setFullName(user.fullName);
    setEmail(user.email || '');
  }, [user.fullName, user.email]);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (savingProfile) return;
    const clean = sanitizeText(fullName);
    if (!clean || clean.length < 2) {
      setErrorMsg('Validation Error: Full Name must be at least 2 characters.');
      return;
    }
    setSavingProfile(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const updated = await updateMyProfile(clean, email.trim() || undefined);
      onProfileUpdated(updated);
      setStatusMsg('Profile saved to server successfully.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save profile changes.');
    } finally {
      setSavingProfile(false);
    }
  };

  const handleSavePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (savingPassword) return;
    if (!currentPassword) {
      setErrorMsg('Validation Error: Current Password is required.');
      return;
    }
    if (newPassword.length < 8) {
      setErrorMsg('Validation Error: New Password must meet server policy (at least 8 characters).');
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg('Validation Error: New Password and Confirm New Password do not match.');
      return;
    }
    setSavingPassword(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await changeMyPassword(currentPassword, newPassword, confirmPassword);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      onPasswordChanged(
        res.message || 'Password updated and all active sessions invalidated. Please log in again.'
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to change password.');
    } finally {
      setSavingPassword(false);
    }
  };

  return (
    <div className="space-y-4 max-w-2xl">
      <div>
        <h1 className="text-lg font-bold text-white flex items-center gap-2">
          <UserCog className="w-5 h-5 text-[#38BDF8]" />
          <span>{tr('Account Settings', 'إعدادات الحساب')}</span>
        </h1>
        <p className="text-xs text-slate-400">
          {tr(
            'Personal profile, password security, and session control',
            'الملف الشخصي وأمان كلمة المرور والتحكم بالجلسة'
          )}
        </p>
      </div>

      {/* Tabs: Profile & Security (Spec p.19) */}
      <div className="flex items-center gap-2 border-b border-[#1E293B] pb-2.5">
        <button
          type="button"
          onClick={() => {
            setTab('profile');
            setStatusMsg(null);
            setErrorMsg(null);
          }}
          className={`px-3.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors ${
            tab === 'profile'
              ? 'bg-[#152238] text-white border-[#3B82F6]/45'
              : 'bg-[#111827] border-[#1E293B] text-slate-400 hover:text-slate-200'
          }`}
        >
          {tr('Profile', 'الملف الشخصي')}
        </button>
        <button
          type="button"
          onClick={() => {
            setTab('security');
            setStatusMsg(null);
            setErrorMsg(null);
          }}
          className={`px-3.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors ${
            tab === 'security'
              ? 'bg-[#152238] text-white border-[#3B82F6]/45'
              : 'bg-[#111827] border-[#1E293B] text-slate-400 hover:text-slate-200'
          }`}
        >
          {tr('Security', 'الأمان')}
        </button>
      </div>

      {statusMsg && (
        <div className="p-3 rounded-lg bg-[#10B981]/15 border border-[#10B981]/35 text-[#34D399] text-xs flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}

      {errorMsg && (
        <div className="p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/35 text-red-200 text-xs flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-[#EF4444] shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* TAB 1: PROFILE */}
      {tab === 'profile' && (
        <form onSubmit={(e) => void handleSaveProfile(e)} className="bento-card p-5 space-y-4 text-xs">
          <div>
            <label htmlFor="acc-fullname" className="block font-semibold text-slate-200 mb-1.5">
              {tr('Full Name', 'الاسم الكامل')}
            </label>
            <input
              id="acc-fullname"
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full px-3.5 py-2 bg-[#090D16] border border-[#1E293B] rounded-lg text-white focus:outline-none focus:border-[#3B82F6]"
            />
          </div>

          <div>
            <label htmlFor="acc-email" className="block font-semibold text-slate-200 mb-1.5">
              {tr('Email Address', 'البريد الإلكتروني')}
            </label>
            <input
              id="acc-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full px-3.5 py-2 bg-[#090D16] border border-[#1E293B] rounded-lg text-white focus:outline-none focus:border-[#3B82F6]"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
            <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-lg">
              <div className="text-slate-400 text-[11px]">{tr('Username (Read-Only)', 'اسم المستخدم (للقراءة فقط)')}</div>
              <div className="tabular-tech font-semibold text-white mt-0.5">{user.username}</div>
            </div>

            <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-lg">
              <div className="text-slate-400 text-[11px]">{tr('Role (Server-Assigned)', 'الدور الوظيفي')}</div>
              <div className="font-semibold text-[#38BDF8] mt-0.5">
                {user.role === 'admin' ? 'System Administrator' : 'User'}
              </div>
            </div>

            <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-lg">
              <div className="text-slate-400 text-[11px]">{tr('Account Status', 'حالة الحساب')}</div>
              <div className="font-semibold text-[#10B981] mt-0.5">{user.status}</div>
            </div>

            <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-lg">
              <div className="text-slate-400 text-[11px]">{tr('Created At', 'تاريخ الإنشاء')}</div>
              <div className="tabular-tech text-slate-300 mt-0.5">
                {user.createdAt || 'Server Managed'}
              </div>
            </div>
          </div>

          <div className="flex gap-2.5 pt-2 border-t border-[#1E293B]">
            <button
              type="submit"
              disabled={savingProfile}
              className="px-4 py-2 font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 rounded-lg transition-colors"
            >
              {savingProfile ? 'Saving...' : 'Save Changes'}
            </button>
            <button
              type="button"
              disabled={savingProfile}
              onClick={() => {
                setFullName(user.fullName);
                setEmail(user.email || '');
                setErrorMsg(null);
                setStatusMsg(null);
              }}
              className="px-4 py-2 font-semibold text-slate-300 bg-[#0D1321] border border-[#1E293B] rounded-lg hover:text-white disabled:opacity-50"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {/* TAB 2: SECURITY */}
      {tab === 'security' && (
        <div className="space-y-4">
          <form onSubmit={(e) => void handleSavePassword(e)} className="bento-card p-5 space-y-3.5 text-xs">
            <div className="font-bold text-sm text-white flex items-center gap-2 pb-2 border-b border-[#1E293B]">
              <Lock className="w-4 h-4 text-[#38BDF8]" />
              <span>{tr('Change Password', 'تغيير كلمة المرور')}</span>
            </div>

            <div>
              <label className="block font-semibold text-slate-300 mb-1">Current Password</label>
              <div className="relative">
                <input
                  type={showCurrent ? 'text' : 'password'}
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  autoComplete="current-password"
                  className="w-full px-3.5 py-2 pr-9 bg-[#090D16] border border-[#1E293B] rounded-lg text-white focus:outline-none focus:border-[#3B82F6]"
                />
                <button
                  type="button"
                  onClick={() => setShowCurrent((s) => !s)}
                  aria-label="Toggle Current Password Visibility"
                  className="absolute top-2 right-2.5 text-slate-400 hover:text-white"
                >
                  {showCurrent ? <Eye className="w-4 h-4" /> : <EyeOff className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <div>
              <label className="block font-semibold text-slate-300 mb-1">New Password</label>
              <div className="relative">
                <input
                  type={showNew ? 'text' : 'password'}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="new-password"
                  className="w-full px-3.5 py-2 pr-9 bg-[#090D16] border border-[#1E293B] rounded-lg text-white focus:outline-none focus:border-[#3B82F6]"
                />
                <button
                  type="button"
                  onClick={() => setShowNew((s) => !s)}
                  aria-label="Toggle New Password Visibility"
                  className="absolute top-2 right-2.5 text-slate-400 hover:text-white"
                >
                  {showNew ? <Eye className="w-4 h-4" /> : <EyeOff className="w-4 h-4" />}
                </button>
              </div>
              <p className="text-[11px] text-slate-400 mt-1">
                At least 8 characters with uppercase, lowercase, digit, and special character. Changing your password revokes all active sessions across all devices.
              </p>
            </div>

            <div>
              <label className="block font-semibold text-slate-300 mb-1">
                Confirm New Password
              </label>
              <div className="relative">
                <input
                  type={showConfirm ? 'text' : 'password'}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  autoComplete="new-password"
                  className="w-full px-3.5 py-2 pr-9 bg-[#090D16] border border-[#1E293B] rounded-lg text-white focus:outline-none focus:border-[#3B82F6]"
                />
                <button
                  type="button"
                  onClick={() => setShowConfirm((s) => !s)}
                  aria-label="Toggle Confirm New Password Visibility"
                  className="absolute top-2 right-2.5 text-slate-400 hover:text-white"
                >
                  {showConfirm ? <Eye className="w-4 h-4" /> : <EyeOff className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <div className="pt-1">
              <button
                type="submit"
                disabled={savingPassword}
                className="px-4 py-2 font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 rounded-lg transition-colors"
              >
                {savingPassword ? 'Updating Password...' : 'Save Password'}
              </button>
            </div>
          </form>

          {/* Session Management */}
          <div className="bento-card p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div>
              <div className="font-bold text-white">{tr('Session Management', 'إدارة الجلسات')}</div>
              <div className="text-slate-400 mt-0.5">
                End your current session or revoke all active sessions across all devices. Running scans continue in the background.
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onLogoutAll}
                className="px-3 py-2 font-semibold text-slate-300 bg-[#0D1321] border border-[#1E293B] hover:text-white hover:border-[#3B82F6]/40 rounded-lg transition-colors"
              >
                Log Out All Devices
              </button>
              <button
                type="button"
                onClick={onLogout}
                className="px-3.5 py-2 font-semibold text-[#F87171] border border-[#EF4444]/35 bg-[#EF4444]/10 hover:bg-[#EF4444]/20 rounded-lg flex items-center gap-1.5 shrink-0 transition-colors"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Log Out</span>
              </button>
            </div>
          </div>

          {/* Privacy Information (Spec p.19) */}
          <div className="bento-card p-4 bg-[#0D1321] text-xs flex items-start gap-2.5">
            <ShieldCheck className="w-4 h-4 text-[#10B981] shrink-0 mt-0.5" />
            <div className="text-slate-300 leading-relaxed">
              <strong>Privacy Information:</strong> Your account strictly accesses only its own scans, assets, findings, analyses, and reports. Sensitive raw outputs and reports are protected server-side under the platform encryption policy; no encryption keys (KEK / DEK), hashes, or session tokens are exposed in the user interface.
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
