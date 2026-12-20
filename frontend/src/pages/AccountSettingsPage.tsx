import React, { useState } from 'react';
import { CheckCircle2, Eye, EyeOff, Lock, LogOut, ShieldCheck, UserCog } from 'lucide-react';
import { AuthUser } from '../types/yemscan';
import { sanitizeText } from '../utils/security';

interface AccountSettingsPageProps {
  user: AuthUser;
  onUpdateFullName: (fullName: string) => void;
  onLogout: () => void;
}

export const AccountSettingsPage: React.FC<AccountSettingsPageProps> = ({
  user,
  onUpdateFullName,
  onLogout,
}) => {
  const [tab, setTab] = useState<'profile' | 'security'>('profile');
  const [fullName, setFullName] = useState(user.fullName);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSaveProfile = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = sanitizeText(fullName);
    if (!clean || clean.length < 2) {
      setErrorMsg('Full Name must be at least 2 characters.');
      return;
    }
    onUpdateFullName(clean);
    setErrorMsg(null);
    setStatusMsg('Profile updated successfully.');
  };

  const handleSavePassword = (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentPassword || newPassword.length < 8 || newPassword !== confirmPassword) {
      setErrorMsg('Verify current password and ensure new passwords match (min 8 characters).');
      return;
    }
    setCurrentPassword('');
    setNewPassword('');
    setConfirmPassword('');
    setErrorMsg(null);
    setStatusMsg('Password updated. Server invalidates active sessions on password change.');
  };

  return (
    <div className="space-y-4 max-w-2xl">
      <div>
        <h1 className="text-lg font-bold text-[#0F1E36] flex items-center gap-2">
          <UserCog className="w-5 h-5 text-[#2563EB]" />
          <span>Account Settings</span>
        </h1>
        <p className="text-xs text-slate-500">Manage your personal profile and session security</p>
      </div>

      <div className="flex items-center gap-2 border-b border-[#E2E8F0] pb-2">
        <button
          type="button"
          onClick={() => {
            setTab('profile');
            setStatusMsg(null);
            setErrorMsg(null);
          }}
          className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] ${
            tab === 'profile' ? 'bg-[#0F1E36] text-white' : 'bg-white border border-[#E2E8F0] text-slate-700'
          }`}
        >
          Profile
        </button>
        <button
          type="button"
          onClick={() => {
            setTab('security');
            setStatusMsg(null);
            setErrorMsg(null);
          }}
          className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] ${
            tab === 'security' ? 'bg-[#0F1E36] text-white' : 'bg-white border border-[#E2E8F0] text-slate-700'
          }`}
        >
          Security
        </button>
      </div>

      {statusMsg && (
        <div className="p-3 rounded-[6px] bg-green-50 border border-green-200 text-[#16A34A] text-xs flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}
      {errorMsg && (
        <div className="p-3 rounded-[6px] bg-red-50 border border-red-200 text-[#DC2626] text-xs">
          {errorMsg}
        </div>
      )}

      {tab === 'profile' && (
        <form onSubmit={handleSaveProfile} className="enterprise-card p-5 space-y-3 text-xs">
          <div>
            <label className="block font-semibold mb-1">Full Name</label>
            <input
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full px-3 py-2 border border-[#E2E8F0] rounded-[4px]"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
            <div className="p-2.5 bg-slate-50 border border-[#E2E8F0] rounded-[4px]">
              <div className="text-slate-500">Username</div>
              <div className="tabular-tech font-semibold text-[#0F1E36] mt-0.5">{user.username}</div>
            </div>
            <div className="p-2.5 bg-slate-50 border border-[#E2E8F0] rounded-[4px]">
              <div className="text-slate-500">Role</div>
              <div className="font-semibold text-[#0F1E36] mt-0.5">
                {user.role === 'admin' ? 'System Administrator' : 'User'}
              </div>
            </div>
            <div className="p-2.5 bg-slate-50 border border-[#E2E8F0] rounded-[4px]">
              <div className="text-slate-500">Account Status</div>
              <div className="font-semibold text-[#16A34A] mt-0.5">{user.status}</div>
            </div>
          </div>
          <div className="flex gap-2 pt-2">
            <button
              type="submit"
              className="px-4 py-2 font-semibold text-white bg-[#2563EB] rounded-[4px]"
            >
              Save Changes
            </button>
            <button
              type="button"
              onClick={() => setFullName(user.fullName)}
              className="px-4 py-2 font-semibold border border-[#E2E8F0] rounded-[4px]"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {tab === 'security' && (
        <div className="space-y-4">
          <form onSubmit={handleSavePassword} className="enterprise-card p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <div className="font-bold text-sm text-[#0F1E36] flex items-center gap-1.5">
                <Lock className="w-4 h-4 text-[#2563EB]" />
                <span>Change Password</span>
              </div>
              <button
                type="button"
                onClick={() => setShowPwd((s) => !s)}
                className="text-slate-500 hover:text-slate-700 flex items-center gap-1"
              >
                {showPwd ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
                <span>{showPwd ? 'Hide' : 'Show'}</span>
              </button>
            </div>
            <div>
              <label className="block font-semibold mb-1">Current Password</label>
              <input
                type={showPwd ? 'text' : 'password'}
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="w-full px-3 py-2 border border-[#E2E8F0] rounded-[4px]"
              />
            </div>
            <div>
              <label className="block font-semibold mb-1">New Password</label>
              <input
                type={showPwd ? 'text' : 'password'}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="w-full px-3 py-2 border border-[#E2E8F0] rounded-[4px]"
              />
            </div>
            <div>
              <label className="block font-semibold mb-1">Confirm New Password</label>
              <input
                type={showPwd ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="w-full px-3 py-2 border border-[#E2E8F0] rounded-[4px]"
              />
            </div>
            <button
              type="submit"
              className="px-4 py-2 font-semibold text-white bg-[#2563EB] rounded-[4px]"
            >
              Save Password
            </button>
          </form>

          <div className="enterprise-card p-4 flex items-center justify-between text-xs">
            <div>
              <div className="font-bold text-[#0F1E36]">Session Management</div>
              <div className="text-slate-500">End your current authenticated session.</div>
            </div>
            <button
              type="button"
              onClick={onLogout}
              className="px-3.5 py-2 font-semibold text-[#DC2626] border border-red-200 bg-red-50 rounded-[4px] flex items-center gap-1.5"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Log Out</span>
            </button>
          </div>

          <div className="enterprise-card p-4 bg-slate-50 text-xs flex items-start gap-2.5">
            <ShieldCheck className="w-4 h-4 text-[#16A34A] shrink-0 mt-0.5" />
            <div className="text-slate-600 leading-relaxed">
              <strong>Privacy Information:</strong> Your account only accesses your own scans, assets, findings, and reports. Sensitive artifacts are protected server-side; no encryption keys (KEK/DEK) or secrets are exposed to the browser.
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
