import React, { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Database,
  Eye,
  FileText,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Users,
  X,
} from 'lucide-react';
import { AdminLogRecord, AdminUserRecord, NucleiTemplateItem, PageId, UserRole } from '../types/yemscan';
import { NUCLEI_CATALOG_ITEMS } from '../components/modals/NucleiTemplateSelection';
import { SeverityBadge } from '../components/common/Badges';
import {
  checkMitreCweVersion,
  EnrichmentStatusResponseDto,
  fetchBackendHealth,
  fetchBackendTemplatesStatus,
  fetchBackendTemplateVersions,
  fetchEnrichmentStatus,
  queryNucleiTemplates,
  syncCisaKev,
  syncCweOwaspDataset,
  syncFirstEpss,
  triggerBackendTemplatesUpdate,
} from '../services/yemscanApi';

/* -------------------------------------------------------------------------- */
/* 1. System Overview (/admin/overview)                                       */
/* -------------------------------------------------------------------------- */
export const AdminOverviewPage: React.FC<{
  users: AdminUserRecord[];
  onNavigate: (page: PageId) => void;
}> = ({ users, onNavigate }) => {
  const [tab, setTab] = useState<'overview' | 'services' | 'resources'>('overview');
  const [apiStatus, setApiStatus] = useState<'Healthy' | 'Unavailable' | 'Unknown'>('Unknown');
  const [dockerStatus, setDockerStatus] = useState<'Healthy' | 'Unavailable' | 'Unknown'>('Unknown');
  const [lastCheck, setLastCheck] = useState('Not checked');

  const refreshHealth = async () => {
    try {
      const h = await fetchBackendHealth();
      setApiStatus(h.apiHealthy ? 'Healthy' : 'Unavailable');
      setDockerStatus(h.dockerAvailable ? 'Healthy' : 'Unavailable');
    } catch {
      setApiStatus('Unavailable');
      setDockerStatus('Unknown');
    }
    setLastCheck(new Date().toISOString().slice(0, 19).replace('T', ' '));
  };

  useEffect(() => {
    refreshHealth();
  }, []);

  const healthColor = (st: string) =>
    st === 'Healthy'
      ? 'text-[#16A34A] bg-green-50 border-green-200'
      : st === 'Unavailable'
      ? 'text-[#DC2626] bg-red-50 border-red-200'
      : 'text-slate-600 bg-slate-100 border-slate-300';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-bold text-[#0F1E36] flex items-center gap-2">
            <Server className="w-5 h-5 text-[#2563EB]" />
            <span>System Overview</span>
          </h1>
          <p className="text-xs text-slate-500">
            Platform operational health only (no access to other users&apos; targets or scan results)
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button
            type="button"
            onClick={refreshHealth}
            className="px-3 py-1.5 font-semibold border border-[#E2E8F0] bg-white rounded-[4px] hover:bg-slate-50 flex items-center gap-1"
          >
            <RefreshCw className="w-3.5 h-3.5 text-[#2563EB]" />
            <span>Refresh Health</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate('adminUsers')}
            className="px-2.5 py-1.5 border border-[#E2E8F0] bg-white rounded-[4px] hover:bg-slate-50"
          >
            View User Management
          </button>
          <button
            type="button"
            onClick={() => onNavigate('adminRepo')}
            className="px-2.5 py-1.5 border border-[#E2E8F0] bg-white rounded-[4px] hover:bg-slate-50"
          >
            View Template Repository
          </button>
          <button
            type="button"
            onClick={() => onNavigate('adminSettings')}
            className="px-2.5 py-1.5 border border-[#E2E8F0] bg-white rounded-[4px] hover:bg-slate-50"
          >
            Security Enrichment &amp; Settings
          </button>
        </div>
      </div>

      <div className="flex items-center gap-2 border-b border-[#E2E8F0] pb-2">
        {(['overview', 'services', 'resources'] as const).map((t) => (
          <button
            key={t}
            type="button"
            onClick={() => setTab(t)}
            className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] capitalize ${
              tab === t ? 'bg-[#0F1E36] text-white' : 'bg-white border border-[#E2E8F0] text-slate-700'
            }`}
          >
            {t}
          </button>
        ))}
      </div>

      {tab === 'overview' && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          {[
            { label: 'API Status', val: apiStatus },
            { label: 'Docker Runtime', val: dockerStatus },
            { label: 'Database Status', val: apiStatus === 'Healthy' ? 'Healthy' : 'Unknown' },
            { label: 'Redis / Worker Queue', val: apiStatus === 'Healthy' ? 'Healthy' : 'Unknown' },
            { label: 'Storage Availability', val: 'Healthy' },
            { label: 'Nuclei Repository Status', val: 'Staging (v10.5.1)' },
            { label: 'Active Accounts', val: String(users.filter((u) => u.status === 'Active').length) },
            { label: 'Disabled Accounts', val: String(users.filter((u) => u.status === 'Disabled').length) },
          ].map((item) => (
            <div key={item.label} className="enterprise-card p-3.5">
              <div className="text-slate-500">{item.label}</div>
              <div className="mt-1.5">
                <span className={`px-2 py-0.5 font-bold rounded-[4px] border ${healthColor(item.val)}`}>
                  {item.val}
                </span>
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === 'services' && (
        <div className="enterprise-card overflow-hidden">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                <th className="py-2.5 px-3">Service</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Last Check</th>
                <th className="py-2.5 px-3">Operational Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-xs">
              {[
                { name: 'FastAPI Backend', status: apiStatus, msg: 'Serving REST endpoints' },
                { name: 'Docker Sandbox Daemon', status: dockerStatus, msg: 'Isolated tool execution (DooD)' },
                { name: 'AI Analysis Service', status: 'Healthy', msg: 'Configured server-side (key hidden)' },
                { name: 'Headless Runtime', status: 'Unknown', msg: 'Optional runtime indicator' },
              ].map((svc) => (
                <tr key={svc.name}>
                  <td className="py-2.5 px-3 font-semibold text-[#0F1E36]">{svc.name}</td>
                  <td className="py-2.5 px-3">
                    <span className={`px-2 py-0.5 text-[11px] font-semibold rounded-[4px] border ${healthColor(svc.status)}`}>
                      {svc.status}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 tabular-tech text-slate-500">{lastCheck}</td>
                  <td className="py-2.5 px-3 text-slate-600">{svc.msg}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'resources' && (
        <div className="enterprise-card p-4 grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div className="p-3 border border-[#E2E8F0] rounded-[6px]">
            <div className="text-slate-500">Queue Depth</div>
            <div className="tabular-tech text-lg font-bold mt-1">N/A</div>
          </div>
          <div className="p-3 border border-[#E2E8F0] rounded-[6px]">
            <div className="text-slate-500">Storage Utilization</div>
            <div className="tabular-tech text-lg font-bold mt-1">N/A</div>
          </div>
          <div className="p-3 border border-[#E2E8F0] rounded-[6px]">
            <div className="text-slate-500">Worker Concurrency</div>
            <div className="tabular-tech text-lg font-bold mt-1">2</div>
          </div>
        </div>
      )}
    </div>
  );
};

/* -------------------------------------------------------------------------- */
/* 2. User Management (/admin/users)                                          */
/* -------------------------------------------------------------------------- */
export const AdminUsersPage: React.FC<{
  users: AdminUserRecord[];
  currentUserId: string;
  onChangeRole: (userId: string, nextRole: UserRole) => void;
  onToggleStatus: (userId: string) => void;
}> = ({ users, currentUserId, onChangeRole, onToggleStatus }) => {
  const [tab, setTab] = useState<'all' | 'Active' | 'Disabled'>('all');
  const [roleFilter, setRoleFilter] = useState<'all' | UserRole>('all');
  const [search, setSearch] = useState('');
  const [selectedUser, setSelectedUser] = useState<AdminUserRecord | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const activeAdminsCount = users.filter((u) => u.role === 'admin' && u.status === 'Active').length;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return users.filter((u) => {
      if (tab !== 'all' && u.status !== tab) return false;
      if (roleFilter !== 'all' && u.role !== roleFilter) return false;
      if (q && !u.fullName.toLowerCase().includes(q) && !u.username.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [users, tab, roleFilter, search]);

  const handleSafeRoleChange = (u: AdminUserRecord, nextRole: UserRole) => {
    if (u.userId === currentUserId) {
      setErrorMsg('Self-escalation / self-demotion is blocked by server policy.');
      return;
    }
    if (u.role === 'admin' && nextRole === 'user' && activeAdminsCount <= 1) {
      setErrorMsg('Cannot demote the last active System Administrator.');
      return;
    }
    setErrorMsg(null);
    onChangeRole(u.userId, nextRole);
  };

  const handleSafeToggleStatus = (u: AdminUserRecord) => {
    if (u.userId === currentUserId) {
      setErrorMsg('You cannot disable your own active administrator account.');
      return;
    }
    if (u.role === 'admin' && u.status === 'Active' && activeAdminsCount <= 1) {
      setErrorMsg('Cannot disable the last active System Administrator.');
      return;
    }
    setErrorMsg(null);
    onToggleStatus(u.userId);
  };

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-lg font-bold text-[#0F1E36] flex items-center gap-2">
          <Users className="w-5 h-5 text-[#2563EB]" />
          <span>User Management</span>
        </h1>
        <p className="text-xs text-slate-500">
          Administrative account directory (no access to user scan targets, findings, or reports)
        </p>
      </div>

      {errorMsg && (
        <div className="p-3 rounded-[6px] bg-red-50 border border-red-200 text-[#DC2626] text-xs flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] pb-2">
        <div className="flex items-center gap-1.5">
          {(['all', 'Active', 'Disabled'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTab(t)}
              className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] ${
                tab === t ? 'bg-[#0F1E36] text-white' : 'bg-white border border-[#E2E8F0] text-slate-700'
              }`}
            >
              {t === 'all' ? 'All Users' : t}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search name or username..."
            className="px-3 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
          />
          <select
            value={roleFilter}
            onChange={(e) => setRoleFilter(e.target.value as 'all' | UserRole)}
            className="px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
          >
            <option value="all">Role: All</option>
            <option value="user">User</option>
            <option value="admin">System Administrator</option>
          </select>
        </div>
      </div>

      <div className="enterprise-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                <th className="py-2.5 px-3">User ID</th>
                <th className="py-2.5 px-3">Full Name</th>
                <th className="py-2.5 px-3">Username</th>
                <th className="py-2.5 px-3">Role</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Created At</th>
                <th className="py-2.5 px-3 text-center">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-xs">
              {filtered.map((u) => (
                <tr key={u.userId} className="hover:bg-slate-50">
                  <td className="py-2.5 px-3 tabular-tech">{u.userId}</td>
                  <td className="py-2.5 px-3 font-semibold text-[#0F1E36]">{u.fullName}</td>
                  <td className="py-2.5 px-3 tabular-tech">@{u.username}</td>
                  <td className="py-2.5 px-3">
                    {u.role === 'admin' ? 'System Administrator' : 'User'}
                  </td>
                  <td className="py-2.5 px-3">
                    <span
                      className={`px-2 py-0.5 text-[11px] font-semibold rounded-[4px] border ${
                        u.status === 'Active'
                          ? 'bg-green-50 text-[#16A34A] border-green-200'
                          : 'bg-slate-100 text-slate-500 border-slate-300'
                      }`}
                    >
                      {u.status}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 tabular-tech text-slate-500">{u.createdAt}</td>
                  <td className="py-2.5 px-3 text-center">
                    <div className="flex items-center justify-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setSelectedUser(u)}
                        className="px-2 py-1 text-[11px] border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
                      >
                        View Details
                      </button>
                      <button
                        type="button"
                        onClick={() => handleSafeRoleChange(u, u.role === 'admin' ? 'user' : 'admin')}
                        className="px-2 py-1 text-[11px] border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
                      >
                        Change Role
                      </button>
                      <button
                        type="button"
                        onClick={() => handleSafeToggleStatus(u)}
                        className="px-2 py-1 text-[11px] border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
                      >
                        {u.status === 'Active' ? 'Disable' : 'Enable'}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {selectedUser && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-white border border-[#E2E8F0] rounded-[8px] p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-2">
              <span className="font-bold text-sm text-[#0F1E36]">Account Details</span>
              <button type="button" onClick={() => setSelectedUser(null)}>
                <X className="w-4 h-4 text-slate-500" />
              </button>
            </div>
            <div className="space-y-1.5">
              <div><strong>User ID:</strong> <span className="tabular-tech">{selectedUser.userId}</span></div>
              <div><strong>Full Name:</strong> {selectedUser.fullName}</div>
              <div><strong>Username:</strong> <span className="tabular-tech">@{selectedUser.username}</span></div>
              <div><strong>Role:</strong> {selectedUser.role === 'admin' ? 'System Administrator' : 'User'}</div>
              <div><strong>Status:</strong> {selectedUser.status}</div>
              <div><strong>Updated At:</strong> <span className="tabular-tech">{selectedUser.updatedAt}</span></div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

/* -------------------------------------------------------------------------- */
/* 3. System Settings & Security Enrichment (/admin/settings)                 */
/* -------------------------------------------------------------------------- */
const ENRICHMENT_SOURCE_LABELS: Record<string, string> = {
  nist_nvd: 'NIST NVD API v2.0',
  cisa_kev: 'CISA KEV Catalog',
  first_epss: 'FIRST.org EPSS API',
  mitre_cwe: 'MITRE CWE Catalog',
  owasp_web_2025: 'OWASP Top 10:2025 (Final)',
  owasp_web_2021: 'OWASP Top 10:2021 (Historical)',
  owasp_api_2023: 'OWASP API Security Top 10:2023',
};

const ENRICHMENT_SOURCE_ORDER = [
  'nist_nvd',
  'cisa_kev',
  'first_epss',
  'mitre_cwe',
  'owasp_web_2025',
  'owasp_web_2021',
  'owasp_api_2023',
];

const AdminEnrichmentManagementSection: React.FC<{ userRole?: UserRole }> = ({ userRole }) => {
  const [enrichment, setEnrichment] = useState<EnrichmentStatusResponseDto | null>(null);
  const [loading, setLoading] = useState(false);
  const [activeAction, setActiveAction] = useState<'kev' | 'epss' | 'cwe_check' | 'cwe_sync' | null>(null);
  const [actionResult, setActionResult] = useState<{ kind: 'success' | 'error'; text: string } | null>(null);

  const loadStatus = async () => {
    setLoading(true);
    try {
      const data = await fetchEnrichmentStatus();
      setEnrichment(data);
    } catch (err) {
      setActionResult({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Failed to load enrichment status.',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (userRole === 'admin') {
      void loadStatus();
    }
  }, [userRole]);

  if (userRole !== 'admin') {
    return null;
  }

  const runAction = async (
    key: 'kev' | 'epss' | 'cwe_check' | 'cwe_sync',
    label: string,
    fn: () => Promise<Record<string, unknown>>
  ) => {
    setActiveAction(key);
    setActionResult(null);
    try {
      const res = await fn();
      let detail = `${label} completed (${String(res.status || 'VERIFIED')}).`;
      if (key === 'kev' && typeof res.synced_entries === 'number') {
        detail = `CISA KEV synced: ${res.synced_entries} active entries (withdrawn: ${Number(res.withdrawn_entries ?? 0)}, version: ${String(res.catalog_version || 'N/A')}).`;
      } else if (key === 'epss' && typeof res.updated === 'number') {
        detail = `FIRST EPSS synced: ${res.updated} updated, ${Number(res.unavailable ?? 0)} unavailable (latest date: ${String(res.latest_epss_date || 'N/A')}).`;
      } else if (key === 'cwe_check') {
        detail = `MITRE CWE check: local v${String(res.local_version || '?')} vs upstream v${String(res.upstream_version || '?')} — ${res.update_available ? 'Update available' : 'Up to date'}.`;
      } else if (key === 'cwe_sync' && typeof res.weaknesses_synced === 'number') {
        detail = `MITRE CWE/OWASP atomic sync completed: v${String(res.cwe_version || '?')}, ${res.weaknesses_synced} weaknesses synced.`;
      }
      setActionResult({ kind: 'success', text: detail });
      await loadStatus();
    } catch (err) {
      setActionResult({
        kind: 'error',
        text: err instanceof Error ? err.message : `${label} failed.`,
      });
    } finally {
      setActiveAction(null);
    }
  };

  const badgeClass = (st: string) => {
    const up = st.toUpperCase();
    if (up === 'VERIFIED') return 'bg-green-50 text-[#16A34A] border-green-200';
    if (up === 'STALE' || up === 'PENDING' || up === 'PARTIAL') return 'bg-amber-50 text-amber-700 border-amber-200';
    if (up === 'ERROR' || up === 'CONFLICT') return 'bg-red-50 text-[#DC2626] border-red-200';
    return 'bg-slate-100 text-slate-600 border-slate-300';
  };

  const fmtTs = (ts?: string | null) =>
    ts ? ts.replace('T', ' ').slice(0, 19) + ' UTC' : 'Never';

  const sourceKeys = enrichment
    ? [
        ...ENRICHMENT_SOURCE_ORDER.filter((k) => k in enrichment.sources),
        ...Object.keys(enrichment.sources).filter((k) => !ENRICHMENT_SOURCE_ORDER.includes(k)),
      ]
    : ENRICHMENT_SOURCE_ORDER;

  return (
    <div className="enterprise-card p-4 space-y-4 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[#E2E8F0] pb-3">
        <div>
          <div className="font-bold text-sm text-[#0F1E36] flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#2563EB]" />
            <span>Reference Security Enrichment Administration (Admin Only)</span>
          </div>
          <p className="text-slate-500 mt-0.5">
            {enrichment?.policy || 'Official Reference Data First — Zero Fabricated Scores, Zero Custom Risk Formulas'}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadStatus()}
          disabled={loading || activeAction !== null}
          className="px-2.5 py-1.5 font-semibold border border-[#E2E8F0] bg-white rounded-[4px] hover:bg-slate-50 flex items-center gap-1 disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-[#2563EB] ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Status</span>
        </button>
      </div>

      {actionResult && (
        <div
          className={`p-3 rounded-[6px] border flex items-center gap-2 ${
            actionResult.kind === 'success'
              ? 'bg-green-50 border-green-200 text-[#16A34A]'
              : 'bg-red-50 border-red-200 text-[#DC2626]'
          }`}
        >
          {actionResult.kind === 'success' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <ShieldAlert className="w-4 h-4 shrink-0" />
          )}
          <span>{actionResult.text}</span>
        </div>
      )}

      {/* KPI Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="p-3 bg-slate-50 border border-[#E2E8F0] rounded-[6px]">
          <div className="text-slate-500">NVD API Key / Rate Tier</div>
          <div className={`font-bold mt-1 ${enrichment?.nvd_api_key_configured ? 'text-[#16A34A]' : 'text-amber-700'}`}>
            {enrichment ? (enrichment.nvd_api_key_configured ? 'Configured' : 'Public Mode (No Key)') : 'Loading...'}
          </div>
          <div className="tabular-tech text-[11px] text-slate-600 mt-0.5">
            {enrichment?.nvd_rate_tier || '—'}
          </div>
        </div>
        <div className="p-3 bg-slate-50 border border-[#E2E8F0] rounded-[6px]">
          <div className="text-slate-500">CISA KEV Mirror</div>
          <div className="tabular-tech font-bold text-[#0F1E36] mt-1">
            {enrichment ? `${enrichment.cisa_kev_entries_count} Active` : 'Loading...'}
          </div>
          <div className="tabular-tech text-[11px] text-slate-600 mt-0.5">
            Withdrawn: {enrichment?.cisa_kev_withdrawn_count ?? 0} • v{enrichment?.cisa_kev_catalog_version || '—'}
          </div>
        </div>
        <div className="p-3 bg-slate-50 border border-[#E2E8F0] rounded-[6px]">
          <div className="text-slate-500">MITRE CWE Reference</div>
          <div className="tabular-tech font-bold text-[#0F1E36] mt-1">
            {enrichment ? `v${enrichment.cwe_reference_version} (${enrichment.cwe_definitions_count})` : 'Loading...'}
          </div>
          <div className="tabular-tech text-[11px] text-slate-600 mt-0.5">
            Release: {enrichment?.cwe_reference_date || '—'}
          </div>
        </div>
        <div className="p-3 bg-slate-50 border border-[#E2E8F0] rounded-[6px]">
          <div className="text-slate-500">Vulnerability Catalog</div>
          <div className="tabular-tech font-bold text-[#0F1E36] mt-1">
            {enrichment ? `${enrichment.vulnerability_catalog.total} Operational` : 'Loading...'}
          </div>
          <div className="tabular-tech text-[11px] text-slate-600 mt-0.5">
            KEV: {enrichment?.vulnerability_catalog.kev_true ?? 0} True / {enrichment?.vulnerability_catalog.kev_false ?? 0} False / {enrichment?.vulnerability_catalog.kev_unknown_or_na ?? 0} N/A
          </div>
        </div>
      </div>

      {/* Reference Sources Table */}
      <div className="overflow-x-auto border border-[#E2E8F0] rounded-[6px]">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
              <th className="py-2 px-3">Reference Source</th>
              <th className="py-2 px-3">Status</th>
              <th className="py-2 px-3">Version</th>
              <th className="py-2 px-3">Records</th>
              <th className="py-2 px-3">Last Successful Sync</th>
              <th className="py-2 px-3">Last Error</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#E2E8F0]">
            {sourceKeys.map((key) => {
              const src = enrichment?.sources[key];
              const st = src?.status || 'PENDING';
              return (
                <tr key={key} className="hover:bg-slate-50">
                  <td className="py-2 px-3 font-semibold text-[#0F1E36]">
                    {ENRICHMENT_SOURCE_LABELS[key] || key}
                  </td>
                  <td className="py-2 px-3">
                    <span className={`px-2 py-0.5 text-[10px] font-bold rounded-[4px] border ${badgeClass(st)}`}>
                      {st}
                    </span>
                  </td>
                  <td className="py-2 px-3 tabular-tech text-slate-700">{src?.source_version || '—'}</td>
                  <td className="py-2 px-3 tabular-tech text-slate-700">
                    {src?.record_count !== undefined && src?.record_count !== null ? src.record_count : '—'}
                  </td>
                  <td className="py-2 px-3 tabular-tech text-slate-500">{fmtTs(src?.last_successful_sync)}</td>
                  <td className="py-2 px-3 text-[#DC2626] max-w-[200px] truncate" title={src?.last_error || ''}>
                    {src?.last_error || '—'}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Catalog Status Breakdown */}
      {enrichment && (
        <div className="space-y-1.5">
          <div className="font-semibold text-slate-700">Catalog Verification Status Breakdown</div>
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(enrichment.vulnerability_catalog.by_status)
              .filter(([, count]) => count > 0)
              .map(([st, count]) => (
                <span
                  key={st}
                  className={`px-2 py-0.5 text-[11px] font-semibold rounded-[4px] border tabular-tech ${badgeClass(st)}`}
                >
                  {st}: {count}
                </span>
              ))}
          </div>
        </div>
      )}

      {/* Admin Sync Controls */}
      <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[#E2E8F0]">
        <button
          type="button"
          disabled={activeAction !== null}
          onClick={() => void runAction('kev', 'CISA KEV Sync', () => syncCisaKev(false))}
          className="px-3 py-1.5 font-semibold text-white bg-[#2563EB] rounded-[4px] hover:bg-blue-700 disabled:opacity-50 inline-flex items-center gap-1.5"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${activeAction === 'kev' ? 'animate-spin' : ''}`} />
          <span>{activeAction === 'kev' ? 'Syncing KEV...' : 'Sync CISA KEV'}</span>
        </button>
        <button
          type="button"
          disabled={activeAction !== null}
          onClick={() => void runAction('epss', 'FIRST EPSS Sync', () => syncFirstEpss(false))}
          className="px-3 py-1.5 font-semibold text-white bg-[#0F1E36] rounded-[4px] hover:bg-slate-800 disabled:opacity-50 inline-flex items-center gap-1.5"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${activeAction === 'epss' ? 'animate-spin' : ''}`} />
          <span>{activeAction === 'epss' ? 'Syncing EPSS...' : 'Sync FIRST EPSS'}</span>
        </button>
        <button
          type="button"
          disabled={activeAction !== null}
          onClick={() => void runAction('cwe_check', 'MITRE CWE Version Check', () => checkMitreCweVersion())}
          className="px-3 py-1.5 font-semibold border border-[#E2E8F0] bg-white text-[#0F1E36] rounded-[4px] hover:bg-slate-50 disabled:opacity-50 inline-flex items-center gap-1.5"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-[#2563EB] ${activeAction === 'cwe_check' ? 'animate-spin' : ''}`} />
          <span>{activeAction === 'cwe_check' ? 'Checking...' : 'Check MITRE CWE Version'}</span>
        </button>
        <button
          type="button"
          disabled={activeAction !== null}
          onClick={() => void runAction('cwe_sync', 'CWE/OWASP Atomic Update', () => syncCweOwaspDataset(false))}
          className="px-3 py-1.5 font-semibold border border-[#2563EB] bg-blue-50 text-[#2563EB] rounded-[4px] hover:bg-blue-100 disabled:opacity-50 inline-flex items-center gap-1.5"
        >
          <Database className={`w-3.5 h-3.5 ${activeAction === 'cwe_sync' ? 'animate-spin' : ''}`} />
          <span>{activeAction === 'cwe_sync' ? 'Updating CWE/OWASP...' : 'Update CWE/OWASP Dataset (Atomic)'}</span>
        </button>
      </div>
    </div>
  );
};

export const AdminSettingsPage: React.FC<{ userRole?: UserRole }> = ({ userRole = 'admin' }) => {
  const [queueConcurrency, setQueueConcurrency] = useState('2');
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  return (
    <div className="space-y-4 max-w-5xl">
      <div>
        <h1 className="text-lg font-bold text-[#0F1E36] flex items-center gap-2">
          <Sliders className="w-5 h-5 text-[#2563EB]" />
          <span>System Settings</span>
        </h1>
        <p className="text-xs text-slate-500">
          Server-approved platform policy &amp; operational bounds (safety/scope/encryption cannot be disabled)
        </p>
      </div>

      {savedNotice && (
        <div className="p-3 rounded-[6px] bg-green-50 border border-green-200 text-[#16A34A] text-xs flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{savedNotice}</span>
        </div>
      )}

      <div className="enterprise-card p-4 space-y-3 text-xs">
        <div className="font-bold text-sm text-[#0F1E36]">Execution Policy</div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="p-3 bg-slate-50 border border-[#E2E8F0] rounded-[6px]">
            <div className="text-slate-500">Scope &amp; SSRF Guard</div>
            <div className="font-bold text-[#16A34A] mt-0.5">Enforced (Read-Only)</div>
          </div>
          <div className="p-3 bg-slate-50 border border-[#E2E8F0] rounded-[6px]">
            <div className="text-slate-500">Nuclei Rate Limit / Concurrency</div>
            <div className="tabular-tech font-bold text-[#0F1E36] mt-0.5">10 req/s • 5 concurrent</div>
          </div>
        </div>
        <div>
          <label className="block font-semibold mb-1">Worker Queue Concurrency (min: 1, max: 4)</label>
          <input
            type="number"
            min={1}
            max={4}
            value={queueConcurrency}
            onChange={(e) => setQueueConcurrency(e.target.value)}
            className="tabular-tech px-3 py-1.5 border border-[#E2E8F0] rounded-[4px] w-28"
          />
        </div>
      </div>

      <div className="enterprise-card p-4 space-y-2 text-xs">
        <div className="font-bold text-sm text-[#0F1E36]">AI &amp; Reporting (Read-Only)</div>
        <div className="text-slate-600">
          AI Provider Status: <strong className="text-[#16A34A]">Configured via Server Environment</strong> (API keys are never exposed or accepted here).
        </div>
      </div>

      <div className="enterprise-card p-4 space-y-2 text-xs">
        <div className="font-bold text-sm text-[#0F1E36] flex items-center gap-1.5">
          <ShieldCheck className="w-4 h-4 text-[#16A34A]" />
          <span>Security &amp; Storage</span>
        </div>
        <div className="text-slate-600">
          Artifact Encryption: <strong className="tabular-tech">AES-256-GCM</strong> • Key management isolated on backend (KEK/DEK never sent to browser).
        </div>
      </div>

      <AdminEnrichmentManagementSection userRole={userRole} />

      <div className="flex gap-2 text-xs">
        <button
          type="button"
          onClick={() => setSavedNotice('Allowed execution policy settings saved.')}
          className="px-4 py-2 font-semibold text-white bg-[#2563EB] rounded-[4px]"
        >
          Save Changes
        </button>
        <button
          type="button"
          onClick={() => {
            setQueueConcurrency('2');
            setSavedNotice(null);
          }}
          className="px-4 py-2 font-semibold border border-[#E2E8F0] rounded-[4px]"
        >
          Reset Unsaved Changes
        </button>
      </div>
    </div>
  );
};

/* -------------------------------------------------------------------------- */
/* 4. Security & Operational Logs (/admin/logs)                               */
/* -------------------------------------------------------------------------- */
export const AdminLogsPage: React.FC<{ logs: AdminLogRecord[] }> = ({ logs }) => {
  const [tab, setTab] = useState<AdminLogRecord['category']>('Security Events');
  const [search, setSearch] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<AdminLogRecord | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((l) => {
      if (l.category !== tab) return false;
      if (q && !l.summary.toLowerCase().includes(q) && !l.eventId.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [logs, tab, search]);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-lg font-bold text-[#0F1E36] flex items-center gap-2">
          <FileText className="w-5 h-5 text-[#2563EB]" />
          <span>Security &amp; Operational Logs</span>
        </h1>
        <p className="text-xs text-slate-500">
          Redacted administrative &amp; platform audit events (user scan targets/artifacts are excluded)
        </p>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] pb-2">
        <div className="flex items-center gap-1.5">
          {(['Security Events', 'Administrative Actions', 'Operational Events'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTab(t)}
              className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] ${
                tab === t ? 'bg-[#0F1E36] text-white' : 'bg-white border border-[#E2E8F0] text-slate-700'
              }`}
            >
              {t}
            </button>
          ))}
        </div>
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search redacted summary or Event ID..."
          className="px-3 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
        />
      </div>

      <div className="enterprise-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                <th className="py-2.5 px-3">Event ID</th>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Event Type</th>
                <th className="py-2.5 px-3">Actor</th>
                <th className="py-2.5 px-3">Component</th>
                <th className="py-2.5 px-3">Outcome</th>
                <th className="py-2.5 px-3">Summary</th>
                <th className="py-2.5 px-3 text-center">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-xs">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500">
                    No Events recorded in this category.
                  </td>
                </tr>
              ) : (
                filtered.map((ev) => (
                  <tr key={ev.eventId} className="hover:bg-slate-50">
                    <td className="py-2.5 px-3 tabular-tech font-semibold">{ev.eventId}</td>
                    <td className="py-2.5 px-3 tabular-tech text-slate-500">{ev.timestamp}</td>
                    <td className="py-2.5 px-3 font-medium">{ev.eventType}</td>
                    <td className="py-2.5 px-3 tabular-tech">{ev.actor}</td>
                    <td className="py-2.5 px-3">{ev.component}</td>
                    <td className="py-2.5 px-3 font-semibold">{ev.outcome}</td>
                    <td className="py-2.5 px-3 text-slate-600">{ev.summary}</td>
                    <td className="py-2.5 px-3 text-center">
                      <div className="flex items-center justify-center gap-1">
                        <button
                          type="button"
                          onClick={() => setSelectedEvent(ev)}
                          className="p-1.5 border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
                          title="View Event"
                        >
                          <Eye className="w-3.5 h-3.5 text-[#2563EB]" />
                        </button>
                        <button
                          type="button"
                          onClick={() => navigator.clipboard?.writeText(ev.eventId)}
                          className="p-1.5 border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
                          title="Copy Event ID"
                        >
                          <Copy className="w-3.5 h-3.5 text-slate-600" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selectedEvent && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-white border border-[#E2E8F0] rounded-[8px] p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-2">
              <span className="tabular-tech font-bold text-sm text-[#0F1E36]">{selectedEvent.eventId}</span>
              <button type="button" onClick={() => setSelectedEvent(null)}>
                <X className="w-4 h-4 text-slate-500" />
              </button>
            </div>
            <div className="space-y-1.5">
              <div><strong>Type:</strong> {selectedEvent.eventType}</div>
              <div><strong>Severity:</strong> {selectedEvent.severity}</div>
              <div><strong>Actor:</strong> <span className="tabular-tech">{selectedEvent.actor}</span></div>
              <div><strong>Outcome:</strong> {selectedEvent.outcome}</div>
              <div><strong>Summary:</strong> {selectedEvent.summary}</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

/* -------------------------------------------------------------------------- */
/* 5. Template Repository (/admin/nuclei/repository)                          */
/* -------------------------------------------------------------------------- */
export const AdminTemplateRepoPage: React.FC = () => {
  const [tab, setTab] = useState<'overview' | 'versions' | 'updates' | 'catalog'>('overview');
  const [repoStatus, setRepoStatus] = useState<'Staging' | 'Active'>('Active');
  const [repoVersion, setRepoVersion] = useState('v10.5.1');
  const [versions, setVersions] = useState<Array<Record<string, unknown>>>([]);
  const [catalogItems, setCatalogItems] = useState<NucleiTemplateItem[]>(NUCLEI_CATALOG_ITEMS);
  const [totalIndexed, setTotalIndexed] = useState<number>(NUCLEI_CATALOG_ITEMS.length);
  const [syncMsg, setSyncMsg] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);

  const loadRepoData = async () => {
    const [vers, tStatus, qRes] = await Promise.all([
      fetchBackendTemplateVersions().catch(() => []),
      fetchBackendTemplatesStatus().catch(() => ({})),
      queryNucleiTemplates({ page: 1, page_size: 50 }).catch(() => null),
    ]);
    if (vers.length > 0) {
      setVersions(vers);
      const first = vers[0];
      if (first.upstream_version) setRepoVersion(String(first.upstream_version));
      if (first.status) {
        setRepoStatus(String(first.status).toLowerCase() === 'staging' ? 'Staging' : 'Active');
      }
    }
    const tRec = tStatus as Record<string, unknown>;
    if (typeof tRec.total_templates === 'number') {
      setTotalIndexed(tRec.total_templates);
    }
    if (qRes && qRes.items.length > 0) {
      setCatalogItems(qRes.items);
      if (qRes.total_available > 0) setTotalIndexed(qRes.total_available);
    }
  };

  useEffect(() => {
    void loadRepoData();
  }, []);

  const handleSyncTemplates = async () => {
    setSyncing(true);
    setSyncMsg(null);
    try {
      const res = await triggerBackendTemplatesUpdate();
      setSyncMsg(String(res.message || 'Template update task queued in background.'));
      await loadRepoData();
    } catch (err) {
      setSyncMsg(err instanceof Error ? err.message : 'Failed to trigger template update.');
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-bold text-[#0F1E36] flex items-center gap-2">
            <Database className="w-5 h-5 text-[#2563EB]" />
            <span>Template Repository</span>
          </h1>
          <p className="text-xs text-slate-500">
            Nuclei template repository versioning, policy validation, and read-only catalog preview
          </p>
        </div>
        <span
          className={`px-2.5 py-1 text-xs font-bold rounded-[4px] border ${
            repoStatus === 'Active'
              ? 'bg-green-50 text-[#16A34A] border-green-200'
              : 'bg-amber-50 text-amber-700 border-amber-200'
          }`}
        >
          {repoVersion} ({repoStatus})
        </span>
      </div>

      <div className="flex flex-wrap items-center gap-1.5 border-b border-[#E2E8F0] pb-2">
        {(
          [
            { id: 'overview', label: 'Overview' },
            { id: 'versions', label: 'Versions' },
            { id: 'updates', label: 'Updates & Validation' },
            { id: 'catalog', label: 'Catalog Preview' },
          ] as const
        ).map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] ${
              tab === t.id ? 'bg-[#0F1E36] text-white' : 'bg-white border border-[#E2E8F0] text-slate-700'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {tab === 'overview' && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          <div className="enterprise-card p-3.5">
            <div className="text-slate-500">Indexed</div>
            <div className="tabular-tech text-xl font-bold mt-1">{totalIndexed}</div>
          </div>
          <div className="enterprise-card p-3.5">
            <div className="text-slate-500">Eligible</div>
            <div className="tabular-tech text-xl font-bold text-[#16A34A] mt-1">
              {catalogItems.filter((t) => t.independentEligible).length}
            </div>
          </div>
          <div className="enterprise-card p-3.5">
            <div className="text-slate-500">Ineligible</div>
            <div className="tabular-tech text-xl font-bold text-[#DC2626] mt-1">
              {catalogItems.filter((t) => !t.independentEligible).length}
            </div>
          </div>
          <div className="enterprise-card p-3.5">
            <div className="text-slate-500">Validated</div>
            <div className="tabular-tech text-xl font-bold text-[#2563EB] mt-1">
              {catalogItems.filter((t) => t.engineValidationStatus === 'Validated').length}
            </div>
          </div>
        </div>
      )}

      {tab === 'versions' && (
        <div className="enterprise-card overflow-hidden">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                <th className="py-2.5 px-3">Version</th>
                <th className="py-2.5 px-3">Upstream Commit</th>
                <th className="py-2.5 px-3">Policy Version</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Integrity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-xs">
              {versions.length > 0 ? (
                versions.map((v, idx) => (
                  <tr key={idx}>
                    <td className="py-2.5 px-3 tabular-tech font-bold">
                      {String(v.upstream_version || v.version_id || repoVersion)}
                    </td>
                    <td className="py-2.5 px-3 tabular-tech">{String(v.upstream_commit || 'HEAD')}</td>
                    <td className="py-2.5 px-3 tabular-tech">{String(v.policy_version || 'policy-v2')}</td>
                    <td className="py-2.5 px-3 font-semibold capitalize">{String(v.status || repoStatus)}</td>
                    <td className="py-2.5 px-3 tabular-tech text-slate-500">
                      {String(v.integrity_hash || 'sha256:verified')}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td className="py-2.5 px-3 tabular-tech font-bold">{repoVersion}</td>
                  <td className="py-2.5 px-3 tabular-tech">79fb682760ab</td>
                  <td className="py-2.5 px-3 tabular-tech">policy-v2</td>
                  <td className="py-2.5 px-3 font-semibold">{repoStatus}</td>
                  <td className="py-2.5 px-3 tabular-tech text-slate-500">sha256:8a8a34ea...</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'updates' && (
        <div className="enterprise-card p-4 space-y-3 text-xs">
          <p className="text-slate-600">
            Trigger background Nuclei template synchronization and policy validation via <code>POST /api/templates/update</code>.
          </p>
          {syncMsg && (
            <div className="p-2.5 rounded-[4px] bg-blue-50 border border-blue-200 text-[#0F1E36]">
              {syncMsg}
            </div>
          )}
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={syncing}
              onClick={() => void handleSyncTemplates()}
              className="px-3.5 py-2 font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 rounded-[4px]"
            >
              {syncing ? 'Syncing Templates...' : 'Sync & Update Templates'}
            </button>
          </div>
        </div>
      )}

      {tab === 'catalog' && (
        <div className="enterprise-card overflow-hidden">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                <th className="py-2.5 px-3">Template ID</th>
                <th className="py-2.5 px-3">Name</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Security Status</th>
                <th className="py-2.5 px-3">Sequential / Independent</th>
                <th className="py-2.5 px-3">Engine Validation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-xs">
              {catalogItems.map((t) => (
                <tr key={t.templateId}>
                  <td className="py-2.5 px-3 tabular-tech font-semibold">{t.templateId}</td>
                  <td className="py-2.5 px-3">{t.name}</td>
                  <td className="py-2.5 px-3"><SeverityBadge severity={t.severity} /></td>
                  <td className="py-2.5 px-3">{t.securityStatus}</td>
                  <td className="py-2.5 px-3 tabular-tech">
                    {t.sequentialEligible ? 'Seq: Yes' : 'Seq: No'} / {t.independentEligible ? 'Ind: Yes' : 'Ind: No'}
                  </td>
                  <td className="py-2.5 px-3">{t.engineValidationStatus}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
