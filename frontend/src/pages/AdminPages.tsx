import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import { AdminLogRecord, AdminUserRecord, PageId, UserRole } from '../types/yemscan';
import { SeverityBadge } from '../components/common/Badges';
import {
  AdminManagedSettingsDto,
  AdminNucleiRepoDto,
  AdminSettingsResponseDto,
  AdminSystemOverviewDto,
  checkMitreCweVersion,
  EnrichmentStatusResponseDto,
  fetchAdminAuditLogs,
  fetchAdminNucleiRepository,
  fetchAdminSettings,
  fetchAdminSystemOverview,
  fetchBackendAdminUserDetail,
  fetchEnrichmentStatus,
  publishAdminNucleiVersion,
  syncCisaKev,
  syncCweOwaspDataset,
  syncFirstEpss,
  triggerAdminNucleiUpdate,
  updateAdminSettings,
  verifyAdminNucleiVersion,
} from '../services/yemscanApi';

const statusBadgeClass = (st: string) => {
  const norm = st.toLowerCase();
  if (norm === 'healthy' || norm === 'active' || norm === 'ready' || norm === 'success') {
    return 'text-[#34D399] bg-[#10B981]/15 border-[#10B981]/35';
  }
  if (norm === 'warning' || norm === 'degraded' || norm === 'staging' || norm === 'denied') {
    return 'text-[#FACC15] bg-[#EAB308]/15 border-[#EAB308]/35';
  }
  if (norm === 'unavailable' || norm === 'critical' || norm === 'failed') {
    return 'text-[#F87171] bg-[#EF4444]/15 border-[#EF4444]/35';
  }
  return 'text-slate-300 bg-slate-800/80 border-slate-700';
};

/* -------------------------------------------------------------------------- */
/* 1. System Overview (/admin/overview) — Live Backend Telemetry (IAM.5.4)    */
/* -------------------------------------------------------------------------- */
export const AdminOverviewPage: React.FC<{
  onNavigate: (page: PageId) => void;
}> = ({ onNavigate }) => {
  const [tab, setTab] = useState<'overview' | 'services' | 'resources'>('overview');
  const [data, setData] = useState<AdminSystemOverviewDto | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const refreshOverview = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const live = await fetchAdminSystemOverview();
      setData(live);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load live system telemetry.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshOverview();
  }, [refreshOverview]);

  const lastCheck = data?.checked_at ? data.checked_at.slice(0, 19).replace('T', ' ') : 'Not checked';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-bold text-white flex items-center gap-2">
            <Server className="w-5 h-5 text-[#38BDF8]" />
            <span>System Overview</span>
          </h1>
          <p className="text-xs text-slate-400">
            Live platform operational telemetry only (strictly excludes other users&apos; targets, scan findings, and secrets)
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button
            type="button"
            disabled={loading}
            onClick={() => void refreshOverview()}
            className="px-3 py-1.5 font-semibold border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg hover:bg-[#162033]/75 disabled:opacity-50 flex items-center gap-1"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-[#38BDF8] ${loading ? 'animate-spin' : ''}`} />
            <span>{loading ? 'Refreshing...' : 'Refresh Telemetry'}</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate('adminUsers')}
            className="px-2.5 py-1.5 border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg hover:bg-[#162033]/75"
          >
            User Management
          </button>
          <button
            type="button"
            onClick={() => onNavigate('adminRepo')}
            className="px-2.5 py-1.5 border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg hover:bg-[#162033]/75"
          >
            Template Repository
          </button>
          <button
            type="button"
            onClick={() => onNavigate('adminLogs')}
            className="px-2.5 py-1.5 border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg hover:bg-[#162033]/75"
          >
            Audit Logs
          </button>
          <button
            type="button"
            onClick={() => onNavigate('adminSettings')}
            className="px-2.5 py-1.5 border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg hover:bg-[#162033]/75"
          >
            Security Enrichment &amp; Settings
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/35 text-[#F87171] text-xs flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      <div className="flex items-center gap-2 border-b border-[#1E293B] pb-2">
        {(['overview', 'services', 'resources'] as const).map((t) => (
          <button
            key={t}
            type="button"
            onClick={() => setTab(t)}
            className={`px-3 py-1.5 text-xs font-semibold rounded-lg capitalize ${
              tab === t ? 'bg-[#152238] text-white border border-[#3B82F6]/45' : 'bg-[#090D16] text-slate-200 border border-[#1E293B] text-slate-200'
            }`}
          >
            {t}
          </button>
        ))}
      </div>

      {tab === 'overview' && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          {[
            { label: 'FastAPI Backend', val: data?.api.status || 'Loading...', sub: `Checked ${lastCheck}` },
            {
              label: 'PostgreSQL Database',
              val: data?.database.status || 'Loading...',
              sub: data?.database.latency_ms != null ? `${data.database.dialect} • ${data.database.latency_ms} ms` : 'Probing...',
            },
            {
              label: 'Redis Session Store',
              val: data?.redis.status || 'Loading...',
              sub:
                data != null
                  ? `${data.redis.active_sessions_count} active session(s) • ${data.redis.used_memory_human}`
                  : 'Probing...',
            },
            {
              label: 'Celery Workers',
              val: data?.celery.status || 'Loading...',
              sub:
                data != null
                  ? `${data.celery.active_workers} worker(s) • queue: ${data.celery.queue_depth ?? 0}`
                  : 'Probing...',
            },
            {
              label: 'Docker Execution Engine',
              val: data?.docker.status || 'Loading...',
              sub:
                data != null
                  ? `Tools ready: ${data.tools.ready_count}/${data.tools.total_count}`
                  : 'Probing...',
            },
            {
              label: 'Storage Availability',
              val: data?.storage.status || 'Loading...',
              sub:
                data?.storage.used_percent != null
                  ? `${data.storage.free_gb} GB free (${data.storage.used_percent}% used)`
                  : 'Probing...',
            },
            {
              label: 'Nuclei Repository',
              val: data?.nuclei_repository.status || 'Loading...',
              sub:
                data != null
                  ? `${data.nuclei_repository.upstream_version || 'None'} • ${data.nuclei_repository.total_indexed} templates`
                  : 'Probing...',
            },
            {
              label: 'ISAE AI Provider',
              val: data?.isae.status || 'Loading...',
              sub:
                data != null
                  ? `${data.isae.provider_name} • ${data.isae.api_key_configured ? 'Key Configured' : 'Key Missing'}`
                  : 'Probing...',
            },
            {
              label: 'Active Accounts',
              val: data != null ? String(data.database.accounts.active) : '—',
              sub: data != null ? `${data.database.accounts.admins} admin(s) • ${data.database.accounts.standard_users} user(s)` : '',
            },
            {
              label: 'Disabled Accounts',
              val: data != null ? String(data.database.accounts.disabled) : '—',
              sub: data != null ? `Total accounts: ${data.database.accounts.total}` : '',
            },
            {
              label: 'Immutable Audit Events',
              val: data != null ? String(data.database.audit_events_count) : '—',
              sub: 'PostgreSQL append-only trail',
            },
          ].map((item) => (
            <div key={item.label} className="bento-card p-3.5">
              <div className="text-slate-400">{item.label}</div>
              <div className="mt-1.5">
                <span className={`px-2 py-0.5 font-bold rounded-lg border ${statusBadgeClass(item.val)}`}>
                  {item.val}
                </span>
              </div>
              {item.sub && <div className="text-[11px] text-slate-400 mt-1.5 tabular-tech">{item.sub}</div>}
            </div>
          ))}
        </div>
      )}

      {tab === 'services' && (
        <div className="space-y-4">
          <div className="bento-card overflow-hidden">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-bold text-slate-300">
                  <th className="py-2.5 px-3">Service</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Last Check</th>
                  <th className="py-2.5 px-3">Operational Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]/75 text-xs">
                {[
                  {
                    name: 'FastAPI Backend',
                    status: data?.api.status || 'Unknown',
                    msg: 'Authenticated REST API with Fail-Closed Redis session verification',
                  },
                  {
                    name: 'PostgreSQL Primary',
                    status: data?.database.status || 'Unknown',
                    msg:
                      data?.database.latency_ms != null
                        ? `Connected (${data.database.dialect}), ping ${data.database.latency_ms} ms`
                        : 'Database connectivity unavailable',
                  },
                  {
                    name: 'Redis Session & Broker',
                    status: data?.redis.status || 'Unknown',
                    msg:
                      data != null
                        ? `Ping ${data.redis.latency_ms ?? 'N/A'} ms • ${data.redis.connected_clients} clients • ${data.redis.used_memory_human}`
                        : 'Redis unreachable',
                  },
                  {
                    name: 'Celery Distributed Workers',
                    status: data?.celery.status || 'Unknown',
                    msg:
                      data != null
                        ? `${data.celery.active_workers} responsive worker(s), queue depth ${data.celery.queue_depth ?? 0}`
                        : 'No worker telemetry',
                  },
                  {
                    name: 'Docker Sandbox Engine',
                    status: data?.docker.status || 'Unknown',
                    msg: data?.docker.available
                      ? 'Docker daemon reachable for isolated tool containers'
                      : 'Docker daemon unavailable',
                  },
                  {
                    name: 'ISAE Security Analysis Engine',
                    status: data?.isae.status || 'Unknown',
                    msg:
                      data != null
                        ? `Provider: ${data.isae.provider_name} | Key: ${data.isae.api_key_configured ? 'Configured (hidden)' : 'Missing'} | Tier: ${data.isae.account_tier}`
                        : 'Unknown',
                  },
                ].map((svc) => (
                  <tr key={svc.name}>
                    <td className="py-2.5 px-3 font-semibold text-white">{svc.name}</td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 text-[11px] font-semibold rounded-lg border ${statusBadgeClass(svc.status)}`}>
                        {svc.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 tabular-tech text-slate-400">{lastCheck}</td>
                    <td className="py-2.5 px-3 text-slate-300">{svc.msg}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {data && data.tools.tools.length > 0 && (
            <div className="bento-card overflow-hidden">
              <div className="px-3 py-2 bg-[#0D1321] border-b border-[#1E293B] text-xs font-bold text-white">
                Security Scanning Tools Readiness ({data.tools.ready_count}/{data.tools.total_count} Ready)
              </div>
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-[#0D1321]/80 border-b border-[#1E293B] text-[11px] font-bold text-slate-300">
                    <th className="py-2 px-3">Tool</th>
                    <th className="py-2 px-3">Container Image</th>
                    <th className="py-2 px-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E293B]/75 text-xs">
                  {data.tools.tools.map((t) => (
                    <tr key={t.id}>
                      <td className="py-2 px-3 font-semibold text-white">{t.name}</td>
                      <td className="py-2 px-3 tabular-tech text-slate-300">{t.image || 'N/A'}</td>
                      <td className="py-2 px-3">
                        <span
                          className={`px-2 py-0.5 text-[11px] font-semibold rounded-lg border ${statusBadgeClass(
                            t.ready ? 'Ready' : 'Unavailable'
                          )}`}
                        >
                          {t.ready ? 'Ready' : 'Unavailable'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === 'resources' && (
        <div className="bento-card p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div className="p-3 border border-[#1E293B] rounded-xl">
            <div className="text-slate-400">Celery Queue Depth</div>
            <div className="tabular-tech text-lg font-bold mt-1">
              {data?.celery.queue_depth != null ? data.celery.queue_depth : 'Unavailable'}
            </div>
          </div>
          <div className="p-3 border border-[#1E293B] rounded-xl">
            <div className="text-slate-400">Disk Storage Utilization</div>
            <div className="tabular-tech text-lg font-bold mt-1">
              {data?.storage.used_percent != null ? `${data.storage.used_percent}%` : 'Unavailable'}
            </div>
            {data?.storage.total_gb != null && (
              <div className="text-[11px] text-slate-400 tabular-tech mt-0.5">
                {data.storage.used_gb} GB / {data.storage.total_gb} GB ({data.storage.free_gb} GB free)
              </div>
            )}
          </div>
          <div className="p-3 border border-[#1E293B] rounded-xl">
            <div className="text-slate-400">Configured Concurrency Bound</div>
            <div className="tabular-tech text-lg font-bold mt-1">
              {data != null ? data.celery.configured_concurrency_bound : '—'}
            </div>
          </div>
          <div className="p-3 border border-[#1E293B] rounded-xl">
            <div className="text-slate-400">Redis Memory Usage</div>
            <div className="tabular-tech text-lg font-bold mt-1">
              {data?.redis.used_memory_human || '—'}
            </div>
            <div className="text-[11px] text-slate-400 tabular-tech mt-0.5">
              Active Sessions: {data?.redis.active_sessions_count ?? 0}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

/* -------------------------------------------------------------------------- */
/* 2. User Management (/admin/users) — Real Backend Account Directory (IAM.5.3)*/
/* -------------------------------------------------------------------------- */
export const AdminUsersPage: React.FC<{
  users: AdminUserRecord[];
  currentUserId: string;
  onRefreshUsers: () => Promise<void>;
  onChangeRole: (userId: string, nextRole: UserRole) => Promise<void> | void;
  onToggleStatus: (userId: string) => Promise<void> | void;
}> = ({ users, currentUserId, onRefreshUsers, onChangeRole, onToggleStatus }) => {
  const [tab, setTab] = useState<'all' | 'Active' | 'Disabled'>('all');
  const [roleFilter, setRoleFilter] = useState<'all' | UserRole>('all');
  const [search, setSearch] = useState('');
  const [selectedUser, setSelectedUser] = useState<AdminUserRecord | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [busyUserId, setBusyUserId] = useState<string | null>(null);

  const activeAdminsCount = users.filter((u) => u.role === 'admin' && u.status === 'Active').length;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return users.filter((u) => {
      if (tab !== 'all' && u.status !== tab) return false;
      if (roleFilter !== 'all' && u.role !== roleFilter) return false;
      if (
        q &&
        !u.fullName.toLowerCase().includes(q) &&
        !u.username.toLowerCase().includes(q) &&
        !(u.email || '').toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [users, tab, roleFilter, search]);

  const handleOpenDetails = async (u: AdminUserRecord) => {
    setSelectedUser(u);
    setLoadingDetail(true);
    try {
      const fresh = await fetchBackendAdminUserDetail(u.userId);
      setSelectedUser(fresh);
    } catch {
      // keep existing row metadata if detail refresh fails
    } finally {
      setLoadingDetail(false);
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    setErrorMsg(null);
    try {
      await onRefreshUsers();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to refresh users.');
    } finally {
      setRefreshing(false);
    }
  };

  const handleSafeRoleChange = async (u: AdminUserRecord, nextRole: UserRole) => {
    if (u.userId === currentUserId) {
      setErrorMsg('Self-escalation / self-demotion is blocked by server policy.');
      return;
    }
    if (u.role === 'admin' && nextRole === 'user' && activeAdminsCount <= 1) {
      setErrorMsg('Cannot demote the last active System Administrator.');
      return;
    }
    setErrorMsg(null);
    setBusyUserId(u.userId);
    try {
      await onChangeRole(u.userId, nextRole);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update user role.');
    } finally {
      setBusyUserId(null);
    }
  };

  const handleSafeToggleStatus = async (u: AdminUserRecord) => {
    if (u.userId === currentUserId) {
      setErrorMsg('You cannot disable your own active administrator account.');
      return;
    }
    if (u.role === 'admin' && u.status === 'Active' && activeAdminsCount <= 1) {
      setErrorMsg('Cannot disable the last active System Administrator.');
      return;
    }
    setErrorMsg(null);
    setBusyUserId(u.userId);
    try {
      await onToggleStatus(u.userId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update account status.');
    } finally {
      setBusyUserId(null);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-bold text-white flex items-center gap-2">
            <Users className="w-5 h-5 text-[#38BDF8]" />
            <span>User Management</span>
          </h1>
          <p className="text-xs text-slate-400">
            Live PostgreSQL account directory (strictly no access to user scan targets, findings, or reports)
          </p>
        </div>
        <button
          type="button"
          disabled={refreshing}
          onClick={() => void handleRefresh()}
          className="px-3 py-1.5 text-xs font-semibold border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg hover:bg-[#162033]/75 disabled:opacity-50 flex items-center gap-1"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-[#38BDF8] ${refreshing ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {errorMsg && (
        <div className="p-3 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/35 text-[#F87171] text-xs flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E293B] pb-2">
        <div className="flex items-center gap-1.5">
          {(['all', 'Active', 'Disabled'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTab(t)}
              className={`px-3 py-1.5 text-xs font-semibold rounded-lg ${
                tab === t ? 'bg-[#152238] text-white border border-[#3B82F6]/45' : 'bg-[#090D16] text-slate-200 border border-[#1E293B] text-slate-200'
              }`}
            >
              {t === 'all' ? `All Users (${users.length})` : t}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search name, username, or email..."
            className="px-3 py-1.5 text-xs border border-[#1E293B] rounded-lg"
          />
          <select
            value={roleFilter}
            onChange={(e) => setRoleFilter(e.target.value as 'all' | UserRole)}
            className="px-2.5 py-1.5 text-xs border border-[#1E293B] rounded-lg bg-[#090D16] text-slate-200"
          >
            <option value="all">Role: All</option>
            <option value="user">User</option>
            <option value="admin">System Administrator</option>
          </select>
        </div>
      </div>

      <div className="bento-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-bold text-slate-300">
                <th className="py-2.5 px-3">User ID</th>
                <th className="py-2.5 px-3">Full Name</th>
                <th className="py-2.5 px-3">Username</th>
                <th className="py-2.5 px-3">Role</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Updated At</th>
                <th className="py-2.5 px-3 text-center">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]/75 text-xs">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    No matching user accounts found.
                  </td>
                </tr>
              ) : (
                filtered.map((u) => (
                  <tr key={u.userId} className="hover:bg-[#162033]/75">
                    <td className="py-2.5 px-3 tabular-tech">{u.userId}</td>
                    <td className="py-2.5 px-3 font-semibold text-white">{u.fullName}</td>
                    <td className="py-2.5 px-3 tabular-tech">@{u.username}</td>
                    <td className="py-2.5 px-3">
                      {u.role === 'admin' ? 'System Administrator' : 'User'}
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-2 py-0.5 text-[11px] font-semibold rounded-lg border ${
                          u.status === 'Active'
                            ? 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35'
                            : 'bg-slate-800/80 text-slate-400 border-slate-700'
                        }`}
                      >
                        {u.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 tabular-tech text-slate-400">{u.updatedAt}</td>
                    <td className="py-2.5 px-3 text-center">
                      <div className="flex items-center justify-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => void handleOpenDetails(u)}
                          className="px-2 py-1 text-[11px] border border-[#1E293B] rounded-lg hover:bg-[#162033]"
                        >
                          View Details
                        </button>
                        <button
                          type="button"
                          disabled={busyUserId === u.userId || u.userId === currentUserId}
                          onClick={() => void handleSafeRoleChange(u, u.role === 'admin' ? 'user' : 'admin')}
                          className="px-2 py-1 text-[11px] border border-[#1E293B] rounded-lg hover:bg-[#162033] disabled:opacity-50"
                        >
                          Change Role
                        </button>
                        <button
                          type="button"
                          disabled={busyUserId === u.userId || u.userId === currentUserId}
                          onClick={() => void handleSafeToggleStatus(u)}
                          className="px-2 py-1 text-[11px] border border-[#1E293B] rounded-lg hover:bg-[#162033] disabled:opacity-50"
                        >
                          {u.status === 'Active' ? 'Disable' : 'Enable'}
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

      {selectedUser && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#090D16] text-slate-200 border border-[#1E293B] rounded-xl p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between border-b border-[#1E293B] pb-2">
              <span className="font-bold text-sm text-white">Account Details</span>
              <button type="button" onClick={() => setSelectedUser(null)}>
                <X className="w-4 h-4 text-slate-400" />
              </button>
            </div>
            <div className="space-y-1.5">
              <div><strong>User ID:</strong> <span className="tabular-tech">{selectedUser.userId}</span></div>
              <div><strong>Full Name:</strong> {selectedUser.fullName}</div>
              <div><strong>Username:</strong> <span className="tabular-tech">@{selectedUser.username}</span></div>
              {selectedUser.email && (
                <div><strong>Email:</strong> <span className="tabular-tech">{selectedUser.email}</span></div>
              )}
              <div><strong>Role:</strong> {selectedUser.role === 'admin' ? 'System Administrator' : 'User'}</div>
              <div><strong>Status:</strong> {selectedUser.status}</div>
              <div>
                <strong>Active Sessions:</strong>{' '}
                <span className="tabular-tech">
                  {loadingDetail ? 'Loading...' : String(selectedUser.activeSessionsCount ?? 0)}
                </span>
              </div>
              <div><strong>Created At:</strong> <span className="tabular-tech">{selectedUser.createdAt}</span></div>
              <div><strong>Updated At:</strong> <span className="tabular-tech">{selectedUser.updatedAt}</span></div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

/* -------------------------------------------------------------------------- */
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
  const [actionResult, setActionResult] = useState<{ kind: 'success' | 'error' | 'info'; text: string } | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const isMountedRef = useRef(true);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      stopPolling();
    };
  }, [stopPolling]);

  const loadStatus = async () => {
    setLoading(true);
    try {
      const data = await fetchEnrichmentStatus();
      if (isMountedRef.current) {
        setEnrichment(data);
      }
    } catch (err) {
      if (isMountedRef.current) {
        setActionResult({
          kind: 'error',
          text: err instanceof Error ? err.message : 'Failed to load enrichment status.',
        });
      }
    } finally {
      if (isMountedRef.current) {
        setLoading(false);
      }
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

  const startCweSyncPolling = (
    prevAttempt: string | null,
    prevSuccess: string | null,
    taskId?: string
  ) => {
    stopPolling();
    setActionResult({
      kind: 'info',
      text: `MITRE CWE/OWASP atomic update scheduled in background${taskId ? ` (task ${taskId.slice(0, 8)})` : ''}. Polling status automatically every 3s...`,
    });
    let attempts = 0;
    let inFlight = false;
    pollTimerRef.current = window.setInterval(() => {
      if (inFlight) return;
      inFlight = true;
      attempts += 1;
      void (async () => {
        try {
          const next = await fetchEnrichmentStatus();
          if (!isMountedRef.current) {
            stopPolling();
            return;
          }
          setEnrichment(next);
          const nextMitre = next.sources?.mitre_cwe;
          const attemptChanged = Boolean(nextMitre?.last_attempt_at && nextMitre.last_attempt_at !== prevAttempt);
          const successChanged = Boolean(nextMitre?.last_successful_sync && nextMitre.last_successful_sync !== prevSuccess);
          if (attemptChanged || successChanged) {
            stopPolling();
            setActiveAction(null);
            if (nextMitre?.last_error && !successChanged) {
              setActionResult({
                kind: 'error',
                text: `MITRE CWE/OWASP background sync failed: ${nextMitre.last_error}`,
              });
            } else {
              setActionResult({
                kind: 'success',
                text: `MITRE CWE/OWASP atomic sync completed: v${next.cwe_reference_version}, ${next.cwe_definitions_count} definitions verified.`,
              });
            }
          } else if (attempts >= 60) {
            stopPolling();
            setActiveAction(null);
            setActionResult({
              kind: 'info',
              text: 'MITRE CWE/OWASP background sync is still running in Celery. Click "Refresh Status" shortly to view the final result.',
            });
          }
        } catch {
          if (attempts >= 60 && isMountedRef.current) {
            stopPolling();
            setActiveAction(null);
            setActionResult({
              kind: 'info',
              text: 'Stopped polling due to transient status check errors. Click "Refresh Status" shortly to view the final result.',
            });
          }
        } finally {
          inFlight = false;
        }
      })();
    }, 3000);
  };

  const runAction = async (
    key: 'kev' | 'epss' | 'cwe_check' | 'cwe_sync',
    label: string,
    fn: () => Promise<Record<string, unknown>>
  ) => {
    setActiveAction(key);
    setActionResult(null);
    const prevAttempt = enrichment?.sources?.mitre_cwe?.last_attempt_at ?? null;
    const prevSuccess = enrichment?.sources?.mitre_cwe?.last_successful_sync ?? null;
    let handOffToPolling = false;
    try {
      const res = await fn();
      if (key === 'cwe_sync' && (res.mode === 'celery' || res.status === 'scheduled')) {
        handOffToPolling = true;
        startCweSyncPolling(
          prevAttempt,
          prevSuccess,
          typeof res.task_id === 'string' ? res.task_id : undefined
        );
        return;
      }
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
      if (!handOffToPolling) {
        setActiveAction(null);
      }
    }
  };

  const badgeClass = (st: string) => {
    const up = st.toUpperCase();
    if (up === 'VERIFIED') return 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35';
    if (up === 'STALE' || up === 'PENDING' || up === 'PARTIAL') return 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35';
    if (up === 'ERROR' || up === 'CONFLICT') return 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35';
    return 'bg-slate-800/80 text-slate-300 border-slate-700';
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
    <div className="bento-card p-4 space-y-4 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[#1E293B] pb-3">
        <div>
          <div className="font-bold text-sm text-white flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#38BDF8]" />
            <span>Reference Security Enrichment Administration (Admin Only)</span>
          </div>
          <p className="text-slate-400 mt-0.5">
            {enrichment?.policy || 'Official Reference Data First — Zero Fabricated Scores, Zero Custom Risk Formulas'}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadStatus()}
          disabled={loading || activeAction !== null}
          className="px-2.5 py-1.5 font-semibold border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg hover:bg-[#162033]/75 flex items-center gap-1 disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-[#38BDF8] ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Status</span>
        </button>
      </div>

      {actionResult && (
        <div
          className={`p-3 rounded-xl border flex items-center gap-2 ${
            actionResult.kind === 'success'
              ? 'bg-[#10B981]/15 border-[#10B981]/35 text-[#34D399]'
              : actionResult.kind === 'info'
              ? 'bg-[#152238] border-[#3B82F6]/35 text-[#38BDF8]'
              : 'bg-[#EF4444]/15 border-[#EF4444]/35 text-[#F87171]'
          }`}
        >
          {actionResult.kind === 'success' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : actionResult.kind === 'info' ? (
            <RefreshCw className={`w-4 h-4 shrink-0 ${activeAction === 'cwe_sync' ? 'animate-spin' : ''}`} />
          ) : (
            <ShieldAlert className="w-4 h-4 shrink-0" />
          )}
          <span>{actionResult.text}</span>
        </div>
      )}

      {/* KPI Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-xl">
          <div className="text-slate-400">NVD API Key / Rate Tier</div>
          <div className={`font-bold mt-1 ${enrichment?.nvd_api_key_configured ? 'text-[#34D399]' : 'text-[#FACC15]'}`}>
            {enrichment ? (enrichment.nvd_api_key_configured ? 'Configured' : 'Public Mode (No Key)') : 'Loading...'}
          </div>
          <div className="tabular-tech text-[11px] text-slate-300 mt-0.5">
            {enrichment?.nvd_rate_tier || '—'}
          </div>
        </div>
        <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-xl">
          <div className="text-slate-400">CISA KEV Mirror</div>
          <div className="tabular-tech font-bold text-white mt-1">
            {enrichment ? `${enrichment.cisa_kev_entries_count} Active` : 'Loading...'}
          </div>
          <div className="tabular-tech text-[11px] text-slate-300 mt-0.5">
            Withdrawn: {enrichment?.cisa_kev_withdrawn_count ?? 0} • v{enrichment?.cisa_kev_catalog_version || '—'}
          </div>
        </div>
        <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-xl">
          <div className="text-slate-400">MITRE CWE Reference</div>
          <div className="tabular-tech font-bold text-white mt-1">
            {enrichment ? `v${enrichment.cwe_reference_version} (${enrichment.cwe_definitions_count})` : 'Loading...'}
          </div>
          <div className="tabular-tech text-[11px] text-slate-300 mt-0.5">
            Release: {enrichment?.cwe_reference_date || '—'}
          </div>
        </div>
        <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-xl">
          <div className="text-slate-400">Vulnerability Catalog</div>
          <div className="tabular-tech font-bold text-white mt-1">
            {enrichment ? `${enrichment.vulnerability_catalog.total} Operational` : 'Loading...'}
          </div>
          <div className="tabular-tech text-[11px] text-slate-300 mt-0.5">
            KEV: {enrichment?.vulnerability_catalog.kev_true ?? 0} True / {enrichment?.vulnerability_catalog.kev_false ?? 0} False / {enrichment?.vulnerability_catalog.kev_unknown_or_na ?? 0} N/A
          </div>
        </div>
      </div>

      {/* Reference Sources Table */}
      <div className="overflow-x-auto border border-[#1E293B] rounded-xl">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-bold text-slate-300">
              <th className="py-2 px-3">Reference Source</th>
              <th className="py-2 px-3">Status</th>
              <th className="py-2 px-3">Version</th>
              <th className="py-2 px-3">Records</th>
              <th className="py-2 px-3">Last Successful Sync</th>
              <th className="py-2 px-3">Last Error</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1E293B]/75">
            {sourceKeys.map((key) => {
              const src = enrichment?.sources[key];
              const st = src?.status || 'PENDING';
              return (
                <tr key={key} className="hover:bg-[#162033]/75">
                  <td className="py-2 px-3 font-semibold text-white">
                    {ENRICHMENT_SOURCE_LABELS[key] || key}
                  </td>
                  <td className="py-2 px-3">
                    <span className={`px-2 py-0.5 text-[10px] font-bold rounded-lg border ${badgeClass(st)}`}>
                      {st}
                    </span>
                  </td>
                  <td className="py-2 px-3 tabular-tech text-slate-200">{src?.source_version || '—'}</td>
                  <td className="py-2 px-3 tabular-tech text-slate-200">
                    {src?.record_count !== undefined && src?.record_count !== null ? src.record_count : '—'}
                  </td>
                  <td className="py-2 px-3 tabular-tech text-slate-400">{fmtTs(src?.last_successful_sync)}</td>
                  <td className="py-2 px-3 text-[#F87171] max-w-[200px] truncate" title={src?.last_error || ''}>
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
          <div className="font-semibold text-slate-200">Catalog Verification Status Breakdown</div>
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(enrichment.vulnerability_catalog.by_status)
              .filter(([, count]) => count > 0)
              .map(([st, count]) => (
                <span
                  key={st}
                  className={`px-2 py-0.5 text-[11px] font-semibold rounded-lg border tabular-tech ${badgeClass(st)}`}
                >
                  {st}: {count}
                </span>
              ))}
          </div>
        </div>
      )}

      {/* Admin Sync Controls */}
      <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[#1E293B]">
        <button
          type="button"
          disabled={activeAction !== null}
          onClick={() => void runAction('kev', 'CISA KEV Sync', () => syncCisaKev(false))}
          className="px-3 py-1.5 font-semibold text-white bg-[#2563EB] rounded-lg hover:bg-blue-700 disabled:opacity-50 inline-flex items-center gap-1.5"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${activeAction === 'kev' ? 'animate-spin' : ''}`} />
          <span>{activeAction === 'kev' ? 'Syncing KEV...' : 'Sync CISA KEV'}</span>
        </button>
        <button
          type="button"
          disabled={activeAction !== null}
          onClick={() => void runAction('epss', 'FIRST EPSS Sync', () => syncFirstEpss(false))}
          className="px-3 py-1.5 font-semibold text-white bg-[#152238] rounded-lg hover:bg-slate-800 disabled:opacity-50 inline-flex items-center gap-1.5"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${activeAction === 'epss' ? 'animate-spin' : ''}`} />
          <span>{activeAction === 'epss' ? 'Syncing EPSS...' : 'Sync FIRST EPSS'}</span>
        </button>
        <button
          type="button"
          disabled={activeAction !== null}
          onClick={() => void runAction('cwe_check', 'MITRE CWE Version Check', () => checkMitreCweVersion())}
          className="px-3 py-1.5 font-semibold border border-[#1E293B] bg-[#090D16] text-slate-200 text-white rounded-lg hover:bg-[#162033]/75 disabled:opacity-50 inline-flex items-center gap-1.5"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-[#38BDF8] ${activeAction === 'cwe_check' ? 'animate-spin' : ''}`} />
          <span>{activeAction === 'cwe_check' ? 'Checking...' : 'Check MITRE CWE Version'}</span>
        </button>
        <button
          type="button"
          disabled={activeAction !== null}
          onClick={() => void runAction('cwe_sync', 'CWE/OWASP Atomic Update', () => syncCweOwaspDataset(true))}
          className="px-3 py-1.5 font-semibold border border-[#2563EB] bg-[#152238] text-[#38BDF8] rounded-lg hover:bg-[#1E293B] disabled:opacity-50 inline-flex items-center gap-1.5"
        >
          <Database className={`w-3.5 h-3.5 ${activeAction === 'cwe_sync' ? 'animate-spin' : ''}`} />
          <span>{activeAction === 'cwe_sync' ? 'Updating CWE/OWASP...' : 'Update CWE/OWASP Dataset (Atomic)'}</span>
        </button>
      </div>
    </div>
  );
};

export const AdminSettingsPage: React.FC<{ userRole?: UserRole }> = ({ userRole = 'admin' }) => {
  const [serverData, setServerData] = useState<AdminSettingsResponseDto | null>(null);
  const [form, setForm] = useState<AdminManagedSettingsDto>({
    self_registration_enabled: true,
    session_idle_ttl_minutes: 30,
    worker_queue_concurrency: 2,
    nuclei_rate_limit: 10,
    nuclei_concurrency: 5,
  });
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await fetchAdminSettings();
      setServerData(res);
      setForm(res.settings);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load system settings.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setErrorMsg(null);
    setSavedNotice(null);
    try {
      const updated = await updateAdminSettings(form);
      setServerData(updated);
      setForm(updated.settings);
      setSavedNotice('System settings saved to PostgreSQL and enforced immediately.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save system settings.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-bold text-white flex items-center gap-2">
            <Sliders className="w-5 h-5 text-[#38BDF8]" />
            <span>System Settings</span>
          </h1>
          <p className="text-xs text-slate-400">
            Server-approved bounded IAM and execution settings persisted in PostgreSQL (safety guards and secrets are read-only)
          </p>
        </div>
        <button
          type="button"
          disabled={loading}
          onClick={() => void loadSettings()}
          className="px-3 py-1.5 text-xs font-semibold border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg hover:bg-[#162033]/75 disabled:opacity-50 flex items-center gap-1"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-[#38BDF8] ${loading ? 'animate-spin' : ''}`} />
          <span>Reload</span>
        </button>
      </div>

      <form onSubmit={(e) => void handleSave(e)} className="space-y-4">
        {savedNotice && (
          <div className="p-3 rounded-xl bg-[#10B981]/15 border border-[#10B981]/35 text-[#34D399] text-xs flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{savedNotice}</span>
          </div>
        )}
        {errorMsg && (
          <div className="p-3 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/35 text-[#F87171] text-xs flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}

        <div className="bento-card p-4 space-y-3 text-xs">
          <div className="font-bold text-sm text-white">Identity &amp; Session Policy (Managed)</div>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            <label className="flex items-center justify-between p-3 bg-[#0D1321] border border-[#1E293B] rounded-xl cursor-pointer">
              <div>
                <div className="font-semibold text-white">
                  Allow Self-Registration (
                  <code className="tabular-tech text-[11px] px-1.5 py-0.5 bg-[#090D16] text-slate-200 border border-[#1E293B] rounded-lg text-slate-200">
                    POST /api/auth/register
                  </code>
                  )
                </div>
                <div className="text-slate-400 mt-0.5">
                  New accounts are always assigned standard &apos;user&apos; role; disable to restrict onboarding.
                </div>
              </div>
              <input
                type="checkbox"
                checked={form.self_registration_enabled}
                onChange={(e) => setForm((prev) => ({ ...prev, self_registration_enabled: e.target.checked }))}
                className="w-4 h-4 shrink-0 ml-3"
              />
            </label>
            <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-xl flex items-center justify-between gap-3">
              <div>
                <label htmlFor="session-idle-ttl-input" className="block font-semibold text-white">
                  Session Idle Timeout in Minutes
                </label>
                <div className="text-slate-400 mt-0.5">
                  Min: 15, max: 480; absolute lifetime: 8 hours
                </div>
              </div>
              <input
                id="session-idle-ttl-input"
                type="number"
                min={15}
                max={480}
                lang="en"
                dir="ltr"
                value={form.session_idle_ttl_minutes}
                onChange={(e) =>
                  setForm((prev) => ({ ...prev, session_idle_ttl_minutes: Number(e.target.value) || 15 }))
                }
                className="tabular-tech px-3 py-1.5 bg-[#090D16] text-slate-200 border border-[#1E293B] rounded-lg w-24 text-center shrink-0"
              />
            </div>
          </div>
        </div>

        <div className="bento-card p-4 space-y-3 text-xs">
          <div className="font-bold text-sm text-white">Execution Policy Bounds (Managed)</div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block font-semibold text-white mb-1">Worker Concurrency (1–4)</label>
              <input
                type="number"
                min={1}
                max={4}
                lang="en"
                dir="ltr"
                value={form.worker_queue_concurrency}
                onChange={(e) =>
                  setForm((prev) => ({ ...prev, worker_queue_concurrency: Number(e.target.value) || 1 }))
                }
                className="tabular-tech px-3 py-1.5 bg-[#090D16] text-slate-200 border border-[#1E293B] rounded-lg w-full"
              />
            </div>
            <div>
              <label className="block font-semibold text-white mb-1">Nuclei Rate Limit req/s (1–50)</label>
              <input
                type="number"
                min={1}
                max={50}
                lang="en"
                dir="ltr"
                value={form.nuclei_rate_limit}
                onChange={(e) =>
                  setForm((prev) => ({ ...prev, nuclei_rate_limit: Number(e.target.value) || 1 }))
                }
                className="tabular-tech px-3 py-1.5 bg-[#090D16] text-slate-200 border border-[#1E293B] rounded-lg w-full"
              />
            </div>
            <div>
              <label className="block font-semibold text-white mb-1">Nuclei Concurrency (1–15)</label>
              <input
                type="number"
                min={1}
                max={15}
                lang="en"
                dir="ltr"
                value={form.nuclei_concurrency}
                onChange={(e) =>
                  setForm((prev) => ({ ...prev, nuclei_concurrency: Number(e.target.value) || 1 }))
                }
                className="tabular-tech px-3 py-1.5 bg-[#090D16] text-slate-200 border border-[#1E293B] rounded-lg w-full"
              />
            </div>
          </div>
        </div>

        <div className="bento-card p-4 space-y-3 text-xs">
          <div className="font-bold text-sm text-white flex items-center gap-1.5">
            <ShieldCheck className="w-4 h-4 text-[#34D399]" />
            <span>Read-Only Security Invariants</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-slate-300">
            <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-xl">
              <div className="text-slate-400">Scope &amp; SSRF Guard</div>
              <div className="font-semibold text-[#34D399] mt-1">
                {serverData?.read_only_invariants.ssrf_scope_guard || 'Enforced (Read-Only)'}
              </div>
            </div>
            <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-xl">
              <div className="text-slate-400">AI Provider (Key Hidden)</div>
              <div className="font-semibold text-white mt-1">
                {serverData?.read_only_invariants.ai_provider_configured
                  ? `Configured (${serverData.read_only_invariants.ai_provider_name})`
                  : 'Not Configured in Server Environment'}
              </div>
            </div>
            <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-xl">
              <div className="text-slate-400">Audit Log Protection</div>
              <div className="font-semibold text-[#34D399] mt-1">
                {serverData?.read_only_invariants.audit_log_immutability || 'Enforced (PostgreSQL Append-Only Triggers)'}
              </div>
            </div>
            <div className="p-3 bg-[#0D1321] border border-[#1E293B] rounded-xl">
              <div className="text-slate-400">Artifact Encryption</div>
              <div className="font-semibold text-[#FACC15] mt-1">
                {serverData?.read_only_invariants.artifact_encryption_status || 'Pending (ADR-007 Not Yet Active)'}
              </div>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2">
            <button
              type="submit"
              disabled={saving || loading}
              className="px-4 py-2 font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg disabled:opacity-50"
            >
              {saving ? 'Saving...' : 'Save Settings'}
            </button>
            <button
              type="button"
              disabled={saving || !serverData}
              onClick={() => {
                if (serverData) setForm(serverData.settings);
                setSavedNotice(null);
                setErrorMsg(null);
              }}
              className="px-4 py-2 font-semibold border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg hover:bg-[#162033]/75 disabled:opacity-50"
            >
              Reset Unsaved Changes
            </button>
          </div>
          {serverData?.updated_at && (
            <div className="text-slate-400 tabular-tech">
              Last updated: {serverData.updated_at.replace('T', ' ').slice(0, 19)} UTC
            </div>
          )}
        </div>
      </form>

      <AdminEnrichmentManagementSection userRole={userRole} />
    </div>
  );
};

/* -------------------------------------------------------------------------- */
/* 4. Security & Operational Logs (/admin/logs) — Persistent Audit Trail      */
/* -------------------------------------------------------------------------- */
export const AdminLogsPage: React.FC = () => {
  const [category, setCategory] = useState<'all' | AdminLogRecord['category']>('all');
  const [outcome, setOutcome] = useState<'all' | AdminLogRecord['outcome']>('all');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [logs, setLogs] = useState<AdminLogRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<AdminLogRecord | null>(null);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await fetchAdminAuditLogs({
        category,
        outcome,
        q: search,
        page,
        pageSize: 50,
      });
      setLogs(res.items);
      setTotal(res.total);
      setTotalPages(res.total_pages);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load persistent audit logs.');
    } finally {
      setLoading(false);
    }
  }, [category, outcome, search, page]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-bold text-white flex items-center gap-2">
            <FileText className="w-5 h-5 text-[#38BDF8]" />
            <span>Security &amp; Operational Audit Logs</span>
          </h1>
          <p className="text-xs text-slate-400">
            Immutable PostgreSQL audit trail ({total} record(s); secrets, sessions, and user scan targets are redacted/excluded)
          </p>
        </div>
        <button
          type="button"
          disabled={loading}
          onClick={() => void loadLogs()}
          className="px-3 py-1.5 text-xs font-semibold border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg hover:bg-[#162033]/75 flex items-center gap-1"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-[#38BDF8] ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {errorMsg && (
        <div className="p-3 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/35 text-[#F87171] text-xs flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E293B] pb-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(['all', 'Security Events', 'Administrative Actions', 'Operational Events'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => {
                setCategory(t);
                setPage(1);
              }}
              className={`px-3 py-1.5 text-xs font-semibold rounded-lg ${
                category === t ? 'bg-[#152238] text-white border border-[#3B82F6]/45' : 'bg-[#090D16] text-slate-200 border border-[#1E293B] text-slate-200'
              }`}
            >
              {t === 'all' ? 'All Categories' : t}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <select
            value={outcome}
            onChange={(e) => {
              setOutcome(e.target.value as 'all' | AdminLogRecord['outcome']);
              setPage(1);
            }}
            className="px-2.5 py-1.5 text-xs border border-[#1E293B] rounded-lg bg-[#090D16] text-slate-200"
          >
            <option value="all">Outcome: All</option>
            <option value="Success">Success</option>
            <option value="Denied">Denied</option>
            <option value="Failed">Failed</option>
          </select>
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search event, actor, or summary..."
            className="px-3 py-1.5 text-xs border border-[#1E293B] rounded-lg"
          />
        </div>
      </div>

      <div className="bento-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-bold text-slate-300">
                <th className="py-2.5 px-3">Event ID</th>
                <th className="py-2.5 px-3">Timestamp (UTC)</th>
                <th className="py-2.5 px-3">Event Type</th>
                <th className="py-2.5 px-3">Actor</th>
                <th className="py-2.5 px-3">Component</th>
                <th className="py-2.5 px-3">Outcome</th>
                <th className="py-2.5 px-3">Summary</th>
                <th className="py-2.5 px-3 text-center">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]/75 text-xs">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-400">
                    {loading ? 'Loading audit events...' : 'No audit events match the active filters.'}
                  </td>
                </tr>
              ) : (
                logs.map((ev) => (
                  <tr key={ev.eventId} className="hover:bg-[#162033]/75">
                    <td className="py-2.5 px-3 tabular-tech font-semibold">{ev.eventId}</td>
                    <td className="py-2.5 px-3 tabular-tech text-slate-400">{ev.timestamp}</td>
                    <td className="py-2.5 px-3 font-medium tabular-tech">{ev.eventType}</td>
                    <td className="py-2.5 px-3 tabular-tech">{ev.actor}</td>
                    <td className="py-2.5 px-3">{ev.component}</td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 text-[11px] font-semibold rounded-lg border ${statusBadgeClass(ev.outcome)}`}>
                        {ev.outcome}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300">{ev.summary}</td>
                    <td className="py-2.5 px-3 text-center">
                      <div className="flex items-center justify-center gap-1">
                        <button
                          type="button"
                          onClick={() => setSelectedEvent(ev)}
                          className="p-1.5 border border-[#1E293B] rounded-lg hover:bg-[#162033]"
                          title="Inspect Audit Event"
                        >
                          <Eye className="w-3.5 h-3.5 text-[#38BDF8]" />
                        </button>
                        <button
                          type="button"
                          onClick={() => navigator.clipboard?.writeText(ev.eventId)}
                          className="p-1.5 border border-[#1E293B] rounded-lg hover:bg-[#162033]"
                          title="Copy Event ID"
                        >
                          <Copy className="w-3.5 h-3.5 text-slate-300" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        <div className="px-3 py-2 bg-[#0D1321] border-t border-[#1E293B] flex items-center justify-between text-xs text-slate-300">
          <span>
            Page {page} of {totalPages} ({total} total)
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="px-2.5 py-1 border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg disabled:opacity-50"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="px-2.5 py-1 border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg disabled:opacity-50"
            >
              Next
            </button>
          </div>
        </div>
      </div>

      {selectedEvent && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-[#090D16] text-slate-200 border border-[#1E293B] rounded-xl p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between border-b border-[#1E293B] pb-2">
              <span className="tabular-tech font-bold text-sm text-white">{selectedEvent.eventId}</span>
              <button type="button" onClick={() => setSelectedEvent(null)}>
                <X className="w-4 h-4 text-slate-400" />
              </button>
            </div>
            <div className="space-y-1.5">
              <div><strong>Timestamp (UTC):</strong> <span className="tabular-tech">{selectedEvent.timestamp}</span></div>
              <div><strong>Category:</strong> {selectedEvent.category}</div>
              <div><strong>Type:</strong> <span className="tabular-tech">{selectedEvent.eventType}</span></div>
              <div><strong>Severity:</strong> {selectedEvent.severity}</div>
              <div><strong>Actor:</strong> <span className="tabular-tech">{selectedEvent.actor}</span>{selectedEvent.actorRole ? ` (${selectedEvent.actorRole})` : ''}</div>
              {selectedEvent.ipAddress && (
                <div><strong>Client IP:</strong> <span className="tabular-tech">{selectedEvent.ipAddress}</span></div>
              )}
              {selectedEvent.targetType && (
                <div><strong>Affected Target:</strong> <span className="tabular-tech">{selectedEvent.targetType}{selectedEvent.targetId ? `:${selectedEvent.targetId}` : ''}</span></div>
              )}
              <div><strong>Outcome:</strong> {selectedEvent.outcome}</div>
              <div><strong>Summary:</strong> {selectedEvent.summary}</div>
              {selectedEvent.details && Object.keys(selectedEvent.details).length > 0 && (
                <div>
                  <strong>Structured Audit Details (Sanitized):</strong>
                  <pre className="mt-1 p-2.5 bg-[#0D1321] border border-[#1E293B] rounded-lg overflow-x-auto tabular-tech text-[11px]">
                    {JSON.stringify(selectedEvent.details, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

/* -------------------------------------------------------------------------- */
/* 5. Template Repository (/admin/nuclei/repository) — Real Governance IAM.5.7*/
/* -------------------------------------------------------------------------- */
export const AdminTemplateRepoPage: React.FC = () => {
  const [tab, setTab] = useState<'overview' | 'versions' | 'updates' | 'catalog'>('overview');
  const [repo, setRepo] = useState<AdminNucleiRepoDto | null>(null);
  const [loading, setLoading] = useState(false);
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadRepoData = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const live = await fetchAdminNucleiRepository();
      setRepo(live);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load Nuclei repository metadata.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadRepoData();
  }, [loadRepoData]);

  const handleSyncTemplates = async () => {
    setActionBusy('sync');
    setNoticeMsg(null);
    setErrorMsg(null);
    try {
      const res = await triggerAdminNucleiUpdate();
      setNoticeMsg(String(res.message || 'Template synchronization queued in background worker.'));
      await loadRepoData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to trigger template update.');
    } finally {
      setActionBusy(null);
    }
  };

  const handleVerifyVersion = async (versionId: string) => {
    setActionBusy(`verify:${versionId}`);
    setNoticeMsg(null);
    setErrorMsg(null);
    try {
      const res = await verifyAdminNucleiVersion(versionId);
      if (res.is_valid) {
        setNoticeMsg(`SHA-256 snapshot integrity verified (${res.file_count ?? 0} files) for version ${versionId.slice(0, 8)}.`);
      } else {
        setErrorMsg(`Snapshot integrity check FAILED for version ${versionId.slice(0, 8)}: ${res.error || 'Hash mismatch'}`);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Integrity verification failed.');
    } finally {
      setActionBusy(null);
    }
  };

  const handlePublishVersion = async (versionId: string) => {
    setActionBusy(`publish:${versionId}`);
    setNoticeMsg(null);
    setErrorMsg(null);
    try {
      const published = await publishAdminNucleiVersion(versionId);
      setNoticeMsg(`Published repository version ${published.upstream_version} (${published.version_id.slice(0, 8)}) to Active.`);
      await loadRepoData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to publish repository version.');
    } finally {
      setActionBusy(null);
    }
  };

  const summary = repo?.summary;
  const versions = repo?.versions || [];
  const catalogItems = repo?.catalog_preview || [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-bold text-white flex items-center gap-2">
            <Database className="w-5 h-5 text-[#38BDF8]" />
            <span>Template Repository</span>
          </h1>
          <p className="text-xs text-slate-400">
            Live Nuclei template repository versioning, SHA-256 integrity verification, atomic publication, and indexed catalog preview
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadRepoData()}
            className="px-3 py-1.5 text-xs font-semibold border border-[#1E293B] bg-[#090D16] text-slate-200 rounded-lg hover:bg-[#162033]/75 flex items-center gap-1"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-[#38BDF8] ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <span
            className={`px-2.5 py-1 text-xs font-bold rounded-lg border ${statusBadgeClass(
              summary?.status || 'Unknown'
            )}`}
          >
            {summary?.upstream_version || 'Uninitialized'} ({summary?.status || 'Loading'})
          </span>
        </div>
      </div>

      {noticeMsg && (
        <div className="p-3 rounded-xl bg-[#10B981]/15 border border-[#10B981]/35 text-[#34D399] text-xs flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{noticeMsg}</span>
        </div>
      )}
      {errorMsg && (
        <div className="p-3 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/35 text-[#F87171] text-xs flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-1.5 border-b border-[#1E293B] pb-2">
        {(
          [
            { id: 'overview', label: 'Overview' },
            { id: 'versions', label: `Versions (${versions.length})` },
            { id: 'updates', label: 'Updates & Validation' },
            { id: 'catalog', label: `Catalog Preview (${catalogItems.length})` },
          ] as const
        ).map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`px-3 py-1.5 text-xs font-semibold rounded-lg ${
              tab === t.id ? 'bg-[#152238] text-white border border-[#3B82F6]/45' : 'bg-[#090D16] text-slate-200 border border-[#1E293B] text-slate-200'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {tab === 'overview' && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          <div className="bento-card p-3.5">
            <div className="text-slate-400">Total Indexed</div>
            <div className="tabular-tech text-xl font-bold mt-1">{summary?.total_indexed ?? 0}</div>
          </div>
          <div className="bento-card p-3.5">
            <div className="text-slate-400">Independent Eligible</div>
            <div className="tabular-tech text-xl font-bold text-[#34D399] mt-1">
              {summary?.independent_eligible ?? 0}
            </div>
          </div>
          <div className="bento-card p-3.5">
            <div className="text-slate-400">Ineligible</div>
            <div className="tabular-tech text-xl font-bold text-[#F87171] mt-1">
              {summary?.ineligible ?? 0}
            </div>
          </div>
          <div className="bento-card p-3.5">
            <div className="text-slate-400">Engine Validated</div>
            <div className="tabular-tech text-xl font-bold text-[#38BDF8] mt-1">
              {summary?.validated ?? 0}
            </div>
          </div>
        </div>
      )}

      {tab === 'versions' && (
        <div className="bento-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-bold text-slate-300">
                  <th className="py-2.5 px-3">Version</th>
                  <th className="py-2.5 px-3">Upstream Commit</th>
                  <th className="py-2.5 px-3">Policy Version</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Integrity Hash</th>
                  <th className="py-2.5 px-3 text-center">Governance Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]/75 text-xs">
                {versions.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-400">
                      No template repository versions registered in PostgreSQL yet.
                    </td>
                  </tr>
                ) : (
                  versions.map((v) => (
                    <tr key={v.version_id} className="hover:bg-[#162033]/75">
                      <td className="py-2.5 px-3 tabular-tech font-bold">{v.upstream_version}</td>
                      <td className="py-2.5 px-3 tabular-tech">{(v.upstream_commit || '').slice(0, 12)}</td>
                      <td className="py-2.5 px-3 tabular-tech">{v.policy_version || 'Unclassified'}</td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 text-[11px] font-semibold rounded-lg border capitalize ${statusBadgeClass(v.status)}`}>
                          {v.status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 tabular-tech text-slate-400">
                        {v.integrity_hash ? `${v.integrity_hash.slice(0, 22)}...` : 'N/A'}
                      </td>
                      <td className="py-2.5 px-3 text-center">
                        <div className="flex items-center justify-center gap-1.5">
                          <button
                            type="button"
                            disabled={actionBusy !== null}
                            onClick={() => void handleVerifyVersion(v.version_id)}
                            className="px-2 py-1 text-[11px] border border-[#1E293B] rounded-lg hover:bg-[#162033] disabled:opacity-50"
                          >
                            {actionBusy === `verify:${v.version_id}` ? 'Verifying...' : 'Verify SHA-256'}
                          </button>
                          {v.status === 'staging' && (
                            <button
                              type="button"
                              disabled={actionBusy !== null}
                              onClick={() => void handlePublishVersion(v.version_id)}
                              className="px-2 py-1 text-[11px] font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg disabled:opacity-50"
                            >
                              {actionBusy === `publish:${v.version_id}` ? 'Publishing...' : 'Publish Active'}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'updates' && (
        <div className="bento-card p-4 space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="p-2.5 bg-[#0D1321] border border-[#1E293B] rounded-lg">
              <div className="text-slate-400">Last Sync Status</div>
              <div className="font-bold text-white capitalize mt-0.5">
                {String(repo?.update_status?.status || summary?.update_status || 'idle')}
              </div>
            </div>
            <div className="p-2.5 bg-[#0D1321] border border-[#1E293B] rounded-lg">
              <div className="text-slate-400">Last Validation</div>
              <div className="font-bold text-white capitalize mt-0.5">
                {String(repo?.update_status?.last_validation || 'unknown')}
              </div>
            </div>
            <div className="p-2.5 bg-[#0D1321] border border-[#1E293B] rounded-lg">
              <div className="text-slate-400">Last Updated (UTC)</div>
              <div className="tabular-tech text-white mt-0.5">
                {summary?.last_updated_at ? summary.last_updated_at.slice(0, 19).replace('T', ' ') : 'N/A'}
              </div>
            </div>
          </div>
          <p className="text-slate-300">
            Trigger approved sandbox synchronization and Nuclei validation via{' '}
            <code>POST /api/admin/nuclei/repository/update</code>. All governance actions are recorded in the immutable audit trail.
          </p>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={actionBusy !== null}
              onClick={() => void handleSyncTemplates()}
              className="px-3.5 py-2 font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 rounded-lg"
            >
              {actionBusy === 'sync' ? 'Syncing Templates...' : 'Sync & Validate Templates'}
            </button>
          </div>
        </div>
      )}

      {tab === 'catalog' && (
        <div className="bento-card overflow-hidden">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-bold text-slate-300">
                <th className="py-2.5 px-3">Template ID</th>
                <th className="py-2.5 px-3">Name</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Security Status</th>
                <th className="py-2.5 px-3">Sequential / Independent</th>
                <th className="py-2.5 px-3">Engine Validation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]/75 text-xs">
              {catalogItems.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    No indexed templates found in PostgreSQL for the selected repository version.
                  </td>
                </tr>
              ) : (
                catalogItems.map((t) => (
                  <tr key={t.template_id}>
                    <td className="py-2.5 px-3 tabular-tech font-semibold">{t.template_id}</td>
                    <td className="py-2.5 px-3">{t.name}</td>
                    <td className="py-2.5 px-3"><SeverityBadge severity={t.severity} /></td>
                    <td className="py-2.5 px-3">{t.security_status}</td>
                    <td className="py-2.5 px-3 tabular-tech">
                      {t.sequential_eligible ? 'Seq: Yes' : 'Seq: No'} / {t.independent_eligible ? 'Ind: Yes' : 'Ind: No'}
                    </td>
                    <td className="py-2.5 px-3">{t.engine_validation_status}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
