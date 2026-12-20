import React, { useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  FileBarChart2,
  Globe,
  PlusCircle,
  Radar,
  ShieldAlert,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { AssetItem, FindingItem, PageId, ScanJobItem } from '../types/yemscan';
import { ScanStatusBadge } from '../components/common/Badges';

interface DashboardPageProps {
  scans: ScanJobItem[];
  assets: AssetItem[];
  findings: FindingItem[];
  onNavigate: (page: PageId) => void;
  onOpenScanDetails: (scanId: string) => void;
}

export const DashboardPage: React.FC<DashboardPageProps> = ({
  scans,
  assets,
  findings,
  onNavigate,
  onOpenScanDetails,
}) => {
  const [timeRange, setTimeRange] = useState<'7d' | '30d' | 'all'>('all');

  const filteredScans = useMemo(() => {
    if (timeRange === 'all') return scans;
    const days = timeRange === '7d' ? 7 : 30;
    const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;
    return scans.filter((s) => {
      const ts = Date.parse((s.startedAt || s.createdAt || '').replace(' ', 'T'));
      return Number.isNaN(ts) || ts >= cutoff;
    });
  }, [scans, timeRange]);

  const filteredScanIds = useMemo(
    () => new Set(filteredScans.map((s) => s.scanId)),
    [filteredScans]
  );

  const filteredAssets = useMemo(
    () => (timeRange === 'all' ? assets : assets.filter((a) => filteredScanIds.has(a.scanId))),
    [assets, filteredScanIds, timeRange]
  );

  const filteredFindings = useMemo(
    () => (timeRange === 'all' ? findings : findings.filter((f) => filteredScanIds.has(f.scanId))),
    [findings, filteredScanIds, timeRange]
  );

  const runningCount = filteredScans.filter((s) =>
    ['Created', 'Scheduled', 'Running', 'Cancellation Requested'].includes(s.status)
  ).length;
  const completedCount = filteredScans.filter((s) =>
    ['Completed', 'Partially Completed'].includes(s.status)
  ).length;

  const statusChartData = useMemo(() => {
    const groups = [
      { name: 'Completed', value: filteredScans.filter((s) => s.status === 'Completed').length, color: '#16A34A' },
      { name: 'Running', value: runningCount, color: '#2563EB' },
      { name: 'Partial', value: filteredScans.filter((s) => s.status === 'Partially Completed').length, color: '#EAB308' },
      { name: 'Failed/Blocked', value: filteredScans.filter((s) => ['Failed', 'Blocked — No Targets', 'Scheduling Failed'].includes(s.status)).length, color: '#DC2626' },
    ];
    return groups.filter((g) => g.value > 0);
  }, [filteredScans, runningCount]);

  const severityChartData = [
    { name: 'Critical', count: filteredFindings.filter((f) => f.severity === 'critical').length, color: '#DC2626' },
    { name: 'High', count: filteredFindings.filter((f) => f.severity === 'high').length, color: '#EA580C' },
    { name: 'Medium', count: filteredFindings.filter((f) => f.severity === 'medium').length, color: '#EAB308' },
    { name: 'Low', count: filteredFindings.filter((f) => f.severity === 'low').length, color: '#16A34A' },
    { name: 'Info', count: filteredFindings.filter((f) => f.severity === 'info').length, color: '#0284C7' },
    { name: 'Unknown', count: filteredFindings.filter((f) => f.severity === 'unknown').length, color: '#64748B' },
  ];

  const assetTypeData = [
    { name: 'Domains', count: filteredAssets.filter((a) => a.type === 'domain').length },
    { name: 'Hosts & Ports', count: filteredAssets.filter((a) => a.type === 'host_port').length },
    { name: 'Web Services', count: filteredAssets.filter((a) => a.type === 'web_service').length },
    { name: 'API Endpoints', count: filteredAssets.filter((a) => a.type === 'api_endpoint').length },
  ];

  const kpis = [
    {
      label: 'Total Scans',
      value: filteredScans.length,
      icon: <Radar className="w-5 h-5 text-[#2563EB]" />,
      onClick: () => onNavigate('myScans'),
    },
    {
      label: 'Running Scans',
      value: runningCount,
      icon: <Activity className="w-5 h-5 text-[#2563EB]" />,
      onClick: () => onNavigate('myScans'),
    },
    {
      label: 'Completed Scans',
      value: completedCount,
      icon: <CheckCircle2 className="w-5 h-5 text-[#16A34A]" />,
      onClick: () => onNavigate('myScans'),
    },
    {
      label: 'Discovered Assets (Observations)',
      value: filteredAssets.length,
      icon: <Globe className="w-5 h-5 text-[#0F1E36]" />,
      onClick: () => onNavigate('assets'),
    },
    {
      label: 'Detected Findings',
      value: filteredFindings.length,
      icon: <ShieldAlert className="w-5 h-5 text-[#DC2626]" />,
      onClick: () => onNavigate('findings'),
    },
  ];

  return (
    <div className="space-y-4">
      {/* Top Controls & Quick Actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-[#0F1E36]">Dashboard</h1>
          <p className="text-xs text-slate-500">
            Personal workspace overview for your owned scans, assets, and findings
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={timeRange}
            onChange={(e) => setTimeRange(e.target.value as '7d' | '30d' | 'all')}
            className="px-3 py-1.5 text-xs bg-white border border-[#E2E8F0] rounded-[4px] font-medium"
          >
            <option value="7d">Last 7 Days</option>
            <option value="30d">Last 30 Days</option>
            <option value="all">All Time</option>
          </select>
          <button
            type="button"
            onClick={() => onNavigate('newScan')}
            className="px-3.5 py-1.5 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-[4px] flex items-center gap-1.5"
          >
            <PlusCircle className="w-3.5 h-3.5" />
            <span>New Scan</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate('assets')}
            className="px-3 py-1.5 text-xs font-medium bg-white border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50"
          >
            View Assets
          </button>
          <button
            type="button"
            onClick={() => onNavigate('findings')}
            className="px-3 py-1.5 text-xs font-medium bg-white border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50"
          >
            View Findings
          </button>
          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="px-3 py-1.5 text-xs font-medium bg-white border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50 flex items-center gap-1"
          >
            <FileBarChart2 className="w-3.5 h-3.5 text-[#2563EB]" />
            <span>View Reports</span>
          </button>
        </div>
      </div>

      {/* 5 Overview Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        {kpis.map((card) => (
          <button
            key={card.label}
            type="button"
            onClick={card.onClick}
            className="enterprise-card p-4 text-left hover:border-[#2563EB] transition-colors flex items-center justify-between"
          >
            <div>
              <div className="text-[11px] font-medium text-slate-500">{card.label}</div>
              <div className="tabular-tech text-2xl font-bold text-[#0F1E36] mt-1">{card.value}</div>
            </div>
            <div className="p-2 bg-slate-50 border border-[#E2E8F0] rounded-[6px]">{card.icon}</div>
          </button>
        ))}
      </div>

      {/* Empty State Invite when account has 0 scans */}
      {filteredScans.length === 0 ? (
        <div className="enterprise-card p-8 text-center space-y-3">
          <Radar className="w-8 h-8 text-[#2563EB] mx-auto" />
          <div className="text-sm font-bold text-[#0F1E36]">No Scans Executed Yet</div>
          <p className="text-xs text-slate-500 max-w-md mx-auto">
            Start a Sequential Pipeline assessment or an Independent Tool scan on an authorized external target to populate your workspace.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('newScan')}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-[4px]"
          >
            <PlusCircle className="w-4 h-4" />
            <span>Start First Scan</span>
          </button>
        </div>
      ) : (
        <>
          {/* Charts & Summaries */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="enterprise-card p-4">
              <h3 className="text-xs font-bold text-[#0F1E36] mb-3">Scan Status Distribution</h3>
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={statusChartData} dataKey="value" nameKey="name" innerRadius={36} outerRadius={62}>
                      {statusChartData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="enterprise-card p-4">
              <h3 className="text-xs font-bold text-[#0F1E36] mb-3">Findings by Severity</h3>
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={severityChartData} margin={{ top: 4, right: 4, left: -24, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis dataKey="name" tick={{ fontSize: 10, fill: '#64748B' }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 10, fill: '#64748B' }} />
                    <Tooltip />
                    <Bar dataKey="count" radius={[3, 3, 0, 0]}>
                      {severityChartData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="enterprise-card p-4">
              <h3 className="text-xs font-bold text-[#0F1E36] mb-3">Asset Types Distribution</h3>
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={assetTypeData} margin={{ top: 4, right: 4, left: -24, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis dataKey="name" tick={{ fontSize: 10, fill: '#64748B' }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 10, fill: '#64748B' }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#0F1E36" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Recent Scans Table */}
          <div className="enterprise-card overflow-hidden">
            <div className="px-4 py-3 border-b border-[#E2E8F0] flex items-center justify-between">
              <h3 className="text-xs font-bold text-[#0F1E36]">Recent Scans</h3>
              <button
                type="button"
                onClick={() => onNavigate('myScans')}
                className="text-xs font-semibold text-[#2563EB] hover:underline flex items-center gap-1"
              >
                <span>View All Scans</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                    <th className="py-2.5 px-3.5">Scan ID</th>
                    <th className="py-2.5 px-3.5">Target</th>
                    <th className="py-2.5 px-3.5">Mode</th>
                    <th className="py-2.5 px-3.5">Tool</th>
                    <th className="py-2.5 px-3.5">Findings Count</th>
                    <th className="py-2.5 px-3.5">Status</th>
                    <th className="py-2.5 px-3.5">Started / Created At</th>
                    <th className="py-2.5 px-3.5 text-center">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0] text-xs">
                  {filteredScans.slice(0, 5).map((s) => (
                    <tr key={s.scanId} className="hover:bg-slate-50">
                      <td className="py-2.5 px-3.5 tabular-tech font-semibold text-[#0F1E36]">
                        {s.scanId}
                      </td>
                      <td className="py-2.5 px-3.5 tabular-tech text-[#2563EB] font-medium">
                        {s.target}
                      </td>
                      <td className="py-2.5 px-3.5 capitalize">{s.mode}</td>
                      <td className="py-2.5 px-3.5 tabular-tech">{s.tool || 'Pipeline'}</td>
                      <td className="py-2.5 px-3.5 tabular-tech font-bold">
                        {s.findingsCount}
                        {s.isPartial && (
                          <span className="ml-1.5 text-[10px] font-medium text-amber-700">(Partial)</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3.5">
                        <ScanStatusBadge status={s.status} />
                      </td>
                      <td className="py-2.5 px-3.5 tabular-tech text-slate-500">
                        {s.startedAt || s.createdAt}
                      </td>
                      <td className="py-2.5 px-3.5 text-center">
                        <button
                          type="button"
                          onClick={() => onOpenScanDetails(s.scanId)}
                          className="px-2.5 py-1 text-[11px] font-semibold border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
                        >
                          View Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
