import React, { useEffect, useMemo, useState } from 'react';
import { Eye, RefreshCw, RotateCcw, Search, X } from 'lucide-react';
import { AssetItem, AssetType, ScopeStatus } from '../types/yemscan';
import { ScopeBadge } from '../components/common/Badges';

interface AssetsPageProps {
  assets: AssetItem[];
  fixedScanId?: string;
  initialTab?: 'all' | AssetType;
  onOpenScanDetails: (scanId: string) => void;
  onRefresh?: () => void;
}

export const AssetsPage: React.FC<AssetsPageProps> = ({
  assets,
  fixedScanId,
  initialTab,
  onOpenScanDetails,
  onRefresh,
}) => {
  const [tab, setTab] = useState<'all' | AssetType>(initialTab || 'all');
  const [search, setSearch] = useState('');
  const [scopeFilter, setScopeFilter] = useState<'all' | ScopeStatus>('all');
  const [drawerAsset, setDrawerAsset] = useState<AssetItem | null>(null);

  useEffect(() => {
    if (initialTab) {
      setTab(initialTab);
    }
  }, [initialTab]);

  const scopedAssets = useMemo(
    () => (fixedScanId ? assets.filter((a) => a.scanId === fixedScanId) : assets),
    [assets, fixedScanId]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scopedAssets.filter((a) => {
      if (tab !== 'all' && a.type !== tab) return false;
      if (scopeFilter !== 'all' && a.scopeStatus !== scopeFilter) return false;
      if (q && !a.value.toLowerCase().includes(q) && !a.target.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [scopedAssets, tab, scopeFilter, search]);

  return (
    <div className="space-y-4">
      {/* Summary Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
        {(
          [
            { id: 'all', label: 'Total Asset Observations', count: scopedAssets.length, color: 'text-[#0F1E36]' },
            {
              id: 'domain',
              label: 'Subdomains',
              count: scopedAssets.filter((a) => a.type === 'domain').length,
              color: 'text-[#2563EB]',
            },
            {
              id: 'host_port',
              label: 'Open Ports',
              count: scopedAssets.filter((a) => a.type === 'host_port').length,
              color: 'text-[#0F1E36]',
            },
            {
              id: 'web_service',
              label: 'Web Services',
              count: scopedAssets.filter((a) => a.type === 'web_service').length,
              color: 'text-[#16A34A]',
            },
            {
              id: 'api_endpoint',
              label: 'API Endpoints',
              count: scopedAssets.filter((a) => a.type === 'api_endpoint').length,
              color: 'text-[#EA580C]',
            },
          ] as const
        ).map((card) => (
          <button
            key={card.id}
            type="button"
            onClick={() => setTab(card.id)}
            className={`enterprise-card p-3 text-left transition-colors cursor-pointer ${
              tab === card.id ? 'border-[#2563EB] ring-1 ring-[#2563EB]/20 bg-blue-50/30' : 'hover:border-[#2563EB]'
            }`}
          >
            <div className="text-slate-500">{card.label}</div>
            <div className={`tabular-tech text-xl font-bold mt-0.5 ${card.color}`}>{card.count}</div>
          </button>
        ))}
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-[#E2E8F0] pb-2">
        {(
          [
            { id: 'all', label: 'All Assets' },
            { id: 'domain', label: 'Domains & Subdomains' },
            { id: 'host_port', label: 'Hosts & Ports' },
            { id: 'web_service', label: 'Web Services' },
            { id: 'api_endpoint', label: 'API Endpoints' },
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

      {/* Filters */}
      <div className="enterprise-card p-3 flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2.5 left-3" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by asset value or target..."
            className="w-full pl-8 pr-3 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
          />
        </div>
        <select
          value={scopeFilter}
          onChange={(e) => setScopeFilter(e.target.value as 'all' | ScopeStatus)}
          className="px-3 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
        >
          <option value="all">Scope: All</option>
          <option value="in_scope_full">in_scope_full</option>
          <option value="third_party_passive">third_party_passive</option>
          <option value="external_redirect">external_redirect</option>
        </select>
        <button
          type="button"
          onClick={() => {
            setSearch('');
            setScopeFilter('all');
          }}
          className="px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50 flex items-center gap-1"
        >
          <RotateCcw className="w-3 h-3" />
          <span>Clear Filters</span>
        </button>
        {onRefresh && (
          <button
            type="button"
            onClick={onRefresh}
            className="px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50 flex items-center gap-1"
          >
            <RefreshCw className="w-3 h-3" />
            <span>Refresh</span>
          </button>
        )}
      </div>

      {/* Dynamic Table per Tab */}
      <div className="enterprise-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                {tab === 'all' && (
                  <>
                    <th className="py-2.5 px-3">Type</th>
                    <th className="py-2.5 px-3">Value</th>
                    <th className="py-2.5 px-3">Scope Status</th>
                    <th className="py-2.5 px-3">Scan</th>
                    <th className="py-2.5 px-3">Discovered At</th>
                  </>
                )}
                {tab === 'domain' && (
                  <>
                    <th className="py-2.5 px-3">Domain</th>
                    <th className="py-2.5 px-3">Parent / Source</th>
                    <th className="py-2.5 px-3">Scope Status</th>
                    <th className="py-2.5 px-3">Discovered At</th>
                  </>
                )}
                {tab === 'host_port' && (
                  <>
                    <th className="py-2.5 px-3">Host / IP</th>
                    <th className="py-2.5 px-3">Port</th>
                    <th className="py-2.5 px-3">Protocol</th>
                    <th className="py-2.5 px-3">Service</th>
                  </>
                )}
                {tab === 'web_service' && (
                  <>
                    <th className="py-2.5 px-3">URL</th>
                    <th className="py-2.5 px-3">Status Code</th>
                    <th className="py-2.5 px-3">Title</th>
                    <th className="py-2.5 px-3">Technologies</th>
                  </>
                )}
                {tab === 'api_endpoint' && (
                  <>
                    <th className="py-2.5 px-3">URL / Path</th>
                    <th className="py-2.5 px-3">Method</th>
                    <th className="py-2.5 px-3">Status Code</th>
                    <th className="py-2.5 px-3">Content Length</th>
                  </>
                )}
                <th className="py-2.5 px-3 text-center">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-xs">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    {scopedAssets.length === 0 ? 'No Assets discovered yet.' : 'No Matches.'}
                  </td>
                </tr>
              ) : (
                filtered.map((a) => (
                  <tr key={a.id} className="hover:bg-slate-50">
                    {tab === 'all' && (
                      <>
                        <td className="py-2.5 px-3 tabular-tech font-semibold">{a.type}</td>
                        <td className="py-2.5 px-3 tabular-tech text-[#2563EB]">{a.value}</td>
                        <td className="py-2.5 px-3"><ScopeBadge scopeStatus={a.scopeStatus} /></td>
                        <td className="py-2.5 px-3 tabular-tech">{a.scanId}</td>
                        <td className="py-2.5 px-3 tabular-tech text-slate-500">{a.discoveredAt}</td>
                      </>
                    )}
                    {tab === 'domain' && (
                      <>
                        <td className="py-2.5 px-3 tabular-tech text-[#2563EB] font-semibold">{a.value}</td>
                        <td className="py-2.5 px-3 tabular-tech">{a.parentSource || 'N/A'}</td>
                        <td className="py-2.5 px-3"><ScopeBadge scopeStatus={a.scopeStatus} /></td>
                        <td className="py-2.5 px-3 tabular-tech text-slate-500">{a.discoveredAt}</td>
                      </>
                    )}
                    {tab === 'host_port' && (
                      <>
                        <td className="py-2.5 px-3 tabular-tech font-semibold">{a.hostIp || a.value}</td>
                        <td className="py-2.5 px-3 tabular-tech">{a.port ?? 'N/A'}</td>
                        <td className="py-2.5 px-3 tabular-tech">{a.protocol || 'N/A'}</td>
                        <td className="py-2.5 px-3">{a.service || 'N/A'}</td>
                      </>
                    )}
                    {tab === 'web_service' && (
                      <>
                        <td className="py-2.5 px-3 tabular-tech text-[#2563EB]">{a.value}</td>
                        <td className="py-2.5 px-3 tabular-tech">{a.statusCode ?? 'N/A'}</td>
                        <td className="py-2.5 px-3">{a.title || 'N/A'}</td>
                        <td className="py-2.5 px-3 tabular-tech text-[11px]">
                          {a.technologies && a.technologies.length > 0 ? a.technologies.join(', ') : 'N/A'}
                        </td>
                      </>
                    )}
                    {tab === 'api_endpoint' && (
                      <>
                        <td className="py-2.5 px-3 tabular-tech text-[#2563EB]">{a.value}</td>
                        <td className="py-2.5 px-3 tabular-tech font-bold">{a.method || 'GET'}</td>
                        <td className="py-2.5 px-3 tabular-tech">{a.statusCode ?? 'N/A'}</td>
                        <td className="py-2.5 px-3 tabular-tech">{a.contentLength ?? 'N/A'}</td>
                      </>
                    )}
                    <td className="py-2.5 px-3 text-center">
                      <button
                        type="button"
                        onClick={() => setDrawerAsset(a)}
                        className="px-2 py-1 text-[11px] border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100 inline-flex items-center gap-1"
                      >
                        <Eye className="w-3 h-3 text-[#2563EB]" />
                        <span>View Details</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Asset Details Drawer */}
      {drawerAsset && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 flex justify-end">
          <div className="w-full max-w-md bg-white h-full border-l border-[#E2E8F0] p-5 flex flex-col justify-between overflow-y-auto text-xs">
            <div className="space-y-3">
              <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-3">
                <span className="tabular-tech font-bold text-sm text-[#0F1E36] break-all">
                  {drawerAsset.value}
                </span>
                <button type="button" onClick={() => setDrawerAsset(null)}>
                  <X className="w-4 h-4 text-slate-500" />
                </button>
              </div>
              <div className="p-3 bg-slate-50 border border-[#E2E8F0] rounded-[6px] space-y-1.5">
                <div><strong>Scope Status:</strong> <ScopeBadge scopeStatus={drawerAsset.scopeStatus} /></div>
                <div><strong>Scope Reason:</strong> {drawerAsset.scopeReason}</div>
                <div><strong>Discovered Stage:</strong> {drawerAsset.discoveredStage}</div>
                <div><strong>Scan ID:</strong> <span className="tabular-tech">{drawerAsset.scanId}</span></div>
              </div>
            </div>
            {!fixedScanId && (
              <button
                type="button"
                onClick={() => {
                  onOpenScanDetails(drawerAsset.scanId);
                  setDrawerAsset(null);
                }}
                className="w-full py-2 font-semibold text-white bg-[#2563EB] rounded-[4px]"
              >
                View Scan
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
