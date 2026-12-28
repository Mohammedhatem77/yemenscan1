import React, { useEffect, useMemo, useState } from 'react';
import { Eye, RefreshCw, RotateCcw, Search, X } from 'lucide-react';
import { AssetItem, AssetType, ScopeStatus, ToolId } from '../types/yemscan';
import { ScopeBadge } from '../components/common/Badges';

const STANDALONE_TOOL_ASSET_TYPES: Record<ToolId, AssetType[]> = {
  subfinder: ['domain'],
  naabu: ['host_port'],
  httpx: ['web_service'],
  kiterunner: ['api_endpoint'],
  origin: ['web_service'],
  wapiti: ['web_service'],
  nuclei: ['web_service'],
};

const ASSET_TAB_META: ReadonlyArray<{ id: AssetType; label: string }> = [
  { id: 'domain', label: 'Domains & Subdomains' },
  { id: 'host_port', label: 'Hosts & Ports' },
  { id: 'web_service', label: 'Web Services' },
  { id: 'api_endpoint', label: 'API Endpoints' },
];

interface AssetsPageProps {
  assets: AssetItem[];
  fixedScanId?: string;
  standaloneTool?: ToolId;
  initialTab?: 'all' | AssetType;
  onOpenScanDetails: (scanId: string) => void;
  onRefresh?: () => void;
}

export const AssetsPage: React.FC<AssetsPageProps> = ({
  assets,
  fixedScanId,
  standaloneTool,
  initialTab,
  onOpenScanDetails,
  onRefresh,
}) => {
  const scopedAssets = useMemo(
    () => (fixedScanId ? assets.filter((a) => a.scanId === fixedScanId) : assets),
    [assets, fixedScanId]
  );

  const visibleAssetTypes = useMemo<AssetType[]>(() => {
    if (!standaloneTool) {
      return ['domain', 'host_port', 'web_service', 'api_endpoint'];
    }
    const base = [...(STANDALONE_TOOL_ASSET_TYPES[standaloneTool] || ['web_service'])];
    scopedAssets.forEach((a) => {
      if (!base.includes(a.type)) base.push(a.type);
    });
    return base;
  }, [standaloneTool, scopedAssets]);

  const defaultTab: 'all' | AssetType =
    standaloneTool && visibleAssetTypes.length === 1 ? visibleAssetTypes[0] : 'all';

  const [tab, setTab] = useState<'all' | AssetType>(initialTab || defaultTab);
  const [search, setSearch] = useState('');
  const [scopeFilter, setScopeFilter] = useState<'all' | ScopeStatus>('all');
  const [drawerAsset, setDrawerAsset] = useState<AssetItem | null>(null);

  useEffect(() => {
    if (initialTab && (!standaloneTool || initialTab === 'all' || visibleAssetTypes.includes(initialTab))) {
      setTab(initialTab);
    }
  }, [initialTab, standaloneTool, visibleAssetTypes]);

  useEffect(() => {
    if (standaloneTool) {
      if (visibleAssetTypes.length === 1) {
        setTab(visibleAssetTypes[0]);
      } else if (tab !== 'all' && !visibleAssetTypes.includes(tab)) {
        setTab('all');
      }
    }
  }, [standaloneTool, fixedScanId, visibleAssetTypes, tab]);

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

  const visibleTabs = useMemo(() => {
    if (!standaloneTool) {
      return [
        { id: 'all' as const, label: 'All Assets' },
        ...ASSET_TAB_META,
      ];
    }
    const matching = ASSET_TAB_META.filter((t) => visibleAssetTypes.includes(t.id));
    if (matching.length > 1) {
      return [{ id: 'all' as const, label: 'All Assets' }, ...matching];
    }
    return matching;
  }, [standaloneTool, visibleAssetTypes]);

  const summaryGridClass = standaloneTool
    ? visibleAssetTypes.length === 1
      ? 'grid grid-cols-2 gap-3 text-xs'
      : 'grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs'
    : 'grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs';

  return (
    <div className="space-y-4">
      {/* Summary Cards */}
      <div className={summaryGridClass}>
        <button
          type="button"
          onClick={() => setTab(standaloneTool && visibleAssetTypes.length === 1 ? visibleAssetTypes[0] : 'all')}
          className={`enterprise-card p-3 text-left transition-colors cursor-pointer ${
            tab === 'all' ? 'border-[#2563EB] ring-1 ring-[#2563EB]/20 bg-blue-50/30' : 'hover:border-[#2563EB]'
          }`}
        >
          <div className="text-slate-500">Total Asset Observations</div>
          <div className="tabular-tech text-xl font-bold text-[#0F1E36] mt-0.5">{scopedAssets.length}</div>
        </button>
        {visibleAssetTypes.includes('domain') && (
          <button
            type="button"
            onClick={() => setTab('domain')}
            className={`enterprise-card p-3 text-left transition-colors cursor-pointer ${
              tab === 'domain' ? 'border-[#2563EB] ring-1 ring-[#2563EB]/20 bg-blue-50/30' : 'hover:border-[#2563EB]'
            }`}
          >
            <div className="text-slate-500">Subdomains</div>
            <div className="tabular-tech text-xl font-bold text-[#2563EB] mt-0.5">
              {scopedAssets.filter((a) => a.type === 'domain').length}
            </div>
          </button>
        )}
        {visibleAssetTypes.includes('host_port') && (
          <button
            type="button"
            onClick={() => setTab('host_port')}
            className={`enterprise-card p-3 text-left transition-colors cursor-pointer ${
              tab === 'host_port' ? 'border-[#2563EB] ring-1 ring-[#2563EB]/20 bg-blue-50/30' : 'hover:border-[#2563EB]'
            }`}
          >
            <div className="text-slate-500">Open Ports</div>
            <div className="tabular-tech text-xl font-bold text-[#0F1E36] mt-0.5">
              {scopedAssets.filter((a) => a.type === 'host_port').length}
            </div>
          </button>
        )}
        {visibleAssetTypes.includes('web_service') && (
          <button
            type="button"
            onClick={() => setTab('web_service')}
            className={`enterprise-card p-3 text-left transition-colors cursor-pointer ${
              tab === 'web_service' ? 'border-[#2563EB] ring-1 ring-[#2563EB]/20 bg-blue-50/30' : 'hover:border-[#2563EB]'
            }`}
          >
            <div className="text-slate-500">Web Services</div>
            <div className="tabular-tech text-xl font-bold text-[#16A34A] mt-0.5">
              {scopedAssets.filter((a) => a.type === 'web_service').length}
            </div>
          </button>
        )}
        {visibleAssetTypes.includes('api_endpoint') && (
          <button
            type="button"
            onClick={() => setTab('api_endpoint')}
            className={`enterprise-card p-3 text-left transition-colors cursor-pointer ${
              tab === 'api_endpoint' ? 'border-[#2563EB] ring-1 ring-[#2563EB]/20 bg-blue-50/30' : 'hover:border-[#2563EB]'
            }`}
          >
            <div className="text-slate-500">API Endpoints</div>
            <div className="tabular-tech text-xl font-bold text-[#EA580C] mt-0.5">
              {scopedAssets.filter((a) => a.type === 'api_endpoint').length}
            </div>
          </button>
        )}
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-[#E2E8F0] pb-2">
        {visibleTabs.map((t) => (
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
                    <th className="py-2.5 px-3">
                      {standaloneTool === 'origin'
                        ? 'Host IP'
                        : standaloneTool === 'wapiti' || standaloneTool === 'nuclei'
                        ? 'Scope Status'
                        : 'Status Code'}
                    </th>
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
                        <td className="py-2.5 px-3 tabular-tech">
                          {standaloneTool === 'origin' ? (
                            a.hostIp || '—'
                          ) : standaloneTool === 'wapiti' || standaloneTool === 'nuclei' ? (
                            <ScopeBadge scopeStatus={a.scopeStatus} />
                          ) : (
                            a.statusCode ?? 'N/A'
                          )}
                        </td>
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
