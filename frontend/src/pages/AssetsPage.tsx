import React, { useEffect, useMemo, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Eye,
  RefreshCw,
  RotateCcw,
  Search,
  X,
} from 'lucide-react';
import { AssetItem, AssetType, ScopeStatus, ToolId } from '../types/yemscan';
import { ScopeBadge } from '../components/common/Badges';
import { useLanguage } from '../i18n';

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
  onViewRelatedFindings?: (scanId: string) => void;
  onRefresh?: () => void;
}

export const AssetsPage: React.FC<AssetsPageProps> = ({
  assets,
  fixedScanId,
  standaloneTool,
  initialTab,
  onOpenScanDetails,
  onViewRelatedFindings,
  onRefresh,
}) => {
  const { tr } = useLanguage();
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
  const [scanFilter, setScanFilter] = useState('all');
  const [page, setPage] = useState(1);
  const pageSize = 15;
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

  const availableScanIds = useMemo(
    () => Array.from(new Set(scopedAssets.map((a) => a.scanId))),
    [scopedAssets]
  );

  const uniqueHostsCount = useMemo(() => {
    const hosts = new Set(
      scopedAssets
        .filter((a) => a.scopeStatus === 'in_scope_full')
        .map((a) => a.hostIp || a.value.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0])
    );
    return hosts.size;
  }, [scopedAssets]);

  const nonInScopeTotal = useMemo(
    () =>
      scopedAssets.filter(
        (a) => a.scopeStatus === 'third_party_passive' || a.scopeStatus === 'external_redirect'
      ).length,
    [scopedAssets]
  );

  const scopeCounts = useMemo(() => {
    const base = scopedAssets.filter((a) => {
      if (tab !== 'all' && a.type !== tab) return false;
      if (!fixedScanId && scanFilter !== 'all' && a.scanId !== scanFilter) return false;
      return true;
    });
    return {
      all: base.length,
      in_scope_full: base.filter((a) => a.scopeStatus === 'in_scope_full').length,
      third_party_passive: base.filter((a) => a.scopeStatus === 'third_party_passive').length,
      external_redirect: base.filter((a) => a.scopeStatus === 'external_redirect').length,
    };
  }, [scopedAssets, tab, fixedScanId, scanFilter]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scopedAssets.filter((a) => {
      if (tab !== 'all' && a.type !== tab) return false;
      if (scopeFilter !== 'all' && a.scopeStatus !== scopeFilter) return false;
      if (!fixedScanId && scanFilter !== 'all' && a.scanId !== scanFilter) return false;
      if (q && !a.value.toLowerCase().includes(q) && !a.target.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [scopedAssets, tab, scopeFilter, fixedScanId, scanFilter, search]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const pagedAssets = filtered.slice((page - 1) * pageSize, page * pageSize);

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
      {!fixedScanId && (
        <div>
          <h1 className="text-lg font-bold text-white tracking-tight">
            {tr('Attack Surface & Assets', 'سطح الهجوم والأصول المكتشفة')}
          </h1>
          <p className="text-xs text-slate-400">
            {tr(
              'Discovered asset observations across your owned scans (third-party observations are strictly separated from authorized scope)',
              'الأصول المكتشفة عبر عمليات الفحص الخاصة بك مع عزل أصول الطرف الثالث عن النطاق المصرح'
            )}
          </p>
        </div>
      )}

      {/* Summary Bento Cards (scoped cleanly for standalone tools, full 6 Bento cards globally) */}
      <div
        className={
          standaloneTool
            ? summaryGridClass
            : 'grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3 text-xs'
        }
      >
        <button
          type="button"
          onClick={() => {
            setTab(standaloneTool && visibleAssetTypes.length === 1 ? visibleAssetTypes[0] : 'all');
            setPage(1);
          }}
          className={`bento-card p-3.5 text-start transition-colors cursor-pointer ${
            tab === 'all' ? 'border-[#3B82F6]/60 bg-[#152238]/60' : ''
          }`}
        >
          <div className="text-slate-400">{tr('Total Observations', 'إجمالي المشاهدات')}</div>
          <div className="tabular-tech text-xl font-bold text-white mt-1">
            {scopedAssets.length}
          </div>
          <div className="text-[10px] text-slate-500 mt-0.5">{tr('Per-scan observations', 'عبر الفحوصات')}</div>
        </button>

        {visibleAssetTypes.includes('domain') && (
          <button
            type="button"
            onClick={() => {
              setTab('domain');
              setPage(1);
            }}
            className={`bento-card p-3.5 text-start transition-colors cursor-pointer ${
              tab === 'domain' ? 'border-[#3B82F6]/60 bg-[#152238]/60' : ''
            }`}
          >
            <div className="text-slate-400">{tr('Subdomains', 'النطاقات الفرعية')}</div>
            <div className="tabular-tech text-xl font-bold text-[#38BDF8] mt-1">
              {scopedAssets.filter((a) => a.type === 'domain').length}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">{tr('Domain records', 'سجلات النطاق')}</div>
          </button>
        )}

        {!standaloneTool && (
          <div className="bento-card p-3.5">
            <div className="text-slate-400">{tr('Unique In-Scope Hosts', 'المضيفون ضمن النطاق')}</div>
            <div className="tabular-tech text-xl font-bold text-[#10B981] mt-1">
              {uniqueHostsCount}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">
              {nonInScopeTotal > 0
                ? tr(
                    `Excludes ${nonInScopeTotal} 3rd-party / redirect obs.`,
                    `يستثني ${nonInScopeTotal} طرف ثالث / تحويل خارجي`
                  )
                : tr('Excludes 3rd-party', 'بدون الطرف الثالث')}
            </div>
          </div>
        )}

        {visibleAssetTypes.includes('host_port') && (
          <button
            type="button"
            onClick={() => {
              setTab('host_port');
              setPage(1);
            }}
            className={`bento-card p-3.5 text-start transition-colors cursor-pointer ${
              tab === 'host_port' ? 'border-[#3B82F6]/60 bg-[#152238]/60' : ''
            }`}
          >
            <div className="text-slate-400">{tr('Open Ports', 'المنافذ المفتوحة')}</div>
            <div className="tabular-tech text-xl font-bold text-[#06B6D4] mt-1">
              {scopedAssets.filter((a) => a.type === 'host_port').length}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">{tr('Confirmed ports', 'منافذ مؤكدة')}</div>
          </button>
        )}

        {visibleAssetTypes.includes('web_service') && (
          <button
            type="button"
            onClick={() => {
              setTab('web_service');
              setPage(1);
            }}
            className={`bento-card p-3.5 text-start transition-colors cursor-pointer ${
              tab === 'web_service' ? 'border-[#3B82F6]/60 bg-[#152238]/60' : ''
            }`}
          >
            <div className="text-slate-400">{tr('Web Services', 'خدمات الويب')}</div>
            <div className="tabular-tech text-xl font-bold text-[#A855F7] mt-1">
              {scopedAssets.filter((a) => a.type === 'web_service').length}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">{tr('Probed HTTP/HTTPS', 'خدمات حية')}</div>
          </button>
        )}

        {visibleAssetTypes.includes('api_endpoint') && (
          <button
            type="button"
            onClick={() => {
              setTab('api_endpoint');
              setPage(1);
            }}
            className={`bento-card p-3.5 text-start transition-colors cursor-pointer ${
              tab === 'api_endpoint' ? 'border-[#3B82F6]/60 bg-[#152238]/60' : ''
            }`}
          >
            <div className="text-slate-400">{tr('API Endpoints', 'مسارات API')}</div>
            <div className="tabular-tech text-xl font-bold text-[#F97316] mt-1">
              {scopedAssets.filter((a) => a.type === 'api_endpoint').length}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">{tr('Discovered routes', 'واجهات مكتشفة')}</div>
          </button>
        )}
      </div>

      {/* Type Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-[#1E293B] pb-2.5">
        {visibleTabs.map((t) => {
          const localizedLabel =
            t.id === 'all'
              ? tr('All Assets', 'جميع الأصول')
              : t.id === 'domain'
              ? tr('Domains & Subdomains', 'النطاقات الفرعية')
              : t.id === 'host_port'
              ? tr('Hosts & Ports', 'المضيفون والمنافذ')
              : t.id === 'web_service'
              ? tr('Web Services', 'خدمات الويب')
              : tr('API Endpoints', 'مسارات API');
          return (
          <button
            key={t.id}
            type="button"
            onClick={() => {
              setTab(t.id);
              setPage(1);
            }}
            className={`px-3.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors ${
              tab === t.id
                ? 'bg-[#152238] text-white border-[#3B82F6]/45'
                : 'bg-[#111827] border-[#1E293B] text-slate-400 hover:text-slate-200'
            }`}
          >
            {localizedLabel}
          </button>
          );
        })}
      </div>

      {/* Filters & Search */}
      <div className="bento-card p-3.5 flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute top-2.5 left-3" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search by asset value or target..."
            className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
          />
        </div>

        <select
          value={scopeFilter}
          onChange={(e) => {
            setScopeFilter(e.target.value as 'all' | ScopeStatus);
            setPage(1);
          }}
          className="px-3 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
        >
          {standaloneTool ? (
            <>
              <option value="all">Scope Status: All</option>
              <option value="in_scope_full">in_scope_full</option>
              <option value="third_party_passive">third_party_passive</option>
              <option value="external_redirect">external_redirect</option>
            </>
          ) : (
            <>
              <option value="all">
                {tr(`Scope Status: All (${scopeCounts.all})`, `حالة النطاق: الكل (${scopeCounts.all})`)}
              </option>
              <option value="in_scope_full">
                {tr(
                  `In-Scope Authorized (${scopeCounts.in_scope_full})`,
                  `ضمن النطاق المصرح (${scopeCounts.in_scope_full})`
                )}
              </option>
              <option value="third_party_passive">
                {tr(
                  `Third-Party Passive (${scopeCounts.third_party_passive})`,
                  `طرف ثالث سلبي — رصد فقط (${scopeCounts.third_party_passive})`
                )}
              </option>
              <option value="external_redirect">
                {tr(
                  `External Redirect (${scopeCounts.external_redirect})`,
                  `تحويل خارجي — خارج النطاق (${scopeCounts.external_redirect})`
                )}
              </option>
            </>
          )}
        </select>

        {!fixedScanId && (
          <select
            value={scanFilter}
            onChange={(e) => {
              setScanFilter(e.target.value);
              setPage(1);
            }}
            className="tabular-tech px-3 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
          >
            <option value="all">Scan ID: All</option>
            {availableScanIds.map((id) => (
              <option key={id} value={id}>
                {id}
              </option>
            ))}
          </select>
        )}

        <button
          type="button"
          onClick={() => {
            setSearch('');
            setScopeFilter('all');
            setScanFilter('all');
            setPage(1);
          }}
          className="px-2.5 py-1.5 text-xs text-slate-300 bg-[#0D1321] border border-[#1E293B] rounded-lg hover:text-white flex items-center gap-1"
        >
          <RotateCcw className="w-3 h-3" />
          <span>Clear Filters</span>
        </button>

        {onRefresh && (
          <button
            type="button"
            onClick={onRefresh}
            className="px-2.5 py-1.5 text-xs text-slate-300 bg-[#0D1321] border border-[#1E293B] rounded-lg hover:text-white flex items-center gap-1"
          >
            <RefreshCw className="w-3 h-3 text-[#06B6D4]" />
            <span>Refresh</span>
          </button>
        )}
      </div>

      {/* Type-Specific Table (Unavailable fields strictly render 'N/A', never invented values) */}
      <div className="bento-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-medium text-slate-400">
                {tab === 'all' && (
                  <>
                    <th className="py-2.5 px-3.5">Type</th>
                    <th className="py-2.5 px-3.5">Value</th>
                    <th className="py-2.5 px-3.5">Scope Status</th>
                    <th className="py-2.5 px-3.5">Scan</th>
                    <th className="py-2.5 px-3.5">Discovered At</th>
                  </>
                )}
                {tab === 'domain' && (
                  <>
                    <th className="py-2.5 px-3.5">Domain</th>
                    <th className="py-2.5 px-3.5">Parent / Source</th>
                    <th className="py-2.5 px-3.5">Scope Status</th>
                    <th className="py-2.5 px-3.5">Discovered At</th>
                  </>
                )}
                {tab === 'host_port' && (
                  <>
                    <th className="py-2.5 px-3.5">Host / IP</th>
                    <th className="py-2.5 px-3.5">Port</th>
                    <th className="py-2.5 px-3.5">Protocol</th>
                    <th className="py-2.5 px-3.5">Service</th>
                    {!standaloneTool && <th className="py-2.5 px-3.5">{tr('Scope Status', 'حالة النطاق')}</th>}
                  </>
                )}
                {tab === 'web_service' && (
                  <>
                    <th className="py-2.5 px-3.5">URL</th>
                    <th className="py-2.5 px-3.5">
                      {standaloneTool === 'origin'
                        ? tr('Host IP', 'عنوان IP المضيف')
                        : standaloneTool === 'wapiti' || standaloneTool === 'nuclei'
                        ? tr('Scope Status', 'حالة النطاق')
                        : tr('Status Code', 'رمز الحالة')}
                    </th>
                    {!standaloneTool && <th className="py-2.5 px-3.5">{tr('Scope Status', 'حالة النطاق')}</th>}
                    <th className="py-2.5 px-3.5">{tr('Title', 'العنوان')}</th>
                    <th className="py-2.5 px-3.5">{tr('Technologies', 'التقنيات')}</th>
                  </>
                )}
                {tab === 'api_endpoint' && (
                  <>
                    <th className="py-2.5 px-3.5">URL / Path</th>
                    <th className="py-2.5 px-3.5">Method</th>
                    <th className="py-2.5 px-3.5">Status Code</th>
                    <th className="py-2.5 px-3.5">Content Length</th>
                    {!standaloneTool && <th className="py-2.5 px-3.5">{tr('Verification', 'التحقق')}</th>}
                  </>
                )}
                <th className="py-2.5 px-3.5 text-center">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]/75 text-xs">
              {pagedAssets.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-9 text-center text-slate-400 px-4">
                    {scopedAssets.length === 0
                      ? 'No Assets discovered yet.'
                      : !standaloneTool && scopeFilter === 'third_party_passive' && !search.trim()
                      ? tr(
                          'No Third-Party Passive SaaS assets were detected in this view — all discovered assets belong directly to the authorized target scope.',
                          'لم يُرصد أي أصل لطرف ثالث سلبي (SaaS خارجي) في هذه النتائج — جميع الأصول المكتشفة تابعة مباشرة لنطاق الهدف المصرح.'
                        )
                      : !standaloneTool && scopeFilter === 'external_redirect' && !search.trim()
                      ? tr(
                          'No External Redirect assets outside the target root domain were detected in this view.',
                          'لم تُرصد أي تحويلات خارجية نحو نطاقات أجنبية خارج النطاق الجذري للهدف في هذه النتائج.'
                        )
                      : 'No Matches.'}
                  </td>
                </tr>
              ) : (
                pagedAssets.map((a) => (
                  <tr key={a.id} className="hover:bg-[#162033]/75 transition-colors">
                    {tab === 'all' && (
                      <>
                        <td className="py-3 px-3.5 tabular-tech font-semibold text-slate-200">
                          {a.type}
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-[#38BDF8]">{a.value}</td>
                        <td className="py-3 px-3.5">
                          <ScopeBadge scopeStatus={a.scopeStatus} />
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-300">{a.scanId}</td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-400">
                          {a.discoveredAt}
                        </td>
                      </>
                    )}
                    {tab === 'domain' && (
                      <>
                        <td className="py-3 px-3.5 tabular-tech text-[#38BDF8] font-semibold">
                          {a.value}
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-300">
                          {a.parentSource || a.discoveredStage || 'N/A'}
                        </td>
                        <td className="py-3 px-3.5">
                          <ScopeBadge scopeStatus={a.scopeStatus} />
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-400">
                          {a.discoveredAt}
                        </td>
                      </>
                    )}
                    {tab === 'host_port' && (
                      <>
                        <td className="py-3 px-3.5 tabular-tech font-semibold text-white">
                          {a.hostIp || a.value}
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-[#38BDF8]">
                          {a.port ?? 'N/A'}
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-300">
                          {a.protocol || 'N/A'}
                        </td>
                        <td className="py-3 px-3.5 text-slate-300">{a.service || 'N/A'}</td>
                        {!standaloneTool && (
                          <td className="py-3 px-3.5">
                            <ScopeBadge scopeStatus={a.scopeStatus} />
                          </td>
                        )}
                      </>
                    )}
                    {tab === 'web_service' && (
                      <>
                        <td className="py-3 px-3.5 tabular-tech text-[#38BDF8]">{a.value}</td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-200">
                          {standaloneTool === 'origin' ? (
                            a.hostIp || '—'
                          ) : standaloneTool === 'wapiti' || standaloneTool === 'nuclei' ? (
                            <ScopeBadge scopeStatus={a.scopeStatus} />
                          ) : (
                            a.statusCode ?? 'N/A'
                          )}
                        </td>
                        {!standaloneTool && (
                          <td className="py-3 px-3.5">
                            <div className="space-y-1">
                              <ScopeBadge scopeStatus={a.scopeStatus} />
                              {a.scopeStatus !== 'in_scope_full' && (a.redirectUrl || a.provider) && (
                                <div className="text-[10.5px] text-slate-400 truncate max-w-[220px]" dir="ltr">
                                  {a.redirectUrl ? `-> ${a.redirectUrl}` : a.provider}
                                </div>
                              )}
                            </div>
                          </td>
                        )}
                        <td className="py-3 px-3.5 text-slate-200">{a.title || 'N/A'}</td>
                        <td className="py-3 px-3.5 tabular-tech text-[11px] text-slate-400">
                          {a.technologies && a.technologies.length > 0
                            ? a.technologies.join(', ')
                            : 'N/A'}
                        </td>
                      </>
                    )}
                    {tab === 'api_endpoint' && (
                      <>
                        <td className="py-3 px-3.5 tabular-tech text-[#38BDF8]">{a.value}</td>
                        <td className="py-3 px-3.5 tabular-tech font-bold text-slate-200">
                          {a.method || 'N/A'}
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-200">
                          {a.statusCode ?? 'N/A'}
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-400">
                          {a.contentLength ?? 'N/A'}
                        </td>
                        {!standaloneTool && (
                          <td className="py-3 px-3.5">
                            <span
                              className={`inline-flex items-center px-2 py-0.5 text-[10.5px] font-semibold rounded border ${
                                a.apiClassification === 'Confirmed'
                                  ? 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35'
                                  : 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35'
                              }`}
                            >
                              {a.apiClassification === 'Confirmed'
                                ? tr('Confirmed', 'مؤكد')
                                : tr('Uncertain', 'غير مؤكد')}
                            </span>
                          </td>
                        )}
                      </>
                    )}
                    <td className="py-3 px-3.5 text-center">
                      <button
                        type="button"
                        onClick={() => setDrawerAsset(a)}
                        className="px-2.5 py-1 text-[11px] font-semibold text-slate-200 bg-[#0D1321] border border-[#1E293B] rounded-md hover:border-[#3B82F6]/50 hover:text-white inline-flex items-center gap-1"
                      >
                        <Eye className="w-3 h-3 text-[#38BDF8]" />
                        <span>View Details</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {totalPages > 1 && (
          <div className="px-4 py-2.5 border-t border-[#1E293B] bg-[#0D1321] flex items-center justify-between text-xs">
            <span className="text-slate-400">
              Showing {pagedAssets.length} of {filtered.length} asset observations
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 rounded bg-[#111827] border border-[#1E293B] text-slate-300 disabled:opacity-40 inline-flex items-center gap-1"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Prev</span>
              </button>
              <span className="tabular-tech text-slate-300">
                {page} / {totalPages}
              </span>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="px-2.5 py-1 rounded bg-[#111827] border border-[#1E293B] text-slate-300 disabled:opacity-40 inline-flex items-center gap-1"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Asset Details Slide-Over Drawer (Spec p.15: No automatic 'Scan External Asset' or scope override) */}
      {drawerAsset && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex justify-end">
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Asset Details"
            className="w-full max-w-md bg-[#0D1321] h-full border-l border-[#1E293B] p-5 flex flex-col justify-between overflow-y-auto text-xs shadow-2xl"
          >
            <div className="space-y-4">
              <div className="flex items-center justify-between border-b border-[#1E293B] pb-3">
                <span className="tabular-tech font-bold text-sm text-[#38BDF8] break-all">
                  {drawerAsset.value}
                </span>
                <button
                  type="button"
                  onClick={() => setDrawerAsset(null)}
                  className="p-1 text-slate-400 hover:text-white"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="p-3.5 bg-[#111827] border border-[#1E293B] rounded-xl space-y-2 text-slate-300">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Asset Type:</span>
                  <span className="tabular-tech font-semibold text-white">{drawerAsset.type}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Scope Status:</span>
                  <ScopeBadge scopeStatus={drawerAsset.scopeStatus} />
                </div>
                <div>
                  <span className="text-slate-400 block mb-0.5">Scope Reason:</span>
                  <span className="text-slate-200">{drawerAsset.scopeReason}</span>
                </div>
                {drawerAsset.provider && (
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">Hosting / Provider:</span>
                    <span className="text-slate-200 text-end">{drawerAsset.provider}</span>
                  </div>
                )}
                {drawerAsset.cname && drawerAsset.cname.length > 0 && (
                  <div>
                    <span className="text-slate-400 block mb-0.5">External CNAME:</span>
                    <span dir="ltr" className="tabular-tech text-[#38BDF8] break-all">
                      {drawerAsset.cname.join(', ')}
                    </span>
                  </div>
                )}
                {drawerAsset.redirectUrl && (
                  <div>
                    <span className="text-slate-400 block mb-0.5">Redirect Destination:</span>
                    <span dir="ltr" className="tabular-tech text-slate-200 break-all">
                      {drawerAsset.redirectUrl}
                    </span>
                  </div>
                )}
                {drawerAsset.apiClassification && (
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">API Verification:</span>
                    <span className="text-slate-200 text-end">
                      {drawerAsset.apiClassification}
                      {drawerAsset.apiReason ? ` (${drawerAsset.apiReason})` : ''}
                    </span>
                  </div>
                )}
                {!standaloneTool && (
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">Active Scanning Policy:</span>
                    <span
                      className={
                        drawerAsset.scopeStatus === 'in_scope_full'
                          ? 'text-[#34D399] font-medium text-end'
                          : 'text-[#FACC15] font-medium text-end'
                      }
                    >
                      {drawerAsset.scopeStatus === 'in_scope_full'
                        ? tr('Authorized for Active Probing', 'مصرح بالفحص النشط')
                        : tr('Passive Inventory Only (Zero-Touch)', 'جرد سلبي فقط — مستثنى من الفحص النشط')}
                    </span>
                  </div>
                )}
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Discovered Stage:</span>
                  <span className="text-[#38BDF8] font-medium">{drawerAsset.discoveredStage}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Scan ID:</span>
                  <span className="tabular-tech text-slate-200">{drawerAsset.scanId}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Discovered At:</span>
                  <span className="tabular-tech text-slate-400">{drawerAsset.discoveredAt}</span>
                </div>
              </div>

              <div className="p-3 bg-[#090D16] border border-[#1E293B] rounded-lg text-[11px] text-slate-400">
                Redirect targets and third-party observations are recorded passively and are never treated as authorization to scan external domains.
              </div>
            </div>

            <div className="space-y-2 pt-3 border-t border-[#1E293B]">
              {onViewRelatedFindings && (
                <button
                  type="button"
                  onClick={() => {
                    onViewRelatedFindings(drawerAsset.scanId);
                    setDrawerAsset(null);
                  }}
                  className="w-full py-2 font-semibold text-slate-200 bg-[#111827] hover:bg-[#162033] border border-[#1E293B] rounded-lg"
                >
                  View Related Findings
                </button>
              )}
              {!fixedScanId && (
                <button
                  type="button"
                  onClick={() => {
                    onOpenScanDetails(drawerAsset.scanId);
                    setDrawerAsset(null);
                  }}
                  className="w-full py-2 font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] rounded-lg"
                >
                  View Scan
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
