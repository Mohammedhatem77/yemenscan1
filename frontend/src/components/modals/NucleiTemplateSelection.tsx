import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Database,
  Eye,
  Filter,
  Loader2,
  RotateCcw,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react';
import { NucleiTemplateItem, SeverityLevel } from '../../types/yemscan';
import { SeverityBadge } from '../common/Badges';
import {
  fetchNucleiCatalogFilters,
  queryNucleiTemplates,
} from '../../services/yemscanApi';

export const NUCLEI_CATALOG_ITEMS: NucleiTemplateItem[] = [];

const TAG_LIST = [
  'apache',
  'cve',
  'sqli',
  'xss',
  'lfi',
  'ssrf',
  'misconfig',
  'ssl',
  'tls',
  'header',
  'api',
  'swagger',
  'exposure',
  'nginx',
  'injection',
  'headless',
  'oast',
];

interface NucleiTemplateSelectionProps {
  selectedIds: string[];
  onChangeSelected: (ids: string[]) => void;
  repositoryStatus?: 'Active' | 'Staging';
  repositoryVersion?: string;
  onRepoStatusResolved?: (status: 'Active' | 'Staging') => void;
}

export const NucleiTemplateSelection: React.FC<NucleiTemplateSelectionProps> = ({
  selectedIds,
  onChangeSelected,
  repositoryStatus = 'Active',
  repositoryVersion = 'Not Loaded',
  onRepoStatusResolved,
}) => {
  const [subTab, setSubTab] = useState<'available' | 'selected' | 'preview'>('available');
  const [idFilter, setIdFilter] = useState('');
  const [nameFilter, setNameFilter] = useState('');
  const [cveFilter, setCveFilter] = useState('');
  const [tagFilter, setTagFilter] = useState('all');
  const [protocolFilter, setProtocolFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');
  const [page, setPage] = useState(1);
  const pageSize = 25;

  const [drawerTemplate, setDrawerTemplate] = useState<NucleiTemplateItem | null>(null);
  const [readinessChecked, setReadinessChecked] = useState(false);

  const [liveRepoVersion, setLiveRepoVersion] = useState(repositoryVersion);
  const [liveRepoStatus, setLiveRepoStatus] = useState<'Active' | 'Staging'>(repositoryStatus);
  const [liveTags, setLiveTags] = useState<string[]>([]);
  const [backendTemplates, setBackendTemplates] = useState<NucleiTemplateItem[]>([]);
  const [backendTotalAvailable, setBackendTotalAvailable] = useState<number>(0);
  const [backendTotalMatching, setBackendTotalMatching] = useState<number>(0);
  const [loadingCatalog, setLoadingCatalog] = useState(true);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [selectedCache, setSelectedCache] = useState<Record<string, NucleiTemplateItem>>({});

  useEffect(() => {
    let active = true;
    fetchNucleiCatalogFilters()
      .then((f) => {
        if (!active) return;
        if (f.upstream_version || f.version_id) {
          setLiveRepoVersion(f.upstream_version || f.version_id);
        }
        if (f.repository_status) {
          const nextStatus =
            f.repository_status.toLowerCase() === 'staging' ? 'Staging' : 'Active';
          setLiveRepoStatus(nextStatus);
          onRepoStatusResolved?.(nextStatus);
        }
        if (Array.isArray(f.top_tags) && f.top_tags.length > 0) {
          const parsed = f.top_tags
            .map((t) => (typeof t === 'string' ? t : t.tag))
            .filter(Boolean);
          if (parsed.length > 0) setLiveTags(parsed);
        }
        if (typeof f.total_eligible_independent === 'number') {
          setBackendTotalAvailable(f.total_eligible_independent);
        }
      })
      .catch(() => {
        if (!active) return;
        setCatalogError('Catalog filters unavailable from backend API.');
      });
    return () => {
      active = false;
    };
  }, [onRepoStatusResolved]);

  useEffect(() => {
    let active = true;
    setLoadingCatalog(true);
    const timer = window.setTimeout(() => {
      queryNucleiTemplates({
        template_ids: idFilter.trim() ? [idFilter.trim()] : undefined,
        name_search: nameFilter.trim() ? [nameFilter.trim()] : undefined,
        cve_ids: cveFilter.trim() ? [cveFilter.trim()] : undefined,
        tags: tagFilter !== 'all' ? [tagFilter] : undefined,
        protocols: protocolFilter !== 'all' ? [protocolFilter] : undefined,
        severities: severityFilter !== 'all' ? [severityFilter] : undefined,
        page,
        page_size: pageSize,
      })
        .then((res) => {
          if (!active) return;
          setBackendTemplates(res.items);
          setBackendTotalMatching(res.total_matching);
          if (typeof res.total_available === 'number' && res.total_available > 0) {
            setBackendTotalAvailable(res.total_available);
          }
          setCatalogError(null);
        })
        .catch((err) => {
          if (!active) return;
          setBackendTemplates([]);
          setBackendTotalMatching(0);
          setCatalogError(
            err instanceof Error && err.message !== 'Failed to fetch'
              ? err.message
              : 'Catalog service unreachable — connect backend API to browse server templates.'
          );
        })
        .finally(() => {
          if (active) setLoadingCatalog(false);
        });
    }, 220);

    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [idFilter, nameFilter, cveFilter, tagFilter, protocolFilter, severityFilter, page]);

  const selectedTemplates = useMemo(() => {
    const byId = new Map<string, NucleiTemplateItem>();
    for (const t of backendTemplates) byId.set(t.templateId, t);
    for (const [id, t] of Object.entries(selectedCache)) byId.set(id, t);
    return selectedIds
      .map(
        (id) =>
          byId.get(id) || {
            templateId: id,
            name: id,
            severity: 'unknown' as SeverityLevel,
            protocols: ['http'],
            tags: [],
            cveIds: [],
            securityStatus: 'Safe',
            sequentialEligible: true,
            independentEligible: true,
            engineValidationStatus: 'Validated',
            description: 'Selected from server catalog.',
            references: [],
            requirements: [],
          }
      );
  }, [backendTemplates, selectedCache, selectedIds]);

  const readinessSummary = useMemo(() => {
    const ready = selectedTemplates.filter((t) => t.engineValidationStatus === 'Validated');
    const blocked = selectedTemplates.filter((t) => t.engineValidationStatus !== 'Validated');
    return { ready, blocked };
  }, [selectedTemplates]);

  const toggleId = (id: string) => {
    setReadinessChecked(false);
    const tpl = backendTemplates.find((t) => t.templateId === id);
    if (tpl) {
      setSelectedCache((prev) => ({ ...prev, [id]: tpl }));
    }
    if (selectedIds.includes(id)) {
      onChangeSelected(selectedIds.filter((x) => x !== id));
    } else {
      onChangeSelected([...selectedIds, id]);
    }
  };

  const totalPages = Math.max(1, Math.ceil(backendTotalMatching / pageSize));

  return (
    <div className="bento-card p-4 space-y-4">
      {/* Catalog Header (Spec p.11: Installed Version, Active/Staging Status, Eligible Counts from Server) */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[#1E293B]">
        <div>
          <div className="text-sm font-bold text-white flex items-center gap-2">
            <Filter className="w-4 h-4 text-[#38BDF8]" />
            <span>Nuclei Template Selection</span>
          </div>
          <div className="text-[11px] text-slate-400 mt-1 flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1">
              <Database className="w-3.5 h-3.5 text-[#3B82F6]" />
              Repository Version:{' '}
              <strong className="tabular-tech text-slate-200">{liveRepoVersion}</strong>
            </span>
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                liveRepoStatus === 'Active'
                  ? 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35'
                  : 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35'
              }`}
            >
              {liveRepoStatus}
            </span>
          </div>
        </div>

        {/* Dynamic Server Counts */}
        <div className="flex items-center gap-2 text-xs">
          <div className="px-3 py-1.5 rounded-lg bg-[#152238] border border-[#3B82F6]/40 text-center">
            <div className="text-[10px] text-slate-400">Selected</div>
            <div className="tabular-tech font-bold text-[#38BDF8]">{selectedIds.length}</div>
          </div>
          <div className="px-3 py-1.5 rounded-lg bg-[#0D1321] border border-[#1E293B] text-center">
            <div className="text-[10px] text-slate-400">Matching</div>
            <div className="tabular-tech font-bold text-white">{backendTotalMatching}</div>
          </div>
          <div className="px-3 py-1.5 rounded-lg bg-[#10B981]/10 border border-[#10B981]/30 text-center">
            <div className="text-[10px] text-slate-400">Eligible</div>
            <div className="tabular-tech font-bold text-[#34D399]">{backendTotalAvailable}</div>
          </div>
        </div>
      </div>

      {/* Staging Only Warning (Spec p.11: Staging blocks Start Scan) */}
      {liveRepoStatus === 'Staging' && (
        <div className="p-3 rounded-lg bg-[#EAB308]/10 border border-[#EAB308]/35 text-[#FDE68A] text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-[#EAB308] shrink-0" />
          <span>
            Staging Only: This repository version is available for catalog preview only. Start Scan is disabled until an Active version is published.
          </span>
        </div>
      )}

      {/* Search & Filters (AND across dimensions; Clear Filters preserves selection) */}
      <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
        <input
          type="text"
          value={idFilter}
          onChange={(e) => {
            setIdFilter(e.target.value);
            setPage(1);
          }}
          placeholder="Template ID (exact)"
          className="tabular-tech px-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
        />
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute top-2 left-2.5" />
          <input
            type="text"
            value={nameFilter}
            onChange={(e) => {
              setNameFilter(e.target.value);
              setPage(1);
            }}
            placeholder="Name (partial)"
            className="w-full pl-8 pr-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
          />
        </div>
        <input
          type="text"
          value={cveFilter}
          onChange={(e) => {
            setCveFilter(e.target.value);
            setPage(1);
          }}
          placeholder="CVE ID (exact)"
          className="tabular-tech px-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
        />
        <select
          value={tagFilter}
          onChange={(e) => {
            setTagFilter(e.target.value);
            setPage(1);
          }}
          className="px-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
        >
          <option value="all">All Tags</option>
          {(liveTags.length > 0 ? liveTags : TAG_LIST).map((tg) => (
            <option key={tg} value={tg}>
              {tg}
            </option>
          ))}
        </select>
        <select
          value={protocolFilter}
          onChange={(e) => {
            setProtocolFilter(e.target.value);
            setPage(1);
          }}
          className="px-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
        >
          <option value="all">All Protocols</option>
          <option value="http">HTTP</option>
          <option value="ssl/tls">SSL/TLS</option>
          <option value="headless">Headless</option>
          <option value="dns">DNS</option>
        </select>
        <select
          value={severityFilter}
          onChange={(e) => {
            setSeverityFilter(e.target.value as 'all' | SeverityLevel);
            setPage(1);
          }}
          className="px-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
          <option value="unknown">Unknown</option>
        </select>
      </div>

      {/* Sub-Tabs + Clear Filters */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E293B] pb-2.5">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              { id: 'available', label: `Available Templates (${backendTotalMatching})` },
              { id: 'selected', label: `Selected Templates (${selectedIds.length})` },
              { id: 'preview', label: 'Preview & Readiness' },
            ] as const
          ).map((tb) => (
            <button
              key={tb.id}
              type="button"
              onClick={() => setSubTab(tb.id)}
              className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors ${
                subTab === tb.id
                  ? 'bg-[#152238] text-white border-[#3B82F6]/45'
                  : 'bg-[#0D1321] text-slate-400 border-[#1E293B] hover:text-slate-200'
              }`}
            >
              {tb.label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={() => {
            setIdFilter('');
            setNameFilter('');
            setCveFilter('');
            setTagFilter('all');
            setProtocolFilter('all');
            setSeverityFilter('all');
            setPage(1);
          }}
          className="px-2.5 py-1.5 text-xs font-medium text-slate-300 bg-[#0D1321] border border-[#1E293B] rounded-lg hover:text-white flex items-center gap-1"
        >
          <RotateCcw className="w-3 h-3" />
          <span>Clear Filters</span>
        </button>
      </div>

      {/* Tab 1: Available Templates */}
      {subTab === 'available' && (
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-slate-400">
              Showing page {page} of {totalPages}
            </span>
            {backendTemplates.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  const cacheNext = { ...selectedCache };
                  backendTemplates.forEach((t) => {
                    cacheNext[t.templateId] = t;
                  });
                  setSelectedCache(cacheNext);
                  const merged = new Set([
                    ...selectedIds,
                    ...backendTemplates.map((m) => m.templateId),
                  ]);
                  onChangeSelected(Array.from(merged));
                  setReadinessChecked(false);
                }}
                className="text-[#38BDF8] font-semibold hover:text-white transition-colors"
              >
                Select Page ({backendTemplates.length})
              </button>
            )}
          </div>

          <div className="overflow-x-auto border border-[#1E293B] rounded-xl">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-medium text-slate-400">
                  <th className="py-2.5 px-3 w-10 text-center">Select</th>
                  <th className="py-2.5 px-3">Template ID</th>
                  <th className="py-2.5 px-3">Name</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Protocols</th>
                  <th className="py-2.5 px-3">Tags</th>
                  <th className="py-2.5 px-3">CVE IDs</th>
                  <th className="py-2.5 px-3 text-center">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]/75 text-xs">
                {loadingCatalog ? (
                  <tr>
                    <td colSpan={8} className="py-8 text-center text-slate-400">
                      <span className="inline-flex items-center gap-2">
                        <Loader2 className="w-4 h-4 animate-spin text-[#38BDF8]" />
                        <span>Loading eligible templates from catalog...</span>
                      </span>
                    </td>
                  </tr>
                ) : catalogError ? (
                  <tr>
                    <td colSpan={8} className="py-8 text-center text-[#F87171]">
                      {catalogError}
                    </td>
                  </tr>
                ) : backendTemplates.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="py-8 text-center text-slate-400">
                      No Matches: Adjust search filters to view eligible independent templates.
                    </td>
                  </tr>
                ) : (
                  backendTemplates.map((tpl) => (
                    <tr key={tpl.templateId} className="hover:bg-[#162033]/75 transition-colors">
                      <td className="py-2.5 px-3 text-center">
                        <input
                          type="checkbox"
                          checked={selectedIds.includes(tpl.templateId)}
                          onChange={() => toggleId(tpl.templateId)}
                          className="accent-[#3B82F6] w-3.5 h-3.5"
                        />
                      </td>
                      <td className="py-2.5 px-3 tabular-tech font-semibold text-slate-100">
                        {tpl.templateId}
                      </td>
                      <td className="py-2.5 px-3 font-medium text-slate-200">{tpl.name}</td>
                      <td className="py-2.5 px-3">
                        <SeverityBadge severity={tpl.severity} />
                      </td>
                      <td className="py-2.5 px-3 tabular-tech uppercase text-[11px] text-slate-300">
                        {tpl.protocols.join(', ')}
                      </td>
                      <td className="py-2.5 px-3 tabular-tech text-[11px] text-slate-400 max-w-[180px] truncate">
                        {tpl.tags.join(', ') || '—'}
                      </td>
                      <td className="py-2.5 px-3 tabular-tech text-[11px] text-[#38BDF8]">
                        {tpl.cveIds.length > 0 ? tpl.cveIds.join(', ') : '—'}
                      </td>
                      <td className="py-2.5 px-3 text-center">
                        <button
                          type="button"
                          onClick={() => setDrawerTemplate(tpl)}
                          className="p-1.5 bg-[#0D1321] border border-[#1E293B] rounded-md hover:border-[#3B82F6]/50 text-[#38BDF8]"
                          title="View Template Details"
                        >
                          <Eye className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {totalPages > 1 && (
            <div className="flex items-center justify-end gap-2 pt-1 text-xs">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 rounded-md bg-[#0D1321] border border-[#1E293B] text-slate-300 disabled:opacity-40 inline-flex items-center gap-1"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Prev</span>
              </button>
              <span className="tabular-tech text-slate-400">
                {page} / {totalPages}
              </span>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="px-2.5 py-1 rounded-md bg-[#0D1321] border border-[#1E293B] text-slate-300 disabled:opacity-40 inline-flex items-center gap-1"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
        </div>
      )}

      {/* Tab 2: Selected Templates */}
      {subTab === 'selected' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200">
              Selected Templates ({selectedTemplates.length}) — Repository{' '}
              <span className="tabular-tech text-[#38BDF8]">{liveRepoVersion}</span>
            </span>
            {selectedTemplates.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  onChangeSelected([]);
                  setReadinessChecked(false);
                }}
                className="px-2.5 py-1 text-[#F87171] border border-[#EF4444]/35 bg-[#EF4444]/10 rounded-md font-semibold flex items-center gap-1 hover:bg-[#EF4444]/20"
              >
                <Trash2 className="w-3 h-3" />
                <span>Clear Selection</span>
              </button>
            )}
          </div>

          {selectedTemplates.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400 bg-[#0D1321] border border-[#1E293B] rounded-xl">
              Selection Empty: Choose one or more eligible templates from Available Templates.
            </div>
          ) : (
            <div className="divide-y divide-[#1E293B] border border-[#1E293B] bg-[#0D1321] rounded-xl overflow-hidden">
              {selectedTemplates.map((tpl) => (
                <div
                  key={tpl.templateId}
                  className="p-3 flex items-center justify-between gap-2 text-xs"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <SeverityBadge severity={tpl.severity} />
                    <span className="tabular-tech font-semibold text-white">
                      {tpl.templateId}
                    </span>
                    <span className="text-slate-400 truncate">{tpl.name}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => toggleId(tpl.templateId)}
                    className="text-xs text-[#F87171] hover:text-red-300 shrink-0"
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Tab 3: Preview & Readiness (Spec p.11: Never drop blocked templates silently) */}
      {subTab === 'preview' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-slate-400">
              Evaluate execution readiness, protocol compatibility, Headless/DAST/Auth requirements, and deferred OAST constraints.
            </p>
            <button
              type="button"
              disabled={selectedTemplates.length === 0}
              onClick={() => setReadinessChecked(true)}
              className="px-3.5 py-1.5 text-xs font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 rounded-lg"
            >
              Review Selection
            </button>
          </div>

          {readinessChecked && (
            <div className="space-y-3">
              <div className="grid grid-cols-3 gap-2.5 text-xs">
                <div className="p-3 rounded-lg border border-[#1E293B] bg-[#0D1321]">
                  <div className="text-slate-400">Selected</div>
                  <div className="tabular-tech text-lg font-bold text-white mt-0.5">
                    {selectedTemplates.length}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-[#10B981]/30 bg-[#10B981]/10">
                  <div className="text-slate-300">Ready</div>
                  <div className="tabular-tech text-lg font-bold text-[#34D399] mt-0.5">
                    {readinessSummary.ready.length}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-[#EAB308]/30 bg-[#EAB308]/10">
                  <div className="text-slate-300">Blocked / Conditional</div>
                  <div className="tabular-tech text-lg font-bold text-[#FACC15] mt-0.5">
                    {readinessSummary.blocked.length}
                  </div>
                </div>
              </div>

              {readinessSummary.blocked.length > 0 && (
                <div className="p-3 rounded-lg border border-[#EAB308]/35 bg-[#EAB308]/10 space-y-1.5 text-xs">
                  <div className="font-bold text-[#FACC15] flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4" />
                    <span>Conditional / Blocked Templates (retained explicitly, never silently dropped):</span>
                  </div>
                  {readinessSummary.blocked.map((b) => (
                    <div
                      key={b.templateId}
                      className="flex items-center justify-between text-amber-100"
                    >
                      <span className="tabular-tech font-semibold">{b.templateId}</span>
                      <span>Reason: {b.engineValidationStatus}</span>
                    </div>
                  ))}
                </div>
              )}

              {readinessSummary.ready.length > 0 && (
                <div className="p-3 rounded-lg border border-[#10B981]/35 bg-[#10B981]/10 text-xs flex items-center gap-2 text-[#34D399] font-medium">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>
                    {readinessSummary.ready.length} template(s) validated for independent execution.
                  </span>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Read-Only Template Details Drawer (Spec p.11: No YAML editing or direct run from catalog) */}
      {drawerTemplate && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex justify-end">
          <div
            role="dialog"
            aria-modal="true"
            aria-label={`Template ${drawerTemplate.templateId}`}
            className="w-full max-w-md bg-[#0D1321] h-full border-l border-[#1E293B] p-5 flex flex-col justify-between overflow-y-auto shadow-2xl"
          >
            <div className="space-y-4 text-xs">
              <div className="flex items-center justify-between border-b border-[#1E293B] pb-3">
                <span className="tabular-tech text-sm font-bold text-[#38BDF8]">
                  {drawerTemplate.templateId}
                </span>
                <button
                  type="button"
                  onClick={() => setDrawerTemplate(null)}
                  className="p-1 text-slate-400 hover:text-white rounded"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div>
                <div className="font-bold text-sm text-white">{drawerTemplate.name}</div>
                <p className="text-slate-300 mt-1.5 leading-relaxed">
                  {drawerTemplate.description || 'No description provided in catalog metadata.'}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={drawerTemplate.severity} />
                <span className="px-2 py-0.5 border border-[#1E293B] rounded-md bg-[#111827] text-slate-200 font-semibold">
                  {drawerTemplate.securityStatus}
                </span>
                <span className="px-2 py-0.5 border border-[#1E293B] rounded-md bg-[#111827] text-slate-300">
                  {drawerTemplate.engineValidationStatus}
                </span>
              </div>

              {drawerTemplate.requirements.length > 0 && (
                <div className="p-3 rounded-lg bg-[#111827] border border-[#1E293B]">
                  <div className="font-bold text-white mb-1.5">Execution Requirements</div>
                  <ul className="list-disc pl-4 space-y-1 text-slate-300">
                    {drawerTemplate.requirements.map((r) => (
                      <li key={r}>{r}</li>
                    ))}
                  </ul>
                </div>
              )}

              {drawerTemplate.references.length > 0 && (
                <div className="p-3 rounded-lg bg-[#111827] border border-[#1E293B]">
                  <div className="font-bold text-white mb-1.5">Official References</div>
                  <ul className="space-y-1 text-[#38BDF8] break-all font-mono text-[11px]">
                    {drawerTemplate.references.map((ref) => (
                      <li key={ref}>{ref}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => setDrawerTemplate(null)}
              className="w-full py-2 text-xs font-semibold bg-[#111827] hover:bg-[#162033] border border-[#1E293B] text-white rounded-lg"
            >
              Close
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
