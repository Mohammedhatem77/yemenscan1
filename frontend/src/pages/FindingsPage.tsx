import React, { useEffect, useMemo, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Eye,
  Info,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import { FindingItem, SeverityLevel, ToolId } from '../types/yemscan';
import { SeverityBadge } from '../components/common/Badges';
import { useLanguage } from '../i18n';

interface FindingsPageProps {
  findings: FindingItem[];
  fixedScanId?: string;
  standaloneTool?: ToolId;
  initialToolFilter?: string;
  onOpenScanDetails: (scanId: string) => void;
  onViewAsset?: (scanId: string) => void;
  onRefresh?: () => void;
}

export const FindingsPage: React.FC<FindingsPageProps> = ({
  findings,
  fixedScanId,
  standaloneTool,
  initialToolFilter,
  onOpenScanDetails,
  onViewAsset,
  onRefresh,
}) => {
  const { tr } = useLanguage();
  const isWapitiStandalone = standaloneTool === 'wapiti';
  const isOriginStandalone = standaloneTool === 'origin';
  const isDastOrOrigin = isWapitiStandalone || isOriginStandalone;
  const [kevOnly, setKevOnly] = useState(false);
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState<'all' | SeverityLevel>('all');
  const [toolFilter, setToolFilter] = useState(initialToolFilter || 'all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [scanFilter, setScanFilter] = useState('all');
  const [page, setPage] = useState(1);
  const pageSize = 15;
  const [drawerFinding, setDrawerFinding] = useState<FindingItem | null>(null);
  const [drawerTab, setDrawerTab] = useState<'overview' | 'evidence' | 'refs' | 'remediation'>(
    'overview'
  );

  useEffect(() => {
    if (initialToolFilter) {
      setToolFilter(initialToolFilter);
    }
  }, [initialToolFilter]);

  const scopedFindings = useMemo(
    () => (fixedScanId ? findings.filter((f) => f.scanId === fixedScanId) : findings),
    [findings, fixedScanId]
  );

  const availableScans = useMemo(
    () => Array.from(new Set(scopedFindings.map((f) => f.scanId))),
    [scopedFindings]
  );

  const hasAnyCve = useMemo(
    () => scopedFindings.some((f) => Boolean(f.cveId || (f.cveIds && f.cveIds.length > 0))),
    [scopedFindings]
  );

  const hasAnyCweOrOwasp = useMemo(
    () =>
      scopedFindings.some((f) =>
        Boolean(f.cweId || f.cweIds?.length || f.owaspCategory || f.owasp2025Categories?.length)
      ),
    [scopedFindings]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scopedFindings.filter((f) => {
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
      if (toolFilter !== 'all' && !f.sources.some((s) => s.toLowerCase() === toolFilter)) {
        return false;
      }
      if (kevOnly && f.isCisaKev !== true) return false;
      if (statusFilter !== 'all' && f.detectionStatus !== statusFilter) return false;
      if (!fixedScanId && scanFilter !== 'all' && f.scanId !== scanFilter) return false;
      if (
        q &&
        !f.title.toLowerCase().includes(q) &&
        !f.asset.toLowerCase().includes(q) &&
        !(f.cveId && f.cveId.toLowerCase().includes(q)) &&
        !(f.cveIds && f.cveIds.some((c) => c.toLowerCase().includes(q))) &&
        !(f.cweId && f.cweId.toLowerCase().includes(q)) &&
        !(f.owaspCategory && f.owaspCategory.toLowerCase().includes(q)) &&
        !(f.parameter && f.parameter.toLowerCase().includes(q)) &&
        !(f.wapitiModule && f.wapitiModule.toLowerCase().includes(q)) &&
        !(f.wapitiWstg && f.wapitiWstg.some((w) => w.toLowerCase().includes(q))) &&
        !(f.matcherName && f.matcherName.toLowerCase().includes(q)) &&
        !(f.templateId && f.templateId.toLowerCase().includes(q))
      ) {
        return false;
      }
      return true;
    });
  }, [scopedFindings, sevFilter, toolFilter, kevOnly, statusFilter, fixedScanId, scanFilter, search]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const pagedFindings = filtered.slice((page - 1) * pageSize, page * pageSize);

  const sevMeta: Array<{ key: SeverityLevel; label: string; color: string }> = [
    { key: 'critical', label: tr('Critical', 'حرجة'), color: 'text-[#F87171]' },
    { key: 'high', label: tr('High', 'عالية'), color: 'text-[#FB923C]' },
    { key: 'medium', label: tr('Medium', 'متوسطة'), color: 'text-[#FACC15]' },
    { key: 'low', label: tr('Low', 'منخفضة'), color: 'text-[#60A5FA]' },
    { key: 'info', label: tr('Info', 'معلوماتية'), color: 'text-[#22D3EE]' },
    { key: 'unknown', label: tr('Unknown', 'غير محددة'), color: 'text-slate-300' },
  ];

  return (
    <div className="space-y-4">
      {!fixedScanId && (
        <div>
          <h1 className="text-lg font-bold text-white tracking-tight">
            {tr('Vulnerabilities & Findings', 'الثغرات الأمنية المكتشفة')}
          </h1>
          <p className="text-xs text-slate-400">
            {tr(
              'Normalized and deduplicated security tool detections (read-only observations — not active exploitation or ticket closure)',
              'النتائج الأمنية الموحدة والمثراة مرجعيًا من أدوات الفحص (قراءة تحليلية موثقة)'
            )}
          </p>
        </div>
      )}

      {/* Overview Severity Distribution Cards (Spec p.16) */}
      <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-7 gap-2.5 text-xs">
        <button
          type="button"
          onClick={() => {
            setSevFilter('all');
            setPage(1);
          }}
          className={`bento-card p-3.5 text-start transition-all ${
            sevFilter === 'all' ? 'border-[#3B82F6]/60 bg-[#152238]/60' : ''
          }`}
        >
          <div className="text-slate-300 font-medium">{tr('Total Findings', 'إجمالي الثغرات')}</div>
          <div className="tabular-tech text-xl font-bold text-white mt-1">
            {scopedFindings.length}
          </div>
        </button>
        {sevMeta.map((sv) => (
          <button
            key={sv.key}
            type="button"
            onClick={() => {
              setSevFilter((cur) => (cur === sv.key ? 'all' : sv.key));
              setPage(1);
            }}
            className={`bento-card p-3.5 text-start transition-all ${
              sevFilter === sv.key ? 'border-[#3B82F6]/60 bg-[#152238]' : ''
            }`}
          >
            <div className="text-slate-400">{sv.label}</div>
            <div className={`tabular-tech text-xl font-bold mt-1 ${sv.color}`}>
              {scopedFindings.filter((f) => f.severity === sv.key).length}
            </div>
          </button>
        ))}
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
            placeholder={
              isWapitiStandalone
                ? tr('Search by title, asset, CWE, OWASP, WSTG, or param...', 'ابحث بالعنوان، الأصل، CWE، OWASP، WSTG، أو المعامل...')
                : isOriginStandalone
                ? tr('Search by title, IP, CWE, or OWASP...', 'ابحث بالعنوان، IP، CWE، أو OWASP...')
                : tr('Search by title, asset, or CVE reference...', 'ابحث بالعنوان، الأصل، أو مرجع CVE...')
            }
            className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
          />
        </div>

        <select
          value={sevFilter}
          onChange={(e) => {
            setSevFilter(e.target.value as 'all' | SeverityLevel);
            setPage(1);
          }}
          className="px-3 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200"
        >
          <option value="all">Severity: All</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
          <option value="unknown">Unknown</option>
        </select>
        {!isDastOrOrigin && !standaloneTool && (
          <select
            value={toolFilter}
            onChange={(e) => {
              setToolFilter(e.target.value);
              setPage(1);
            }}
            className="px-3 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200"
          >
            <option value="all">Tool: All</option>
            <option value="nuclei">Nuclei</option>
            <option value="wapiti">Wapiti</option>
          </select>
        )}

        {!isDastOrOrigin && (
          <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={kevOnly}
              onChange={(e) => {
                setKevOnly(e.target.checked);
                setPage(1);
              }}
              className="rounded border-slate-600 bg-[#111827]"
            />
            <span className="font-semibold text-[#F87171]">CISA KEV Only</span>
          </label>
        )}

        {!standaloneTool && (
          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setPage(1);
            }}
            className="px-3 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200"
          >
            <option value="all">Detection Status: All</option>
            <option value="Verified">Verified</option>
            <option value="Observed">Observed</option>
            <option value="Unverified">Unverified</option>
          </select>
        )}

        {!fixedScanId && (
          <select
            value={scanFilter}
            onChange={(e) => {
              setScanFilter(e.target.value);
              setPage(1);
            }}
            className="tabular-tech px-3 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200"
          >
            <option value="all">Scan: All</option>
            {availableScans.map((id) => (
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
            setSevFilter('all');
            setToolFilter('all');
            setKevOnly(false);
            setStatusFilter('all');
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

      {/* Context Banner when findings have no CVE (explains Enrichment behavior transparently) */}
      {!isDastOrOrigin && scopedFindings.length > 0 && !hasAnyCve && (
        <div className="p-3 rounded-xl bg-[#152238]/75 border border-[#3B82F6]/35 text-xs text-slate-200 flex items-start gap-2.5">
          <Info className="w-4 h-4 text-[#38BDF8] shrink-0 mt-0.5" />
          <div>
            <strong className="text-white">
              {hasAnyCweOrOwasp
                ? tr('Security Enrichment Active (CWE / OWASP Mapped):', 'الإثراء الأمني مفعّل (مصنّف عبر CWE / OWASP):')
                : tr('Non-CVE Findings:', 'نتائج غير مرتبطة بـ CVE:')}
            </strong>{' '}
            {tr(
              'These findings do not carry CVE identifiers (e.g., configuration or security-header checks). NVD CVSS, FIRST EPSS, and CISA KEV metrics apply exclusively to CVE-backed vulnerabilities.',
              'لا تحمل هذه النتائج معرّفات CVE (مثل فحوصات الإعدادات أو ترويسات الأمان). تنطبق مقاييس NVD CVSS وFIRST EPSS وCISA KEV حصرياً على الثغرات المرتبطة بـ CVE.'
            )}
          </div>
        </div>
      )}

      {/* Findings Table (Spec p.16: No Mark Fixed / Resolve / Assign / Exploit) */}
      <div className="bento-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-medium text-slate-400">
                <th className="py-2.5 px-3.5 min-w-[240px] text-start">{tr('Title', 'عنوان الثغرة')}</th>
                <th className="py-2.5 px-3.5 whitespace-nowrap text-start">{tr('Severity', 'الخطورة')}</th>
                <th className="py-2.5 px-3.5 min-w-[160px] text-start">{tr('Asset', 'الأصل المستهدف')}</th>
                <th className="py-2.5 px-3.5 whitespace-nowrap text-start">{tr('Tool / Sources', 'الأداة / المصدر')}</th>
                <th className="py-2.5 px-3.5 whitespace-nowrap text-start">{tr('Detection Status', 'حالة الرصد')}</th>
                {isDastOrOrigin ? (
                  <>
                    <th className="py-2.5 px-3.5 min-w-[190px] text-start">
                      {isWapitiStandalone ? 'CWE / OWASP / WSTG' : 'CWE / OWASP'}
                    </th>
                    <th className="py-2.5 px-3.5 min-w-[140px] whitespace-nowrap text-start">
                      {isWapitiStandalone ? tr('Method / Param', 'الطريقة / المعامل') : tr('Evidence', 'الدليل')}
                    </th>
                  </>
                ) : (
                  <>
                    <th className="py-2.5 px-3.5 min-w-[135px] whitespace-nowrap text-start">CVE / KEV</th>
                    <th className="py-2.5 px-3.5 min-w-[190px] whitespace-nowrap text-start">CVSS / EPSS</th>
                  </>
                )}
                {!fixedScanId && (
                  <th className="py-2.5 px-3.5 min-w-[160px] whitespace-nowrap text-start">{tr('Scan ID', 'معرّف الفحص')}</th>
                )}
                <th className="py-2.5 px-3.5 whitespace-nowrap text-start">{tr('Detected At', 'وقت الاكتشاف')}</th>
                <th className="py-2.5 px-3.5 text-center whitespace-nowrap">{tr('Actions', 'الإجراءات')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]/75 text-xs">
              {pagedFindings.length === 0 ? (
                <tr>
                  <td colSpan={fixedScanId ? 9 : 10} className="py-9 text-center text-slate-400">
                    {scopedFindings.length === 0 ? (
                      <div className="space-y-1">
                        <div>No Findings recorded in current execution coverage.</div>
                        <div className="text-[11px] text-slate-500 flex items-center justify-center gap-1">
                          <Info className="w-3.5 h-3.5 text-[#38BDF8]" />
                          <span>
                            Review Scan Details stage coverage to verify which checks executed.
                          </span>
                        </div>
                      </div>
                    ) : (
                      'No Filter Matches.'
                    )}
                  </td>
                </tr>
              ) : (
                pagedFindings.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => {
                      setDrawerFinding(f);
                      setDrawerTab('overview');
                    }}
                    className="hover:bg-[#162033]/75 cursor-pointer transition-colors"
                  >
                    <td className="py-3 px-3.5 min-w-[240px] font-semibold text-white">
                      <div>{f.title}</div>
                      {f.matcherName && (
                        <div className="mt-1">
                          <span className="inline-block whitespace-nowrap tabular-tech px-1.5 py-0.5 text-[10px] font-semibold rounded bg-indigo-500/15 text-indigo-300 border border-indigo-400/30">
                            matcher: {f.matcherName}
                          </span>
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-3.5 whitespace-nowrap">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="py-3 px-3.5 min-w-[160px] tabular-tech text-[#38BDF8] break-all">
                      {f.asset}
                    </td>
                    <td className="py-3 px-3.5 whitespace-nowrap tabular-tech text-slate-300">
                      {f.sources.join(', ')}
                    </td>
                    <td className="py-3 px-3.5 whitespace-nowrap text-slate-200">{f.detectionStatus}</td>
                    {isDastOrOrigin ? (
                      <>
                        <td className="py-3 px-3.5 tabular-tech">
                          <div className="space-y-1">
                            {f.cweId && <div className="font-semibold text-white">{f.cweId}</div>}
                            {(f.owasp2025Categories?.[0] || f.owaspCategory) && (
                              <div className="text-[11px] text-slate-400">
                                {f.owasp2025Categories?.[0] || f.owaspCategory}
                              </div>
                            )}
                            {(f.wapitiModule || (f.wapitiWstg && f.wapitiWstg.length > 0)) && (
                              <div className="flex flex-wrap items-center gap-1">
                                {f.wapitiModule && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-semibold uppercase rounded bg-[#090D16] border border-[#1E293B] text-slate-200">
                                    {f.wapitiModule}
                                  </span>
                                )}
                                {(f.wapitiWstg || []).slice(0, 2).map((tag) => (
                                  <span
                                    key={tag}
                                    className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-amber-500/15 text-amber-300 border border-amber-400/30"
                                  >
                                    {tag}
                                  </span>
                                ))}
                                {(f.wapitiWstg?.length || 0) > 2 && (
                                  <span className="text-[10px] text-slate-400">
                                    +{(f.wapitiWstg?.length || 0) - 2}
                                  </span>
                                )}
                              </div>
                            )}
                            {!f.cweId &&
                              !f.owasp2025Categories?.[0] &&
                              !f.owaspCategory &&
                              !f.wapitiModule &&
                              !(f.wapitiWstg && f.wapitiWstg.length > 0) && (
                                <span className="text-slate-500">—</span>
                              )}
                          </div>
                        </td>
                        <td className="py-3 px-3.5 tabular-tech">
                          {isWapitiStandalone ? (
                            <div className="space-y-1">
                              <div className="flex flex-wrap items-center gap-1">
                                <span className="px-1.5 py-0.5 text-[10px] font-semibold uppercase rounded bg-[#090D16] border border-[#1E293B] text-slate-200">
                                  {(f.httpMethod || 'GET').toUpperCase()}
                                </span>
                                {f.wapitiLevel !== undefined && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-[#3B82F6]/15 text-[#60A5FA] border border-[#3B82F6]/35">
                                    L{f.wapitiLevel}
                                  </span>
                                )}
                              </div>
                              {f.parameter ? (
                                <div className="text-[11px] text-slate-300">
                                  param: <strong className="text-white">{f.parameter}</strong>
                                </div>
                              ) : (
                                <div className="text-[10px] text-slate-500">Header / Page-level</div>
                              )}
                            </div>
                          ) : (
                            <span className="text-[11px] text-slate-300 break-all">
                              {f.evidenceRef || '—'}
                            </span>
                          )}
                        </td>
                      </>
                    ) : (() => {
                      const primaryCve = f.cveId || (f.cveIds && f.cveIds[0]);
                      const primaryCwe = f.cweId || (f.cweIds && f.cweIds[0]);
                      const primaryOwasp = f.owasp2025Categories?.[0] || f.owaspCategory;
                      return (
                        <>
                          <td className="py-3 px-3.5 min-w-[135px] tabular-tech whitespace-nowrap">
                            {primaryCve ? (
                              <div className="flex flex-wrap items-center gap-1">
                                <span className="font-semibold text-white">{primaryCve}</span>
                                {f.isCisaKev === true && (
                                  <span className="inline-block whitespace-nowrap px-1.5 py-0.5 text-[10px] font-bold rounded bg-red-500/20 text-[#F87171] border border-red-500/40">
                                    KEV
                                  </span>
                                )}
                                {f.isCisaKev === undefined && f.kevStatus === 'PENDING' && (
                                  <span className="inline-block whitespace-nowrap px-1.5 py-0.5 text-[10px] font-semibold rounded bg-amber-500/15 text-amber-300 border border-amber-400/30">
                                    KEV Pending
                                  </span>
                                )}
                              </div>
                            ) : (
                              <div
                                className="space-y-1"
                                title="No CVE identifier assigned to this finding (non-CVE configuration or application issue)."
                              >
                                <div className="text-[11px] font-medium text-slate-400 whitespace-nowrap">No CVE</div>
                                {primaryCwe && (
                                  <div>
                                    <span className="inline-block whitespace-nowrap px-1.5 py-0.5 text-[10px] font-semibold rounded bg-[#3B82F6]/15 text-[#60A5FA] border border-[#3B82F6]/35">
                                      {primaryCwe}
                                    </span>
                                  </div>
                                )}
                              </div>
                            )}
                          </td>
                          <td className="py-3 px-3.5 min-w-[190px] tabular-tech">
                            {f.cvssScore !== undefined || f.epssScore !== undefined ? (
                              <div className="space-y-0.5 whitespace-nowrap">
                                <div>
                                  {f.cvssScore !== undefined ? (
                                    <span className="font-semibold text-[#38BDF8]">
                                      {f.cvssScore.toFixed(1)}
                                      {f.cvssVersion ? ` (v${f.cvssVersion})` : ''}
                                    </span>
                                  ) : (
                                    <span className="text-slate-500">—</span>
                                  )}
                                  {f.cvssIsStale && (
                                    <span className="ml-1 inline-block px-1 py-0.5 text-[9px] rounded bg-amber-500/20 text-amber-300">
                                      Stale
                                    </span>
                                  )}
                                </div>
                                {f.epssScore !== undefined && (
                                  <div className="text-[10px] text-slate-400">
                                    EPSS {(f.epssScore * 100).toFixed(1)}%
                                  </div>
                                )}
                              </div>
                            ) : primaryCve ? (
                              <span
                                className="inline-block whitespace-nowrap px-1.5 py-0.5 text-[10px] font-semibold rounded bg-amber-500/15 text-amber-300 border border-amber-400/30"
                                title="CVE detected — run Refresh Enrichment to fetch authoritative NVD CVSS & FIRST EPSS scores."
                              >
                                Pending NVD
                              </span>
                            ) : (
                              <div
                                className="space-y-1"
                                title="NVD CVSS and FIRST EPSS metrics apply only to CVE-backed vulnerabilities."
                              >
                                <div className="text-[11px] text-slate-400 whitespace-nowrap">N/A (No CVE)</div>
                                {primaryOwasp && (
                                  <div className="text-[10px] text-slate-400 leading-snug">
                                    {primaryOwasp}
                                  </div>
                                )}
                              </div>
                            )}
                          </td>
                        </>
                      );
                    })()}
                    {!fixedScanId && (
                      <td className="py-3 px-3.5 tabular-tech text-slate-400 max-w-[180px] truncate" title={f.scanId}>
                        {f.scanId}
                      </td>
                    )}
                    <td className="py-3 px-3.5 tabular-tech text-slate-400 whitespace-nowrap">{f.detectedAt}</td>
                    <td
                      className="py-3 px-3.5 text-center whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        onClick={() => {
                          setDrawerFinding(f);
                          setDrawerTab('overview');
                        }}
                        className="px-2.5 py-1 text-[11px] font-semibold text-slate-200 bg-[#0D1321] border border-[#1E293B] rounded-md hover:border-[#3B82F6]/50 hover:text-white inline-flex items-center gap-1 whitespace-nowrap"
                      >
                        <Eye className="w-3 h-3 text-[#38BDF8]" />
                        <span>View Finding</span>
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
              Showing {pagedFindings.length} of {filtered.length} findings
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

      {/* Finding Details Slide-Over Drawer (Spec p.16: Overview, Sources & Evidence, Security References, Remediation) */}
      {drawerFinding && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex justify-end">
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Finding Details"
            className="w-full max-w-lg bg-[#0D1321] h-full border-l border-[#1E293B] p-5 flex flex-col justify-between overflow-y-auto text-xs shadow-2xl"
          >
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-2 border-b border-[#1E293B] pb-3">
                <div className="flex items-center gap-2 font-bold text-sm text-white">
                  <ShieldAlert className="w-4 h-4 text-[#EF4444] shrink-0" />
                  <span>{drawerFinding.title}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setDrawerFinding(null)}
                  className="p-1 text-slate-400 hover:text-white"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="flex flex-wrap gap-1.5 border-b border-[#1E293B] pb-2.5">
                {(
                  [
                    { id: 'overview', label: 'Overview' },
                    { id: 'evidence', label: 'Sources & Evidence' },
                    { id: 'refs', label: 'Security References' },
                    { id: 'remediation', label: 'Remediation' },
                  ] as const
                ).map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setDrawerTab(t.id)}
                    className={`px-2.5 py-1.5 rounded-md font-semibold border transition-colors ${
                      drawerTab === t.id
                        ? 'bg-[#152238] text-white border-[#3B82F6]/45'
                        : 'bg-[#111827] text-slate-400 border-[#1E293B] hover:text-slate-200'
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>

              {drawerTab === 'overview' && (
                <div className="space-y-3">
                  <div>
                    <SeverityBadge severity={drawerFinding.severity} />
                  </div>
                  <p className="text-slate-300 leading-relaxed">{drawerFinding.description}</p>
                  <div className="p-3.5 bg-[#111827] border border-[#1E293B] rounded-xl space-y-2 text-slate-300">
                    <div>
                      <span className="text-slate-400">Asset:</span>{' '}
                      <span className="tabular-tech text-[#38BDF8] break-all">
                        {drawerFinding.asset}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-400">Detection Status:</span>{' '}
                      <strong className="text-white">{drawerFinding.detectionStatus}</strong>
                    </div>
                    {drawerFinding.httpMethod && (
                      <div>
                        <span className="text-slate-400">HTTP Method:</span>{' '}
                        <span className="tabular-tech text-white">{drawerFinding.httpMethod.toUpperCase()}</span>
                        {drawerFinding.wapitiLevel !== undefined ? ` (Level ${drawerFinding.wapitiLevel})` : ''}
                      </div>
                    )}
                    {drawerFinding.parameter && (
                      <div>
                        <span className="text-slate-400">Parameter:</span>{' '}
                        <span className="tabular-tech text-white">{drawerFinding.parameter}</span>
                      </div>
                    )}
                    {drawerFinding.matcherName && (
                      <div>
                        <span className="text-slate-400">Matcher:</span>{' '}
                        <span className="tabular-tech text-indigo-300">{drawerFinding.matcherName}</span>
                      </div>
                    )}
                    <div>
                      <span className="text-slate-400">Detected At:</span>{' '}
                      <span className="tabular-tech">{drawerFinding.detectedAt}</span>
                    </div>
                  </div>
                </div>
              )}

              {drawerTab === 'evidence' && (
                <div className="space-y-2 p-3.5 bg-[#111827] border border-[#1E293B] rounded-xl text-slate-300">
                  <div>
                    <span className="text-slate-400">Tool / Sources:</span>{' '}
                    <strong className="text-white">{drawerFinding.sources.join(', ')}</strong>
                  </div>
                  <div>
                    <span className="text-slate-400">Stage:</span>{' '}
                    <span className="tabular-tech">{drawerFinding.stage || 'Not Available'}</span>
                  </div>
                  <div>
                    <span className="text-slate-400">Template ID:</span>{' '}
                    <span className="tabular-tech text-[#38BDF8]">
                      {drawerFinding.templateId || 'Not Available'}
                    </span>
                  </div>
                  {drawerFinding.matcherName && (
                    <div>
                      <span className="text-slate-400">Matcher Name:</span>{' '}
                      <span className="tabular-tech text-indigo-300">{drawerFinding.matcherName}</span>
                    </div>
                  )}
                  <div>
                    <span className="text-slate-400 block mb-1">Evidence Reference:</span>
                    <div className="p-2.5 rounded-lg bg-[#090D16] border border-[#1E293B] tabular-tech break-all text-slate-200">
                      {drawerFinding.evidenceRef || 'Evidence Unavailable'}
                    </div>
                  </div>
                </div>
              )}

              {drawerTab === 'refs' && (() => {
                const drawerHasCve = Boolean(drawerFinding.cveId || drawerFinding.cveIds?.length);
                return (
                <div className="space-y-2.5 p-3.5 bg-[#111827] border border-[#1E293B] rounded-xl text-slate-300">
                  {(!isDastOrOrigin || drawerHasCve) && (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400">CVE(s):</span>
                      <span className="tabular-tech font-semibold text-white text-right">
                        {drawerFinding.cveIds?.length
                          ? drawerFinding.cveIds.join(', ')
                          : drawerFinding.cveId || 'None (Non-CVE — CWE/OWASP Mapped)'}
                      </span>
                    </div>
                  )}
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">CWE(s):</span>
                    <span className="tabular-tech text-slate-200 text-right">
                      {drawerFinding.cweIds?.length
                        ? drawerFinding.cweIds.join(', ')
                        : drawerFinding.cweId || 'Not Available'}
                    </span>
                    {drawerFinding.cweStatus && (
                      <span className="ml-1.5 px-1.5 py-0.5 text-[10px] font-semibold rounded bg-[#090D16] border border-[#1E293B] text-slate-300">
                        {drawerFinding.cweStatus}
                      </span>
                    )}
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">OWASP Top 10 (2025):</span>
                    <span className="text-slate-200 text-right">
                      {drawerFinding.owasp2025Categories?.length
                        ? drawerFinding.owasp2025Categories.join(', ')
                        : drawerFinding.owaspCategory || 'Not Available'}
                    </span>
                  </div>
                  {drawerFinding.wapitiModule && (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400">Wapiti Module:</span>
                      <span className="tabular-tech uppercase text-white text-right">{drawerFinding.wapitiModule}</span>
                    </div>
                  )}
                  {drawerFinding.wapitiWstg?.length ? (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400">OWASP WSTG / OSHP:</span>
                      <span className="tabular-tech text-amber-300 text-right">{drawerFinding.wapitiWstg.join(', ')}</span>
                    </div>
                  ) : null}
                  {drawerFinding.owasp2021Categories?.length ? (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400">OWASP Top 10 (2021):</span>
                      <span className="text-slate-300 text-right">
                        {drawerFinding.owasp2021Categories.join(', ')}
                      </span>
                    </div>
                  ) : null}
                  {drawerFinding.owaspApi2023Categories?.length ? (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400">OWASP API (2023):</span>
                      <span className="text-slate-300 text-right">
                        {drawerFinding.owaspApi2023Categories.join(', ')}
                      </span>
                    </div>
                  ) : null}
                  {(!isDastOrOrigin || drawerFinding.cvssScore !== undefined) && (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400">CVSS:</span>
                      <span className="tabular-tech font-semibold text-[#38BDF8] text-right">
                        {drawerFinding.cvssScore !== undefined
                          ? `${drawerFinding.cvssScore.toFixed(1)}${
                              drawerFinding.cvssVersion ? ` v${drawerFinding.cvssVersion}` : ''
                            }${drawerFinding.cvssSource ? ` (${drawerFinding.cvssSource})` : ''}`
                          : drawerHasCve
                          ? drawerFinding.cvssStatus || 'Pending NVD Lookup'
                          : 'N/A (CVE-backed only)'}
                      </span>
                    </div>
                  )}
                  {drawerFinding.cvssVector && (
                    <div>
                      <span className="text-slate-400 block mb-1">CVSS Vector:</span>
                      <div className="p-2 rounded-lg bg-[#090D16] border border-[#1E293B] tabular-tech break-all text-slate-200">
                        {drawerFinding.cvssVector}
                      </div>
                    </div>
                  )}
                  {(drawerFinding.cvssIsStale || drawerFinding.hasSourceDivergence || drawerFinding.hasInternalConflict) && (
                    <div className="p-2.5 rounded-lg bg-[#EAB308]/10 border border-[#EAB308]/35 text-[#FACC15] space-y-0.5">
                      {drawerFinding.cvssIsStale && <div>Reference CVSS record is marked STALE.</div>}
                      {drawerFinding.hasSourceDivergence && <div>Source divergence detected across CVSS authorities.</div>}
                      {drawerFinding.hasInternalConflict && (
                        <div>
                          Internal conflict:{' '}
                          {(drawerFinding.internalConflictDetails || []).join('; ') || 'Check authority records.'}
                        </div>
                      )}
                    </div>
                  )}
                  {(!isDastOrOrigin || drawerFinding.isCisaKev) && (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400">CISA KEV:</span>
                      {drawerFinding.isCisaKev === true ? (
                        <span className="font-bold text-[#F87171] text-right">
                          Listed (Known Exploited)
                          {drawerFinding.kevDateAdded ? ` — Added ${drawerFinding.kevDateAdded}` : ''}
                          {drawerFinding.kevDueDate ? ` — Due (BOD 22-01): ${drawerFinding.kevDueDate}` : ''}
                          {drawerFinding.kevRansomwareUse ? ` — Ransomware: ${drawerFinding.kevRansomwareUse}` : ''}
                        </span>
                      ) : drawerHasCve && drawerFinding.isCisaKev === false ? (
                        <span className="font-semibold text-[#34D399]">Not Listed (Verified)</span>
                      ) : drawerHasCve && drawerFinding.kevStatus === 'PENDING' ? (
                        <span className="font-semibold text-amber-300">Pending Verification (Sync Required)</span>
                      ) : drawerHasCve ? (
                        <span className="text-slate-300">{drawerFinding.kevStatus || 'Not Listed'}</span>
                      ) : (
                        <span className="text-slate-400">N/A (CVE-backed only)</span>
                      )}
                    </div>
                  )}
                  {drawerFinding.cweReviewNotes && drawerFinding.cweReviewNotes.length > 0 && (
                    <div className="p-2.5 rounded-lg bg-[#152238]/80 border border-[#3B82F6]/30 text-slate-300 space-y-1">
                      <div className="font-bold text-[#38BDF8]">CWE Mapping Review Notes:</div>
                      {drawerFinding.cweReviewNotes.map((note, idx) => (
                        <div key={idx} className="leading-snug">{note}</div>
                      ))}
                    </div>
                  )}
                  {(!isDastOrOrigin || drawerFinding.epssScore !== undefined) && (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400">EPSS:</span>
                      <span className="tabular-tech text-slate-200 text-right">
                        {drawerFinding.epssScore !== undefined
                          ? `${(drawerFinding.epssScore * 100).toFixed(2)}%${
                              drawerFinding.epssPercentile !== undefined
                                ? ` (P${(drawerFinding.epssPercentile * 100).toFixed(1)})`
                                : ''
                            }${drawerFinding.epssDate ? ` — ${drawerFinding.epssDate}` : ''}`
                          : drawerHasCve
                          ? drawerFinding.epssStatus || 'Pending EPSS Lookup'
                          : 'N/A (CVE-backed only)'}
                      </span>
                    </div>
                  )}
                  {drawerFinding.enrichmentStatus && (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400">Enrichment Status:</span>
                      <span className="tabular-tech text-slate-200 text-right">{drawerFinding.enrichmentStatus}</span>
                    </div>
                  )}
                  {drawerFinding.cveId && /^CVE-\d{4}-\d+$/i.test(drawerFinding.cveId) && (
                    <div className="pt-2 border-t border-[#1E293B]">
                      <a
                        href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(
                          drawerFinding.cveId
                        )}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1.5 text-[#38BDF8] hover:text-white font-semibold"
                      >
                        <span>Open Official NVD Reference</span>
                        <ExternalLink className="w-3.5 h-3.5" />
                      </a>
                    </div>
                  )}
                </div>
                );
              })()}

              {drawerTab === 'remediation' && (
                <div className="p-3.5 bg-[#10B981]/10 border border-[#10B981]/30 rounded-xl space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-[#34D399]">Remediation Guidance</span>
                    <span className="px-2 py-0.5 rounded bg-[#090D16] border border-[#1E293B] font-mono text-[10px] text-slate-300">
                      Source: {drawerFinding.remediationSource || 'Reference'}
                    </span>
                  </div>
                  <p className="text-slate-200 leading-relaxed">
                    {drawerFinding.remediation || 'Not Available from reference catalog.'}
                  </p>
                </div>
              )}
            </div>

            <div className="space-y-2 pt-3 border-t border-[#1E293B]">
              {onViewAsset && (
                <button
                  type="button"
                  onClick={() => {
                    onViewAsset(drawerFinding.scanId);
                    setDrawerFinding(null);
                  }}
                  className="w-full py-2 font-semibold text-slate-200 bg-[#111827] hover:bg-[#162033] border border-[#1E293B] rounded-lg"
                >
                  View Asset
                </button>
              )}
              {!fixedScanId && (
                <button
                  type="button"
                  onClick={() => {
                    onOpenScanDetails(drawerFinding.scanId);
                    setDrawerFinding(null);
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
