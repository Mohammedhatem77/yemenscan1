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
import { FindingItem, SeverityLevel } from '../types/yemscan';
import { SeverityBadge } from '../components/common/Badges';
import { useLanguage } from '../i18n';

interface FindingsPageProps {
  findings: FindingItem[];
  fixedScanId?: string;
  initialToolFilter?: string;
  onOpenScanDetails: (scanId: string) => void;
  onViewAsset?: (scanId: string) => void;
  onRefresh?: () => void;
}

export const FindingsPage: React.FC<FindingsPageProps> = ({
  findings,
  fixedScanId,
  initialToolFilter,
  onOpenScanDetails,
  onViewAsset,
  onRefresh,
}) => {
  const { tr } = useLanguage();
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

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scopedFindings.filter((f) => {
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
      if (toolFilter !== 'all' && !f.sources.some((s) => s.toLowerCase() === toolFilter)) {
        return false;
      }
      if (statusFilter !== 'all' && f.detectionStatus !== statusFilter) return false;
      if (!fixedScanId && scanFilter !== 'all' && f.scanId !== scanFilter) return false;
      if (
        q &&
        !f.title.toLowerCase().includes(q) &&
        !f.asset.toLowerCase().includes(q) &&
        !(f.cveId && f.cveId.toLowerCase().includes(q))
      ) {
        return false;
      }
      return true;
    });
  }, [scopedFindings, sevFilter, toolFilter, statusFilter, fixedScanId, scanFilter, search]);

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
            placeholder="Search by title, asset, or CVE reference..."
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

      {/* Findings Table (Spec p.16: No Mark Fixed / Resolve / Assign / Exploit; missing CVE shows 'Not Available') */}
      <div className="bento-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-medium text-slate-400">
                <th className="py-2.5 px-3.5 text-start">{tr('Title', 'عنوان الثغرة')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Severity', 'الخطورة')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Asset', 'الأصل المستهدف')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Tool / Sources', 'الأداة / المصدر')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Detection Status', 'حالة الرصد')}</th>
                <th className="py-2.5 px-3.5 text-start">CVE</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Scan ID', 'معرّف الفحص')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Detected At', 'وقت الاكتشاف')}</th>
                <th className="py-2.5 px-3.5 text-center">{tr('Actions', 'الإجراءات')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]/75 text-xs">
              {pagedFindings.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-9 text-center text-slate-400">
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
                    <td className="py-3 px-3.5 font-semibold text-white">{f.title}</td>
                    <td className="py-3 px-3.5">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="py-3 px-3.5 tabular-tech text-[#38BDF8] max-w-[220px] truncate">
                      {f.asset}
                    </td>
                    <td className="py-3 px-3.5 tabular-tech text-slate-300">
                      {f.sources.join(', ')}
                    </td>
                    <td className="py-3 px-3.5 text-slate-200">{f.detectionStatus}</td>
                    <td className="py-3 px-3.5 tabular-tech text-slate-300">
                      {f.cveId || 'Not Available'}
                    </td>
                    <td className="py-3 px-3.5 tabular-tech text-slate-400">{f.scanId}</td>
                    <td className="py-3 px-3.5 tabular-tech text-slate-400">{f.detectedAt}</td>
                    <td
                      className="py-3 px-3.5 text-center"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        onClick={() => {
                          setDrawerFinding(f);
                          setDrawerTab('overview');
                        }}
                        className="px-2.5 py-1 text-[11px] font-semibold text-slate-200 bg-[#0D1321] border border-[#1E293B] rounded-md hover:border-[#3B82F6]/50 hover:text-white inline-flex items-center gap-1"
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
                  <div>
                    <span className="text-slate-400 block mb-1">Evidence Reference:</span>
                    <div className="p-2.5 rounded-lg bg-[#090D16] border border-[#1E293B] tabular-tech break-all text-slate-200">
                      {drawerFinding.evidenceRef || 'Evidence Unavailable'}
                    </div>
                  </div>
                </div>
              )}

              {drawerTab === 'refs' && (
                <div className="space-y-2.5 p-3.5 bg-[#111827] border border-[#1E293B] rounded-xl text-slate-300">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">CVE(s):</span>
                    <span className="tabular-tech font-semibold text-white text-right">
                      {drawerFinding.cveIds?.length
                        ? drawerFinding.cveIds.join(', ')
                        : drawerFinding.cveId || 'Not Available'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">CWE(s):</span>
                    <span className="tabular-tech text-slate-200 text-right">
                      {drawerFinding.cweIds?.length
                        ? drawerFinding.cweIds.join(', ')
                        : drawerFinding.cweId || 'Not Available'}
                    </span>
                    {drawerFinding.cweStatus && (
                      <span className="ml-1.5 px-1.5 py-0.5 text-[10px] font-semibold rounded bg-slate-200 text-slate-700">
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
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">CVSS:</span>
                    <span className="tabular-tech font-semibold text-[#38BDF8] text-right">
                      {drawerFinding.cvssScore !== undefined
                        ? `${drawerFinding.cvssScore.toFixed(1)}${
                            drawerFinding.cvssVersion ? ` v${drawerFinding.cvssVersion}` : ''
                          }${drawerFinding.cvssSource ? ` (${drawerFinding.cvssSource})` : ''}`
                        : drawerFinding.cvssStatus || 'Not Available'}
                    </span>
                  </div>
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
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">CISA KEV:</span>
                    {drawerFinding.isCisaKev === true ? (
                      <span className="font-bold text-[#F87171] text-right">
                        Listed (Known Exploited)
                        {drawerFinding.kevDateAdded ? ` — Added ${drawerFinding.kevDateAdded}` : ''}
                        {drawerFinding.kevDueDate ? ` — Due (BOD 22-01): ${drawerFinding.kevDueDate}` : ''}
                        {drawerFinding.kevRansomwareUse ? ` — Ransomware: ${drawerFinding.kevRansomwareUse}` : ''}
                      </span>
                    ) : drawerFinding.isCisaKev === false ? (
                      <span className="font-semibold text-[#16A34A]">Not Listed (Verified)</span>
                    ) : drawerFinding.cveId && drawerFinding.kevStatus === 'PENDING' ? (
                      <span className="font-semibold text-amber-700">Pending Verification (Sync Required)</span>
                    ) : (
                      <span className="text-slate-300">{drawerFinding.kevStatus || 'Not Applicable'}</span>
                    )}
                  </div>
                  {drawerFinding.cweReviewNotes && drawerFinding.cweReviewNotes.length > 0 && (
                    <div className="p-2.5 rounded-lg bg-[#152238]/80 border border-[#3B82F6]/30 text-slate-300 space-y-1">
                      <div className="font-bold text-[#38BDF8]">CWE Mapping Review Notes:</div>
                      {drawerFinding.cweReviewNotes.map((note, idx) => (
                        <div key={idx} className="leading-snug">{note}</div>
                      ))}
                    </div>
                  )}
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">EPSS:</span>
                    <span className="tabular-tech text-slate-200">
                      {drawerFinding.epssScore !== undefined
                        ? `${(drawerFinding.epssScore * 100).toFixed(2)}%${
                            drawerFinding.epssPercentile !== undefined
                              ? ` (P${(drawerFinding.epssPercentile * 100).toFixed(1)})`
                              : ''
                          }`
                        : drawerFinding.epssStatus || 'Not Available'}
                    </span>
                  </div>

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
              )}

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
