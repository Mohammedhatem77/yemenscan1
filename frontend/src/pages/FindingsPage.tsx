import React, { useEffect, useMemo, useState } from 'react';
import { Eye, Info, RefreshCw, RotateCcw, Search, ShieldAlert, X } from 'lucide-react';
import { FindingItem, SeverityLevel, ToolId } from '../types/yemscan';
import { SeverityBadge } from '../components/common/Badges';

interface FindingsPageProps {
  findings: FindingItem[];
  fixedScanId?: string;
  standaloneTool?: ToolId;
  initialToolFilter?: string;
  onOpenScanDetails: (scanId: string) => void;
  onRefresh?: () => void;
}

export const FindingsPage: React.FC<FindingsPageProps> = ({
  findings,
  fixedScanId,
  standaloneTool,
  initialToolFilter,
  onOpenScanDetails,
  onRefresh,
}) => {
  const isWapitiStandalone = standaloneTool === 'wapiti';
  const isOriginStandalone = standaloneTool === 'origin';
  const isDastOrOrigin = isWapitiStandalone || isOriginStandalone;
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState<'all' | SeverityLevel>('all');
  const [toolFilter, setToolFilter] = useState(initialToolFilter || 'all');
  const [kevOnly, setKevOnly] = useState(false);
  const [drawerFinding, setDrawerFinding] = useState<FindingItem | null>(null);
  const [drawerTab, setDrawerTab] = useState<'overview' | 'evidence' | 'refs' | 'remediation'>('overview');

  useEffect(() => {
    if (initialToolFilter) {
      setToolFilter(initialToolFilter);
    }
  }, [initialToolFilter]);

  const scopedFindings = useMemo(
    () => (fixedScanId ? findings.filter((f) => f.scanId === fixedScanId) : findings),
    [findings, fixedScanId]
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
      if (toolFilter !== 'all' && !f.sources.some((s) => s.toLowerCase().includes(toolFilter))) return false;
      if (kevOnly && !f.isCisaKev) return false;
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
  }, [scopedFindings, sevFilter, toolFilter, kevOnly, search]);

  return (
    <div className="space-y-4">
      {/* Severity Distribution Summary */}
      <div className="grid grid-cols-2 sm:grid-cols-7 gap-2.5 text-xs">
        <button
          type="button"
          onClick={() => setSevFilter('all')}
          className={`enterprise-card p-3 bg-[#0F1E36] text-white text-left transition-colors cursor-pointer ${
            sevFilter === 'all' ? 'ring-2 ring-[#2563EB]' : 'hover:opacity-90'
          }`}
        >
          <div className="text-slate-300">Total Findings</div>
          <div className="tabular-tech text-xl font-bold mt-0.5">{scopedFindings.length}</div>
        </button>
        {(['critical', 'high', 'medium', 'low', 'info', 'unknown'] as const).map((sev) => (
          <button
            key={sev}
            type="button"
            onClick={() => setSevFilter((cur) => (cur === sev ? 'all' : sev))}
            className={`enterprise-card p-3 text-left transition-colors cursor-pointer ${
              sevFilter === sev ? 'border-[#2563EB] ring-1 ring-[#2563EB]/20 bg-blue-50/30' : 'hover:border-[#2563EB]'
            }`}
          >
            <div className="capitalize text-slate-500">{sev}</div>
            <div className="tabular-tech text-xl font-bold text-[#0F1E36] mt-0.5">
              {scopedFindings.filter((f) => f.severity === sev).length}
            </div>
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
            placeholder={
              isWapitiStandalone
                ? 'Search by title, asset, CWE, OWASP, WSTG, or param...'
                : isOriginStandalone
                ? 'Search by title, IP, CWE, or OWASP...'
                : 'Search by title, asset, or CVE...'
            }
            className="w-full pl-8 pr-3 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
          />
        </div>
        <select
          value={sevFilter}
          onChange={(e) => setSevFilter(e.target.value as 'all' | SeverityLevel)}
          className="px-3 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
        >
          <option value="all">Severity: All</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
          <option value="unknown">Unknown</option>
        </select>
        {!isDastOrOrigin && (
          <>
            {!standaloneTool && (
              <select
                value={toolFilter}
                onChange={(e) => setToolFilter(e.target.value)}
                className="px-3 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
              >
                <option value="all">Tool: All</option>
                <option value="nuclei">Nuclei</option>
                <option value="wapiti">Wapiti</option>
              </select>
            )}
            <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white cursor-pointer select-none">
              <input
                type="checkbox"
                checked={kevOnly}
                onChange={(e) => setKevOnly(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span className="font-semibold text-[#DC2626]">CISA KEV Only</span>
            </label>
          </>
        )}
        <button
          type="button"
          onClick={() => {
            setSearch('');
            setSevFilter('all');
            setToolFilter('all');
            setKevOnly(false);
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

      {/* Context Banner when findings have no CVE (explains Enrichment behavior transparently) */}
      {!isDastOrOrigin && scopedFindings.length > 0 && !hasAnyCve && (
        <div className="p-2.5 rounded-[6px] bg-blue-50 border border-blue-200 text-xs text-[#0F1E36] flex items-start gap-2">
          <Info className="w-4 h-4 text-[#2563EB] shrink-0 mt-0.5" />
          <div>
            <strong>
              {hasAnyCweOrOwasp
                ? 'Security Enrichment Active (CWE / OWASP Mapped):'
                : 'Non-CVE Findings:'}
            </strong>{' '}
            These findings do not carry CVE identifiers (e.g., configuration or security-header checks). NVD CVSS, FIRST EPSS, and CISA KEV metrics apply exclusively to CVE-backed vulnerabilities.
          </div>
        </div>
      )}

      {/* Table (No Mark Fixed / Assign / Ticketing per Spec p.16) */}
      <div className="enterprise-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                <th className="py-2.5 px-3 min-w-[240px]">Title</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Severity</th>
                <th className="py-2.5 px-3 min-w-[160px]">Asset</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Tool / Sources</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Detection Status</th>
                {isDastOrOrigin ? (
                  <>
                    <th className="py-2.5 px-3 min-w-[190px]">
                      {isWapitiStandalone ? 'CWE / OWASP / WSTG' : 'CWE / OWASP'}
                    </th>
                    <th className="py-2.5 px-3 min-w-[140px] whitespace-nowrap">
                      {isWapitiStandalone ? 'Method / Param' : 'Evidence'}
                    </th>
                  </>
                ) : (
                  <>
                    <th className="py-2.5 px-3 min-w-[130px] whitespace-nowrap">CVE / KEV</th>
                    <th className="py-2.5 px-3 min-w-[185px] whitespace-nowrap">CVSS / EPSS</th>
                  </>
                )}
                {!fixedScanId && <th className="py-2.5 px-3 min-w-[160px] whitespace-nowrap">Scan ID</th>}
                <th className="py-2.5 px-3 whitespace-nowrap">Detected At</th>
                <th className="py-2.5 px-3 text-center whitespace-nowrap">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-xs">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={fixedScanId ? 9 : 10} className="py-8 text-center text-slate-500">
                    {scopedFindings.length === 0
                      ? 'No Findings detected in current execution coverage.'
                      : 'No Filter Matches.'}
                  </td>
                </tr>
              ) : (
                filtered.map((f) => (
                  <tr key={f.id} className="hover:bg-slate-50">
                    <td className="py-2.5 px-3 min-w-[240px] font-semibold text-[#0F1E36]">
                      <div>{f.title}</div>
                      {f.matcherName && (
                        <div className="mt-1">
                          <span className="inline-block whitespace-nowrap tabular-tech px-1.5 py-0.5 text-[10px] font-semibold rounded bg-indigo-50 text-indigo-700 border border-indigo-200">
                            matcher: {f.matcherName}
                          </span>
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap"><SeverityBadge severity={f.severity} /></td>
                    <td className="py-2.5 px-3 min-w-[160px] tabular-tech text-[#2563EB] break-all">{f.asset}</td>
                    <td className="py-2.5 px-3 whitespace-nowrap tabular-tech">{f.sources.join(', ')}</td>
                    <td className="py-2.5 px-3 whitespace-nowrap">{f.detectionStatus}</td>
                    {isDastOrOrigin ? (
                      <>
                        <td className="py-2.5 px-3 tabular-tech">
                          <div className="space-y-1">
                            {f.cweId && <div className="font-semibold text-[#0F1E36]">{f.cweId}</div>}
                            {(f.owasp2025Categories?.[0] || f.owaspCategory) && (
                              <div className="text-[11px] text-slate-500">
                                {f.owasp2025Categories?.[0] || f.owaspCategory}
                              </div>
                            )}
                            {(f.wapitiModule || (f.wapitiWstg && f.wapitiWstg.length > 0)) && (
                              <div className="flex flex-wrap items-center gap-1">
                                {f.wapitiModule && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-semibold uppercase rounded bg-slate-100 border border-[#E2E8F0] text-slate-700">
                                    {f.wapitiModule}
                                  </span>
                                )}
                                {(f.wapitiWstg || []).slice(0, 2).map((tag) => (
                                  <span
                                    key={tag}
                                    className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-amber-50 text-amber-800 border border-amber-200"
                                  >
                                    {tag}
                                  </span>
                                ))}
                                {(f.wapitiWstg?.length || 0) > 2 && (
                                  <span className="text-[10px] text-slate-500">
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
                                <span className="text-slate-400">—</span>
                              )}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 tabular-tech">
                          {isWapitiStandalone ? (
                            <div className="space-y-1">
                              <div className="flex flex-wrap items-center gap-1">
                                <span className="px-1.5 py-0.5 text-[10px] font-semibold uppercase rounded bg-slate-100 border border-[#E2E8F0] text-slate-700">
                                  {(f.httpMethod || 'GET').toUpperCase()}
                                </span>
                                {f.wapitiLevel !== undefined && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-blue-50 text-[#2563EB] border border-blue-200">
                                    L{f.wapitiLevel}
                                  </span>
                                )}
                              </div>
                              {f.parameter ? (
                                <div className="text-[11px] text-slate-600">
                                  param: <strong className="text-[#0F1E36]">{f.parameter}</strong>
                                </div>
                              ) : (
                                <div className="text-[10px] text-slate-400">Header / Page-level</div>
                              )}
                            </div>
                          ) : (
                            <span className="text-[11px] text-slate-600 break-all">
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
                          <td className="py-2.5 px-3 min-w-[130px] tabular-tech whitespace-nowrap">
                            {primaryCve ? (
                              <div className="flex flex-wrap items-center gap-1">
                                <span className="font-semibold text-[#0F1E36]">{primaryCve}</span>
                                {f.isCisaKev === true && (
                                  <span className="inline-block whitespace-nowrap px-1.5 py-0.5 text-[10px] font-bold rounded bg-red-100 text-[#DC2626] border border-red-200">
                                    KEV
                                  </span>
                                )}
                                {f.isCisaKev === undefined && f.kevStatus === 'PENDING' && (
                                  <span className="inline-block whitespace-nowrap px-1.5 py-0.5 text-[10px] font-semibold rounded bg-amber-100 text-amber-800 border border-amber-200">
                                    KEV Pending
                                  </span>
                                )}
                              </div>
                            ) : (
                              <div
                                className="space-y-1"
                                title="No CVE identifier assigned to this finding (non-CVE configuration or application issue)."
                              >
                                <div className="text-[11px] font-medium text-slate-500 whitespace-nowrap">No CVE</div>
                                {primaryCwe && (
                                  <div>
                                    <span className="inline-block whitespace-nowrap px-1.5 py-0.5 text-[10px] font-semibold rounded bg-blue-50 text-[#2563EB] border border-blue-200">
                                      {primaryCwe}
                                    </span>
                                  </div>
                                )}
                              </div>
                            )}
                          </td>
                          <td className="py-2.5 px-3 min-w-[185px] tabular-tech">
                            {f.cvssScore !== undefined || f.epssScore !== undefined ? (
                              <div className="space-y-0.5 whitespace-nowrap">
                                <div>
                                  {f.cvssScore !== undefined ? (
                                    <span className="font-semibold text-[#0F1E36]">
                                      {f.cvssScore.toFixed(1)}
                                      {f.cvssVersion ? ` (v${f.cvssVersion})` : ''}
                                    </span>
                                  ) : (
                                    <span className="text-slate-400">—</span>
                                  )}
                                  {f.cvssIsStale && (
                                    <span className="ml-1 inline-block px-1 py-0.5 text-[9px] rounded bg-amber-100 text-amber-800">
                                      Stale
                                    </span>
                                  )}
                                </div>
                                {f.epssScore !== undefined && (
                                  <div className="text-[10px] text-slate-500">
                                    EPSS {(f.epssScore * 100).toFixed(1)}%
                                  </div>
                                )}
                              </div>
                            ) : primaryCve ? (
                              <span
                                className="inline-block whitespace-nowrap px-1.5 py-0.5 text-[10px] font-semibold rounded bg-amber-50 text-amber-800 border border-amber-200"
                                title="CVE detected — run Refresh Enrichment to fetch authoritative NVD CVSS & FIRST EPSS scores."
                              >
                                Pending NVD
                              </span>
                            ) : (
                              <div
                                className="space-y-1"
                                title="NVD CVSS and FIRST EPSS metrics apply only to CVE-backed vulnerabilities."
                              >
                                <div className="text-[11px] text-slate-500 whitespace-nowrap">N/A (No CVE)</div>
                                {primaryOwasp && (
                                  <div className="text-[10px] text-slate-500 leading-snug">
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
                      <td className="py-2.5 px-3 tabular-tech max-w-[180px] truncate" title={f.scanId}>
                        {f.scanId}
                      </td>
                    )}
                    <td className="py-2.5 px-3 tabular-tech text-slate-500 whitespace-nowrap">{f.detectedAt}</td>
                    <td className="py-2.5 px-3 text-center whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => {
                          setDrawerFinding(f);
                          setDrawerTab('overview');
                        }}
                        className="px-2.5 py-1 text-[11px] font-semibold border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100 inline-flex items-center gap-1 whitespace-nowrap"
                      >
                        <Eye className="w-3 h-3 text-[#2563EB]" />
                        <span>View Finding</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Finding Details Drawer */}
      {drawerFinding && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 flex justify-end">
          <div className="w-full max-w-lg bg-white h-full border-l border-[#E2E8F0] p-5 flex flex-col justify-between overflow-y-auto text-xs">
            <div className="space-y-4">
              <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-3">
                <div className="flex items-center gap-2 font-bold text-sm text-[#0F1E36]">
                  <ShieldAlert className="w-4 h-4 text-[#DC2626]" />
                  <span>{drawerFinding.title}</span>
                </div>
                <button type="button" onClick={() => setDrawerFinding(null)}>
                  <X className="w-4 h-4 text-slate-500" />
                </button>
              </div>

              <div className="flex flex-wrap gap-1.5 border-b border-[#E2E8F0] pb-2">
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
                    className={`px-2.5 py-1 rounded-[4px] font-semibold ${
                      drawerTab === t.id ? 'bg-[#0F1E36] text-white' : 'bg-slate-100 text-slate-700'
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>

              {drawerTab === 'overview' && (
                <div className="space-y-2">
                  <div><SeverityBadge severity={drawerFinding.severity} /></div>
                  <p className="text-slate-700 leading-relaxed">{drawerFinding.description}</p>
                  <div className="p-3 bg-slate-50 border border-[#E2E8F0] rounded-[6px] space-y-1">
                    <div><strong>Asset:</strong> <span className="tabular-tech">{drawerFinding.asset}</span></div>
                    <div><strong>Detection Status:</strong> {drawerFinding.detectionStatus}</div>
                    {drawerFinding.httpMethod && (
                      <div>
                        <strong>HTTP Method:</strong>{' '}
                        <span className="tabular-tech">{drawerFinding.httpMethod.toUpperCase()}</span>
                        {drawerFinding.wapitiLevel !== undefined ? ` (Level ${drawerFinding.wapitiLevel})` : ''}
                      </div>
                    )}
                    {drawerFinding.parameter && (
                      <div>
                        <strong>Parameter:</strong> <span className="tabular-tech">{drawerFinding.parameter}</span>
                      </div>
                    )}
                    {drawerFinding.matcherName && (
                      <div>
                        <strong>Matcher:</strong> <span className="tabular-tech">{drawerFinding.matcherName}</span>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {drawerTab === 'evidence' && (
                <div className="space-y-2 p-3 bg-slate-50 border border-[#E2E8F0] rounded-[6px]">
                  <div><strong>Tools:</strong> {drawerFinding.sources.join(', ')}</div>
                  <div><strong>Stage:</strong> {drawerFinding.stage || 'Not Available'}</div>
                  <div><strong>Template ID:</strong> <span className="tabular-tech">{drawerFinding.templateId || 'Not Available'}</span></div>
                  {drawerFinding.matcherName && (
                    <div><strong>Matcher Name:</strong> <span className="tabular-tech">{drawerFinding.matcherName}</span></div>
                  )}
                  <div><strong>Evidence Ref:</strong> <span className="tabular-tech break-all">{drawerFinding.evidenceRef || 'Evidence Unavailable'}</span></div>
                </div>
              )}

              {drawerTab === 'refs' && (() => {
                const drawerHasCve = Boolean(drawerFinding.cveId || drawerFinding.cveIds?.length);
                return (
                <div className="space-y-2 p-3 bg-slate-50 border border-[#E2E8F0] rounded-[6px]">
                  {(!isDastOrOrigin || drawerHasCve) && (
                    <div>
                      <strong>CVE(s):</strong>{' '}
                      <span className="tabular-tech">
                        {drawerFinding.cveIds?.length
                          ? drawerFinding.cveIds.join(', ')
                          : drawerFinding.cveId || 'None (Non-CVE finding — classified via CWE & OWASP)'}
                      </span>
                    </div>
                  )}
                  <div>
                    <strong>CWE(s):</strong>{' '}
                    <span className="tabular-tech">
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
                  <div>
                    <strong>OWASP Top 10 (2025):</strong>{' '}
                    {drawerFinding.owasp2025Categories?.length
                      ? drawerFinding.owasp2025Categories.join(', ')
                      : drawerFinding.owaspCategory || 'Not Available'}
                  </div>
                  {drawerFinding.wapitiModule && (
                    <div>
                      <strong>Wapiti Module:</strong>{' '}
                      <span className="tabular-tech uppercase">{drawerFinding.wapitiModule}</span>
                    </div>
                  )}
                  {drawerFinding.wapitiWstg?.length ? (
                    <div>
                      <strong>OWASP WSTG / OSHP:</strong>{' '}
                      <span className="tabular-tech">{drawerFinding.wapitiWstg.join(', ')}</span>
                    </div>
                  ) : null}
                  {drawerFinding.owasp2021Categories?.length ? (
                    <div>
                      <strong>OWASP Top 10 (2021):</strong> {drawerFinding.owasp2021Categories.join(', ')}
                    </div>
                  ) : null}
                  {drawerFinding.owaspApi2023Categories?.length ? (
                    <div>
                      <strong>OWASP API (2023):</strong> {drawerFinding.owaspApi2023Categories.join(', ')}
                    </div>
                  ) : null}
                  {(!isDastOrOrigin || drawerFinding.cvssScore !== undefined) && (
                    <div>
                      <strong>CVSS:</strong>{' '}
                      <span className="tabular-tech">
                        {drawerFinding.cvssScore !== undefined
                          ? `${drawerFinding.cvssScore.toFixed(1)}${
                              drawerFinding.cvssVersion ? ` v${drawerFinding.cvssVersion}` : ''
                            }${drawerFinding.cvssSource ? ` (${drawerFinding.cvssSource})` : ''}`
                          : drawerHasCve
                          ? drawerFinding.cvssStatus || 'Pending NVD Lookup'
                          : 'N/A (Applicable to CVE-backed findings only)'}
                      </span>
                    </div>
                  )}
                  {drawerFinding.cvssVector && (
                    <div>
                      <strong>CVSS Vector:</strong>{' '}
                      <span className="tabular-tech break-all">{drawerFinding.cvssVector}</span>
                    </div>
                  )}
                  {(drawerFinding.cvssIsStale || drawerFinding.hasSourceDivergence || drawerFinding.hasInternalConflict) && (
                    <div className="p-2 rounded bg-amber-50 border border-amber-200 text-amber-900 space-y-0.5">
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
                    <div>
                      <strong>CISA KEV:</strong>{' '}
                      {drawerFinding.isCisaKev === true ? (
                        <span className="font-bold text-[#DC2626]">
                          Listed (Known Exploited)
                          {drawerFinding.kevDateAdded ? ` — Added ${drawerFinding.kevDateAdded}` : ''}
                          {drawerFinding.kevDueDate ? ` — Due (BOD 22-01): ${drawerFinding.kevDueDate}` : ''}
                          {drawerFinding.kevRansomwareUse ? ` — Ransomware: ${drawerFinding.kevRansomwareUse}` : ''}
                        </span>
                      ) : drawerHasCve && drawerFinding.isCisaKev === false ? (
                        <span className="font-semibold text-[#16A34A]">Not Listed (Verified)</span>
                      ) : drawerHasCve && drawerFinding.kevStatus === 'PENDING' ? (
                        <span className="font-semibold text-amber-700">Pending Verification (Sync Required)</span>
                      ) : drawerHasCve ? (
                        <span>{drawerFinding.kevStatus || 'Not Listed'}</span>
                      ) : (
                        <span>N/A (Applicable to CVE-backed findings only)</span>
                      )}
                    </div>
                  )}
                  {drawerFinding.cweReviewNotes && drawerFinding.cweReviewNotes.length > 0 && (
                    <div className="p-2 rounded bg-blue-50 border border-blue-200 text-slate-700 space-y-1">
                      <div className="font-bold text-[#0F1E36]">CWE Mapping Review Notes:</div>
                      {drawerFinding.cweReviewNotes.map((note, idx) => (
                        <div key={idx} className="leading-snug">{note}</div>
                      ))}
                    </div>
                  )}
                  {(!isDastOrOrigin || drawerFinding.epssScore !== undefined) && (
                    <div>
                      <strong>EPSS:</strong>{' '}
                      <span className="tabular-tech">
                        {drawerFinding.epssScore !== undefined
                          ? `${(drawerFinding.epssScore * 100).toFixed(2)}%${
                              drawerFinding.epssPercentile !== undefined
                                ? ` (Percentile ${(drawerFinding.epssPercentile * 100).toFixed(1)}%)`
                                : ''
                            }${drawerFinding.epssDate ? ` — ${drawerFinding.epssDate}` : ''}`
                          : drawerHasCve
                          ? drawerFinding.epssStatus || 'Pending EPSS Lookup'
                          : 'N/A (Applicable to CVE-backed findings only)'}
                      </span>
                    </div>
                  )}
                  {drawerFinding.enrichmentStatus && (
                    <div>
                      <strong>Enrichment Status:</strong>{' '}
                      <span className="tabular-tech">{drawerFinding.enrichmentStatus}</span>
                    </div>
                  )}
                </div>
                );
              })()}

              {drawerTab === 'remediation' && (
                <div className="p-3 bg-green-50/50 border border-green-200 rounded-[6px] space-y-1.5">
                  <div className="font-bold text-[#16A34A]">
                    Remediation ({drawerFinding.remediationSource || 'Reference'})
                  </div>
                  <p className="text-slate-700 leading-relaxed">
                    {drawerFinding.remediation || 'No remediation guidance available.'}
                  </p>
                </div>
              )}
            </div>

            {!fixedScanId && (
              <button
                type="button"
                onClick={() => {
                  onOpenScanDetails(drawerFinding.scanId);
                  setDrawerFinding(null);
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
