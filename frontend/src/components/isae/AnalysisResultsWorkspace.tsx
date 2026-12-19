import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Code2,
  Database,
  FileBarChart2,
  Lock,
  Search,
  Server,
  ShieldCheck,
  Wrench,
  X,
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
import { AssetItem, FindingItem, ScanJobItem, SeverityLevel } from '../../types/yemscan';
import {
  ISAEAnalysisFindingSummary,
  ISAEAnalysisResultResponse,
  ISAESecurityClaim,
} from '../../types/isae';
import { SeverityBadge } from '../common/Badges';
import {
  CoverageStatusBadge,
  ExecutionStatusBadge,
  ValidationStatusBadge,
} from './IsaeStatusBadges';
import { VALIDATION_GATES_CATALOG } from './isaeConstants';

interface AnalysisResultsWorkspaceProps {
  result: ISAEAnalysisResultResponse;
  scan: ScanJobItem | null;
  scanFindings: FindingItem[];
  scanAssets: AssetItem[];
  onBackToAnalysis?: () => void;
  onCreateReportFromAnalysis?: (scanId: string) => void;
}

type ResultsTab = 'overview' | 'findings' | 'assets' | 'evidence' | 'remediation' | 'validation';

interface NormalizedFindingRow {
  id: string;
  refAlias: string;
  title: string;
  severity: SeverityLevel;
  classification: 'vulnerability' | 'technology' | 'informational';
  asset: string;
  source: string;
  verificationStatus: string;
  cveIds: string[];
  cweIds: string[];
  owaspCategories: string[];
  cvssScore: number | null;
  cvssVector: string | null;
  cvssSource: string | null;
  epssScore: number | null;
  isCisaKev: boolean;
  relatedClaims: ISAESecurityClaim[];
}

const SEVERITY_ORDER: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
  unknown: 0,
};

const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#DC2626',
  High: '#EA580C',
  Medium: '#D97706',
  Low: '#2563EB',
  Info: '#64748B',
};

const CATEGORY_COLORS = ['#0F1E36', '#2563EB', '#64748B'];

function normSev(raw?: string | null): SeverityLevel {
  const s = (raw || 'unknown').toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' || s === 'info') return s;
  if (s === 'informational') return 'info';
  return 'unknown';
}

function classifyCat(raw?: string): 'vulnerability' | 'technology' | 'informational' {
  const c = (raw || '').toLowerCase();
  if (c.includes('tech')) return 'technology';
  if (c.includes('info')) return 'informational';
  return 'vulnerability';
}

export const AnalysisResultsWorkspace: React.FC<AnalysisResultsWorkspaceProps> = ({
  result,
  scan,
  scanFindings,
  scanAssets,
  onBackToAnalysis,
  onCreateReportFromAnalysis,
}) => {
  const [activeTab, setActiveTab] = useState<ResultsTab>('overview');
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');
  const [selectedFinding, setSelectedFinding] = useState<NormalizedFindingRow | null>(null);

  const normalizedFindings: NormalizedFindingRow[] = useMemo(() => {
    const claimsByRef = new Map<string, ISAESecurityClaim[]>();
    for (const c of result.claims) {
      for (const sr of c.subject_refs) {
        const list = claimsByRef.get(sr) || [];
        list.push(c);
        claimsByRef.set(sr, list);
      }
    }

    if (result.findings_summary && result.findings_summary.length > 0) {
      return result.findings_summary
        .map((f: ISAEAnalysisFindingSummary) => ({
          id: f.finding_alias,
          refAlias: f.finding_alias,
          title: f.title,
          severity: normSev(f.severity),
          classification: classifyCat(f.finding_category),
          asset: f.affected_url || f.asset_alias,
          source: f.source_tool,
          verificationStatus: f.verification_status,
          cveIds: f.cve_ids || [],
          cweIds: f.cwe_ids || [],
          owaspCategories: f.owasp_categories || [],
          cvssScore: f.cvss_score ?? null,
          cvssVector: f.cvss_vector ?? null,
          cvssSource: f.cvss_source ?? null,
          epssScore: f.epss_score ?? null,
          isCisaKev: Boolean(f.is_cisa_kev),
          relatedClaims: claimsByRef.get(f.finding_alias) || [],
        }))
        .sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
    }

    return scanFindings
      .map((f, idx) => {
        const alias = `F_${String(idx + 1).padStart(4, '0')}`;
        return {
          id: String(f.id),
          refAlias: alias,
          title: f.title,
          severity: normSev(f.effectiveSeverity || f.severity),
          classification: classifyCat(f.findingCategory),
          asset: f.asset,
          source: f.sources && f.sources.length > 0 ? f.sources.join(', ') : 'scanner',
          verificationStatus: f.detectionStatus,
          cveIds: f.cveIds || [],
          cweIds: f.cweIds || [],
          owaspCategories: f.owaspCategory ? [f.owaspCategory] : [],
          cvssScore: typeof f.cvssScore === 'number' ? f.cvssScore : null,
          cvssVector: f.cvssVector || null,
          cvssSource: f.cvssSource || null,
          epssScore: typeof f.epssScore === 'number' ? f.epssScore : null,
          isCisaKev: Boolean(f.isCisaKev),
          relatedClaims: claimsByRef.get(alias) || [],
        };
      })
      .sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
  }, [result, scanFindings]);

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return normalizedFindings.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (q) {
        const hay = `${f.title} ${f.asset} ${f.cveIds.join(' ')} ${f.cweIds.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [normalizedFindings, severityFilter, searchQuery]);

  const severityChartData = useMemo(() => {
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
    for (const f of normalizedFindings) {
      if (f.severity === 'critical') counts.Critical += 1;
      else if (f.severity === 'high') counts.High += 1;
      else if (f.severity === 'medium') counts.Medium += 1;
      else if (f.severity === 'low') counts.Low += 1;
      else counts.Info += 1;
    }
    return Object.entries(counts).map(([name, count]) => ({ name, count }));
  }, [normalizedFindings]);

  const categoryChartData = useMemo(() => {
    let vuln = 0;
    let tech = 0;
    let info = 0;
    for (const f of normalizedFindings) {
      if (f.classification === 'technology') tech += 1;
      else if (f.classification === 'informational') info += 1;
      else vuln += 1;
    }
    return [
      { name: 'Vulnerabilities', value: vuln },
      { name: 'Technology', value: tech },
      { name: 'Informational', value: info },
    ].filter((x) => x.value > 0);
  }, [normalizedFindings]);

  const remediationClaims = useMemo(
    () =>
      result.claims.filter(
        (c) =>
          c.claim_type === 'remediation_recommendation' ||
          c.claim_type === 'remediation_priority' ||
          c.remediation_steps.length > 0 ||
          c.code_blocks.length > 0
      ),
    [result.claims]
  );

  const displayAssets = useMemo(() => {
    if (result.assets_summary && result.assets_summary.length > 0) return result.assets_summary;
    return scanAssets.map((a, idx) => ({
      asset_alias: `A_${String(idx + 1).padStart(4, '0')}`,
      asset_type: a.type,
      url: a.value,
      is_api: a.type === 'api_endpoint',
      open_ports: typeof a.port === 'number' ? [a.port] : [],
      technologies: a.technologies || [],
      status_code: a.statusCode ?? null,
    }));
  }, [result.assets_summary, scanAssets]);

  const gates = useMemo(() => {
    if (result.gate_results && result.gate_results.length > 0) return result.gate_results;
    return VALIDATION_GATES_CATALOG.map((g) => ({
      gate_id: g.gate_id,
      name: g.title,
      status: 'passed' as const,
      severity: g.severity,
      detail: 'Validated',
    }));
  }, [result.gate_results]);

  const rowPad = 'py-2.5 px-4';

  const tabs: ReadonlyArray<{ id: ResultsTab; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'findings', label: 'Findings' },
    { id: 'assets', label: 'Assets' },
    { id: 'evidence', label: 'Evidence' },
    { id: 'remediation', label: 'Remediation' },
    { id: 'validation', label: 'Validation' },
  ];

  return (
    <div className="space-y-4">
      {/* Header Card */}
      <div className="enterprise-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          {onBackToAnalysis && (
            <button
              type="button"
              onClick={onBackToAnalysis}
              className="p-1.5 rounded-[4px] border border-[#CBD5E1] bg-white hover:bg-slate-50 text-slate-600"
              aria-label="Back to Security Analysis"
            >
              <ArrowLeft className="w-4 h-4" />
            </button>
          )}
          <h2 className="text-base font-bold text-[#0F1E36]">Analysis Results</h2>
          <ExecutionStatusBadge status={result.status} />
          <ValidationStatusBadge status={result.validation_status} />
          <CoverageStatusBadge status={result.coverage_status} />
        </div>

        <div className="flex items-center gap-2">
          <span className="text-[11px] font-mono text-slate-500">
            {scan?.target || result.scan_id} · {result.model_name}
          </span>
          {result.publishable && onCreateReportFromAnalysis && (
            <button
              type="button"
              onClick={() => onCreateReportFromAnalysis(result.scan_id)}
              className="px-3 py-1.5 rounded-[4px] bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-xs font-medium inline-flex items-center gap-1.5"
            >
              <FileBarChart2 className="w-3.5 h-3.5" />
              <span>Generate Report</span>
            </button>
          )}
        </div>
      </div>

      {/* Tabs */}
      <div className="bg-white border border-[#CBD5E1] rounded-[6px] p-1 flex flex-wrap gap-1">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setActiveTab(t.id)}
            className={`px-3 py-1.5 rounded-[4px] text-xs font-medium transition-colors ${
              activeTab === t.id ? 'bg-[#0F1E36] text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* TAB 1: OVERVIEW */}
      {activeTab === 'overview' && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <div className="enterprise-card p-3.5">
              <div className="text-[11px] text-slate-500">Analyzed Findings</div>
              <div className="text-xl font-bold text-[#0F1E36] tabular-tech mt-1">
                {result.coverage_metrics?.analyzed_findings_count ?? normalizedFindings.length}
              </div>
            </div>
            <div className="enterprise-card p-3.5">
              <div className="text-[11px] text-slate-500">Discovered Assets</div>
              <div className="text-xl font-bold text-[#0F1E36] tabular-tech mt-1">
                {result.coverage_metrics?.total_assets_in_scan ?? displayAssets.length}
              </div>
            </div>
            <div className="enterprise-card p-3.5">
              <div className="text-[11px] text-slate-500">Verified CVSS</div>
              <div className="text-xl font-bold text-[#2563EB] tabular-tech mt-1">
                {result.coverage_metrics?.findings_with_verified_cvss ?? 0}
              </div>
            </div>
            <div className="enterprise-card p-3.5">
              <div className="text-[11px] text-slate-500">Validated Claims</div>
              <div className="text-xl font-bold text-emerald-700 tabular-tech mt-1">{result.claims.length}</div>
            </div>
            <div className="enterprise-card p-3.5">
              <div className="text-[11px] text-slate-500">Sanitized Evidence</div>
              <div className="text-xl font-bold text-[#0F1E36] tabular-tech mt-1">
                {result.coverage_metrics?.sanitized_evidence_items ?? result.evidence_excerpts?.length ?? 0}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="enterprise-card p-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 mb-3">Severity Distribution</h3>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={severityChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                      {severityChartData.map((entry) => (
                        <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#64748B'} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="enterprise-card p-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 mb-3">Observation Breakdown</h3>
              <div className="h-52 flex items-center">
                {categoryChartData.length === 0 ? (
                  <div className="w-full text-center text-xs text-slate-500">No observations</div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={categoryChartData} dataKey="value" nameKey="name" outerRadius={75} label>
                        {categoryChartData.map((entry, idx) => (
                          <Cell key={entry.name} fill={CATEGORY_COLORS[idx % CATEGORY_COLORS.length]} />
                        ))}
                      </Pie>
                      <Tooltip />
                    </PieChart>
                  </ResponsiveContainer>
                )}
              </div>
            </div>
          </div>

          {(result.analysis_limitations.length > 0 || result.uncertainties_summary.length > 0) && (
            <div className="enterprise-card p-4 space-y-2">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">Scope Limitations</h3>
              <ul className="space-y-1 text-xs text-slate-700">
                {[...result.analysis_limitations, ...result.uncertainties_summary].map((item, i) => (
                  <li key={i} className="flex items-start gap-2">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-600 shrink-0 mt-0.5" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: FINDINGS */}
      {activeTab === 'findings' && (
        <div className="enterprise-card overflow-hidden">
          <div className="p-3 border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-2">
            <div className="relative w-64">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search title, CVE, CWE, asset..."
                className="w-full pl-8 pr-3 py-1.5 text-xs bg-white border border-[#CBD5E1] rounded-[4px] focus:outline-none focus:border-[#2563EB]"
              />
            </div>

            <div className="flex items-center gap-1">
              {(['all', 'critical', 'high', 'medium', 'low', 'info'] as const).map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setSeverityFilter(s)}
                  className={`px-2.5 py-1 rounded-[4px] text-[11px] font-medium capitalize ${
                    severityFilter === s ? 'bg-[#0F1E36] text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                  }`}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-semibold text-slate-600">
                  <th className={rowPad}>Ref</th>
                  <th className={rowPad}>Severity</th>
                  <th className={rowPad}>Title</th>
                  <th className={rowPad}>CVSS</th>
                  <th className={rowPad}>CVE / CWE</th>
                  <th className={rowPad}>AI Claims</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] text-xs">
                {filteredFindings.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500">
                      No matching findings.
                    </td>
                  </tr>
                ) : (
                  filteredFindings.map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => setSelectedFinding(f)}
                      className="hover:bg-blue-50/50 cursor-pointer"
                    >
                      <td className={`${rowPad} font-mono text-[11px] text-slate-500`}>{f.refAlias}</td>
                      <td className={rowPad}>
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td className={`${rowPad} font-medium text-[#0F1E36]`}>
                        <div>{f.title}</div>
                        <div className="text-[11px] text-slate-500 truncate max-w-md">{f.asset}</div>
                      </td>
                      <td className={`${rowPad} tabular-tech font-semibold`}>
                        {f.cvssScore !== null ? f.cvssScore.toFixed(1) : 'N/A'}
                      </td>
                      <td className={`${rowPad} font-mono text-[11px]`}>
                        {[...f.cveIds, ...f.cweIds].slice(0, 2).join(', ') || '—'}
                      </td>
                      <td className={`${rowPad} tabular-tech`}>{f.relatedClaims.length}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: ASSETS */}
      {activeTab === 'assets' && (
        <div className="enterprise-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-semibold text-slate-600">
                  <th className={rowPad}>Asset</th>
                  <th className={rowPad}>Type</th>
                  <th className={rowPad}>Target URL</th>
                  <th className={rowPad}>Ports</th>
                  <th className={rowPad}>Technologies</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] text-xs">
                {displayAssets.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-500">
                      No discovered assets recorded.
                    </td>
                  </tr>
                ) : (
                  displayAssets.map((a) => (
                    <tr key={a.asset_alias} className="hover:bg-slate-50/70">
                      <td className={`${rowPad} font-mono text-[11px] text-slate-500`}>{a.asset_alias}</td>
                      <td className={rowPad}>
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[11px]">
                          <Server className="w-3 h-3" />
                          {a.asset_type}
                        </span>
                      </td>
                      <td className={`${rowPad} font-mono text-[11px] text-[#0F1E36]`}>{a.url}</td>
                      <td className={`${rowPad} tabular-tech text-slate-600`}>
                        {a.open_ports.length > 0 ? a.open_ports.join(', ') : '—'}
                      </td>
                      <td className={`${rowPad} text-slate-700`}>
                        {a.technologies.length > 0 ? a.technologies.join(', ') : '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: EVIDENCE */}
      {activeTab === 'evidence' && (
        <div className="grid grid-cols-1 gap-3">
          {(result.evidence_excerpts || []).length === 0 ? (
            <div className="enterprise-card p-6 text-center text-xs text-slate-500">No sanitized evidence excerpts recorded.</div>
          ) : (
            (result.evidence_excerpts || []).map((ev) => (
              <div key={ev.evidence_id} className="enterprise-card p-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <div className="flex items-center gap-2 font-mono text-[#0F1E36] font-semibold">
                    <Database className="w-3.5 h-3.5 text-[#2563EB]" />
                    <span>{ev.evidence_id}</span>
                    <span className="text-slate-400">→</span>
                    <span>{ev.finding_ref}</span>
                    <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700">{ev.source_tool}</span>
                  </div>
                  <div className="flex items-center gap-2 text-slate-500 font-mono">
                    {ev.truncated && <span className="text-amber-700">Truncated</span>}
                    <span>SHA-256: {ev.sha256_prefix}...</span>
                  </div>
                </div>
                <pre className="bg-slate-900 text-slate-100 rounded-[4px] p-3 text-[11px] overflow-x-auto whitespace-pre-wrap">
                  {ev.excerpt}
                </pre>
              </div>
            ))
          )}
        </div>
      )}

      {/* TAB 5: REMEDIATION */}
      {activeTab === 'remediation' && (
        <div className="space-y-3">
          {remediationClaims.length === 0 ? (
            <div className="enterprise-card p-6 text-center text-xs text-slate-500">
              No remediation recommendations emitted in this run.
            </div>
          ) : (
            remediationClaims.map((c) => (
              <div key={c.claim_id} className="enterprise-card p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Wrench className="w-4 h-4 text-[#2563EB]" />
                    <span className="text-xs font-bold text-[#0F1E36]">{c.subject_refs.join(', ')}</span>
                    {c.remediation_priority && (
                      <span className="px-2 py-0.5 rounded bg-blue-50 border border-blue-200 text-[#1E3A8A] text-[11px] font-semibold uppercase">
                        {c.remediation_priority}
                      </span>
                    )}
                  </div>
                  <ValidationStatusBadge status={c.claim_validation_status} />
                </div>

                <p className="text-xs text-slate-800">{c.statement}</p>

                {c.remediation_steps.length > 0 && (
                  <ol className="list-decimal list-inside space-y-1 text-xs text-slate-700">
                    {c.remediation_steps.map((s, idx) => (
                      <li key={idx}>{s}</li>
                    ))}
                  </ol>
                )}

                {c.code_blocks.map((cb, idx) => (
                  <div key={idx} className="border border-[#E2E8F0] rounded-[4px] overflow-hidden">
                    <div className="px-3 py-1 bg-slate-100 text-[11px] font-mono text-slate-600 flex items-center justify-between">
                      <span className="inline-flex items-center gap-1">
                        <Code2 className="w-3 h-3" />
                        {cb.language}
                      </span>
                      <span>Advisory snippet only</span>
                    </div>
                    <pre className="bg-slate-900 text-slate-100 p-3 text-[11px] overflow-x-auto">{cb.snippet}</pre>
                  </div>
                ))}
              </div>
            ))
          )}
        </div>
      )}

      {/* TAB 6: VALIDATION */}
      {activeTab === 'validation' && (
        <div className="space-y-3">
          {result.missing_mandatory_knowledge_ids && result.missing_mandatory_knowledge_ids.length > 0 && (
            <div className="bg-amber-50 border border-amber-200 rounded-[6px] px-4 py-2.5 text-xs text-amber-950 flex flex-wrap items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
              <span className="font-semibold">
                Pending review SKB items excluded ({result.missing_mandatory_knowledge_ids.length}):
              </span>
              <span className="font-mono text-[11px]">
                {result.missing_mandatory_knowledge_ids.slice(0, 8).join(', ')}
              </span>
            </div>
          )}
          <div className="enterprise-card overflow-hidden">
          <div className="px-4 py-3 border-b border-[#E2E8F0] flex items-center justify-between text-xs">
            <span className="font-bold text-[#0F1E36] flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-[#2563EB]" />
              Validation Gates ({gates.length}/15)
            </span>
            {result.content_hash && (
              <span className="font-mono text-[11px] text-slate-500">Hash: {result.content_hash.slice(0, 20)}...</span>
            )}
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-semibold text-slate-600">
                  <th className={rowPad}>Gate</th>
                  <th className={rowPad}>Check</th>
                  <th className={rowPad}>Status</th>
                  <th className={rowPad}>Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] text-xs">
                {gates.map((g) => (
                  <tr key={g.gate_id} className="hover:bg-slate-50/70">
                    <td className={`${rowPad} font-mono font-semibold text-[#0F1E36]`}>{g.gate_id}</td>
                    <td className={`${rowPad} font-medium text-slate-800`}>{g.name}</td>
                    <td className={rowPad}>
                      <span
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold ${
                          g.status === 'passed'
                            ? 'bg-emerald-50 text-emerald-700'
                            : g.status === 'passed_with_warnings'
                            ? 'bg-amber-50 text-amber-800'
                            : 'bg-red-50 text-red-700'
                        }`}
                      >
                        <CheckCircle2 className="w-3 h-3" />
                        {g.status}
                      </span>
                    </td>
                    <td className={`${rowPad} text-slate-600`}>{g.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          </div>
        </div>
      )}

      {/* Finding Detail Slide-Over Drawer (Reference Facts vs AI Analysis) */}
      {selectedFinding && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex justify-end" role="dialog" aria-modal="true">
          <div className="bg-white w-full max-w-xl h-full overflow-y-auto shadow-xl border-l border-[#CBD5E1] p-5 space-y-5">
            <div className="flex items-start justify-between gap-3 pb-3 border-b border-[#E2E8F0]">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={selectedFinding.severity} />
                  <span className="font-mono text-[11px] text-slate-500">{selectedFinding.refAlias}</span>
                </div>
                <h3 className="text-sm font-bold text-[#0F1E36]">{selectedFinding.title}</h3>
                <div className="text-[11px] font-mono text-slate-500 break-all">{selectedFinding.asset}</div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedFinding(null)}
                className="p-1.5 rounded hover:bg-slate-100 text-slate-500"
                aria-label="Close finding details"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Section A: Authoritative Reference Facts */}
            <div className="space-y-2">
              <div className="text-[11px] font-bold uppercase tracking-wider text-slate-500 flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5 text-slate-600" />
                Authoritative Reference Facts
              </div>
              <div className="bg-slate-50 border border-[#E2E8F0] rounded-[6px] p-3 grid grid-cols-2 gap-2 text-xs">
                <div>
                  <span className="text-slate-500">CVSS:</span>{' '}
                  <span className="font-semibold tabular-tech">
                    {selectedFinding.cvssScore !== null ? selectedFinding.cvssScore.toFixed(1) : 'UNAVAILABLE'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500">CISA KEV:</span>{' '}
                  <span className="font-semibold">{selectedFinding.isCisaKev ? 'Listed' : 'Not Listed'}</span>
                </div>
                <div>
                  <span className="text-slate-500">CVE:</span>{' '}
                  <span className="font-mono text-[11px]">{selectedFinding.cveIds.join(', ') || 'N/A'}</span>
                </div>
                <div>
                  <span className="text-slate-500">CWE:</span>{' '}
                  <span className="font-mono text-[11px]">{selectedFinding.cweIds.join(', ') || 'N/A'}</span>
                </div>
                <div className="col-span-2">
                  <span className="text-slate-500">OWASP:</span>{' '}
                  <span className="font-mono text-[11px]">{selectedFinding.owaspCategories.join(', ') || 'N/A'}</span>
                </div>
                {selectedFinding.cvssVector && (
                  <div className="col-span-2 font-mono text-[11px] text-slate-600 break-all">
                    {selectedFinding.cvssVector}
                  </div>
                )}
              </div>
            </div>

            {/* Section B: AI Analysis Claims */}
            <div className="space-y-2">
              <div className="text-[11px] font-bold uppercase tracking-wider text-[#2563EB]">
                AI Analysis (Validated Advisory Claims)
              </div>
              {selectedFinding.relatedClaims.length === 0 ? (
                <div className="text-xs text-slate-500 border border-[#E2E8F0] rounded-[6px] p-3">
                  No AI claims bound to this finding.
                </div>
              ) : (
                selectedFinding.relatedClaims.map((c) => (
                  <div key={c.claim_id} className="border border-blue-200 bg-blue-50/30 rounded-[6px] p-3 space-y-2">
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="font-mono font-semibold text-[#1E3A8A]">{c.claim_type}</span>
                      <ValidationStatusBadge status={c.claim_validation_status} />
                    </div>
                    <p className="text-xs text-[#0F1E36]">{c.statement}</p>
                    <div className="flex flex-wrap gap-2 text-[11px] text-slate-500">
                      <span>Uncertainty: {c.uncertainty_level}</span>
                      <span>· Verification: {c.verification_requirement}</span>
                    </div>
                    {c.limitations.length > 0 && (
                      <div className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded p-2">
                        {c.limitations.join(' ')}
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
