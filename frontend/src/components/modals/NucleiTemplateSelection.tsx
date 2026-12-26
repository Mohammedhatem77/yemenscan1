import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Eye,
  Filter,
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

export const NUCLEI_CATALOG_ITEMS: NucleiTemplateItem[] = [
  {
    templateId: 'CVE-2021-41773',
    name: 'Apache HTTP Server 2.4.49 Path Traversal',
    severity: 'critical',
    protocols: ['http'],
    tags: ['apache', 'cve', 'lfi'],
    cveIds: ['CVE-2021-41773'],
    securityStatus: 'Safe',
    sequentialEligible: true,
    independentEligible: true,
    engineValidationStatus: 'Validated',
    description: 'Detects path traversal vulnerability in Apache HTTP Server 2.4.49.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-41773'],
    requirements: ['HTTP target URL'],
  },
  {
    templateId: 'sql-injection-detect',
    name: 'SQL Injection Detection',
    severity: 'high',
    protocols: ['http'],
    tags: ['sqli', 'injection'],
    cveIds: ['CVE-2023-50164'],
    securityStatus: 'Safe',
    sequentialEligible: true,
    independentEligible: true,
    engineValidationStatus: 'Validated',
    description: 'Detects error-based SQL injection signatures in query parameters.',
    references: ['https://owasp.org/www-community/attacks/SQL_Injection'],
    requirements: ['HTTP target URL'],
  },
  {
    templateId: 'ldap-injection-probe',
    name: 'LDAP Injection Detection',
    severity: 'high',
    protocols: ['http'],
    tags: ['ldap', 'injection'],
    cveIds: [],
    securityStatus: 'Safe',
    sequentialEligible: true,
    independentEligible: true,
    engineValidationStatus: 'Validated',
    description: 'Probes directory query parameters for unescaped LDAP filter injection.',
    references: ['https://owasp.org/www-community/attacks/LDAP_Injection'],
    requirements: ['HTTP target URL'],
  },
  {
    templateId: 'headless-dom-xss',
    name: 'Headless Browser DOM XSS Check',
    severity: 'high',
    protocols: ['headless'],
    tags: ['browser', 'headless', 'xss', 'injection'],
    cveIds: [],
    securityStatus: 'Review',
    sequentialEligible: false,
    independentEligible: true,
    engineValidationStatus: 'Requires Headless',
    description: 'Executes headless Chromium runtime to inspect client-side DOM XSS sinks.',
    references: ['https://owasp.org/www-community/attacks/DOM_Based_XSS'],
    requirements: ['Headless browser runtime enabled'],
  },
  {
    templateId: 'weak-tls-cipher',
    name: 'Deprecated SSL/TLS Cipher Suites',
    severity: 'medium',
    protocols: ['ssl/tls'],
    tags: ['ssl', 'tls', 'misconfig'],
    cveIds: [],
    securityStatus: 'Safe',
    sequentialEligible: true,
    independentEligible: true,
    engineValidationStatus: 'Validated',
    description: 'Checks TLS handshakes for deprecated SSLv3/TLS 1.0 and weak ciphers.',
    references: ['https://ssl-config.mozilla.org/'],
    requirements: ['HTTPS / TLS host'],
  },
  {
    templateId: 'http-security-headers',
    name: 'Missing HTTP Security Headers',
    severity: 'low',
    protocols: ['http'],
    tags: ['header', 'misconfig'],
    cveIds: [],
    securityStatus: 'Safe',
    sequentialEligible: true,
    independentEligible: true,
    engineValidationStatus: 'Validated',
    description: 'Audits presence of HSTS, CSP, X-Frame-Options, and X-Content-Type-Options.',
    references: ['https://owasp.org/www-project-secure-headers/'],
    requirements: ['HTTP target URL'],
  },
  {
    templateId: 'swagger-api-detect',
    name: 'Swagger / OpenAPI Documentation Exposure',
    severity: 'info',
    protocols: ['http'],
    tags: ['api', 'swagger', 'exposure'],
    cveIds: [],
    securityStatus: 'Safe',
    sequentialEligible: true,
    independentEligible: true,
    engineValidationStatus: 'Validated',
    description: 'Detects publicly exposed Swagger UI and OpenAPI schema endpoints.',
    references: ['https://swagger.io/'],
    requirements: ['HTTP target URL'],
  },
  {
    templateId: 'oast-blind-ssrf',
    name: 'Blind SSRF (OAST Callback)',
    severity: 'high',
    protocols: ['http'],
    tags: ['ssrf', 'injection', 'oast'],
    cveIds: [],
    securityStatus: 'Review',
    sequentialEligible: false,
    independentEligible: true,
    engineValidationStatus: 'OAST Deferred',
    description: 'Out-of-band SSRF detection requiring external Interactsh OAST server.',
    references: ['https://owasp.org/www-community/attacks/Server_Side_Request_Forgery'],
    requirements: ['OAST / Interactsh service (deferred in offline mode)'],
  },
  {
    templateId: 'nginx-merge-slashes',
    name: 'Nginx merge_slashes Normalization Check',
    severity: 'unknown',
    protocols: ['http'],
    tags: ['nginx', 'misconfig'],
    cveIds: [],
    securityStatus: 'Safe',
    sequentialEligible: true,
    independentEligible: true,
    engineValidationStatus: 'Validated',
    description: 'Checks Nginx path normalization behavior.',
    references: [],
    requirements: ['HTTP target URL'],
  },
];

const TAG_LIST = [
  'apache',
  'browser',
  'header',
  'injection',
  'ldap',
  'sqli',
  'xss',
  'lfi',
  'ssrf',
  'cve',
  'nginx',
  'api',
  'swagger',
  'exposure',
  'misconfig',
  'ssl',
  'tls',
  'headless',
  'oast',
];

interface NucleiTemplateSelectionProps {
  selectedIds: string[];
  onChangeSelected: (ids: string[]) => void;
  repositoryStatus?: 'Active' | 'Staging';
  repositoryVersion?: string;
  onStartScan?: () => void;
}

export const NucleiTemplateSelection: React.FC<NucleiTemplateSelectionProps> = ({
  selectedIds,
  onChangeSelected,
  repositoryStatus = 'Active',
  repositoryVersion = 'v10.5.1',
}) => {
  const [subTab, setSubTab] = useState<'available' | 'selected' | 'preview'>('available');
  const [idFilter, setIdFilter] = useState('');
  const [nameFilter, setNameFilter] = useState('');
  const [cveFilter, setCveFilter] = useState('');
  const [tagFilter, setTagFilter] = useState('all');
  const [protocolFilter, setProtocolFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');
  const [drawerTemplate, setDrawerTemplate] = useState<NucleiTemplateItem | null>(null);
  const [readinessChecked, setReadinessChecked] = useState(false);

  const [liveRepoVersion, setLiveRepoVersion] = useState(repositoryVersion);
  const [liveRepoStatus, setLiveRepoStatus] = useState<'Active' | 'Staging'>(repositoryStatus);
  const [liveTags, setLiveTags] = useState<string[]>([]);
  const [backendTemplates, setBackendTemplates] = useState<NucleiTemplateItem[] | null>(null);
  const [backendTotalAvailable, setBackendTotalAvailable] = useState<number | null>(null);
  const [backendTotalMatching, setBackendTotalMatching] = useState<number | null>(null);
  const [selectedCache, setSelectedCache] = useState<Record<string, NucleiTemplateItem>>({});

  useEffect(() => {
    let active = true;
    fetchNucleiCatalogFilters()
      .then((f) => {
        if (!active) return;
        if (f.upstream_version) setLiveRepoVersion(f.upstream_version);
        if (f.repository_status) {
          setLiveRepoStatus(f.repository_status.toLowerCase() === 'staging' ? 'Staging' : 'Active');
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
        // Fallback to local catalog if backend catalog is not synced yet
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    const timer = window.setTimeout(() => {
      queryNucleiTemplates({
        template_ids: idFilter.trim() ? [idFilter.trim()] : undefined,
        name_search: nameFilter.trim() ? [nameFilter.trim()] : undefined,
        cve_ids: cveFilter.trim() ? [cveFilter.trim()] : undefined,
        tags: tagFilter !== 'all' ? [tagFilter] : undefined,
        protocols: protocolFilter !== 'all' ? [protocolFilter] : undefined,
        severities: severityFilter !== 'all' ? [severityFilter] : undefined,
        page: 1,
        page_size: 100,
      })
        .then((res) => {
          if (!active) return;
          setBackendTemplates(res.items);
          setBackendTotalMatching(res.total_matching);
          if (typeof res.total_available === 'number' && res.total_available > 0) {
            setBackendTotalAvailable(res.total_available);
          }
        })
        .catch(() => {
          // Keep local catalog fallback if query endpoint is unavailable
        });
    }, 250);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [idFilter, nameFilter, cveFilter, tagFilter, protocolFilter, severityFilter]);

  const eligibleTemplates = useMemo(
    () => NUCLEI_CATALOG_ITEMS.filter((t) => t.independentEligible),
    []
  );

  const localMatchingTemplates = useMemo(() => {
    return eligibleTemplates.filter((tpl) => {
      const mId = !idFilter.trim() || tpl.templateId.toLowerCase() === idFilter.trim().toLowerCase();
      const mName = !nameFilter.trim() || tpl.name.toLowerCase().includes(nameFilter.trim().toLowerCase());
      const mCve =
        !cveFilter.trim() ||
        tpl.cveIds.some((c) => c.toLowerCase() === cveFilter.trim().toLowerCase());
      const mTag = tagFilter === 'all' || tpl.tags.includes(tagFilter);
      const mProto =
        protocolFilter === 'all' || tpl.protocols.includes(protocolFilter as 'http' | 'ssl/tls' | 'headless');
      const mSev = severityFilter === 'all' || tpl.severity === severityFilter;
      return mId && mName && mCve && mTag && mProto && mSev;
    });
  }, [eligibleTemplates, idFilter, nameFilter, cveFilter, tagFilter, protocolFilter, severityFilter]);

  const matchingTemplates = backendTemplates ?? localMatchingTemplates;
  const availableCount = backendTotalAvailable ?? eligibleTemplates.length;
  const matchingCount = backendTotalMatching ?? matchingTemplates.length;

  const selectedTemplates = useMemo(() => {
    const byId = new Map<string, NucleiTemplateItem>();
    for (const t of eligibleTemplates) byId.set(t.templateId, t);
    for (const t of matchingTemplates) byId.set(t.templateId, t);
    for (const [id, t] of Object.entries(selectedCache)) byId.set(id, t);
    return selectedIds.map((id) => byId.get(id)).filter(Boolean) as NucleiTemplateItem[];
  }, [eligibleTemplates, matchingTemplates, selectedCache, selectedIds]);

  const readinessSummary = useMemo(() => {
    const ready = selectedTemplates.filter((t) => t.engineValidationStatus === 'Validated');
    const blocked = selectedTemplates.filter((t) => t.engineValidationStatus !== 'Validated');
    return { ready, blocked };
  }, [selectedTemplates]);

  const toggleId = (id: string) => {
    setReadinessChecked(false);
    const tpl = matchingTemplates.find((t) => t.templateId === id);
    if (tpl) {
      setSelectedCache((prev) => ({ ...prev, [id]: tpl }));
    }
    if (selectedIds.includes(id)) {
      onChangeSelected(selectedIds.filter((x) => x !== id));
    } else {
      onChangeSelected([...selectedIds, id]);
    }
  };

  return (
    <div className="enterprise-card p-4 space-y-4">
      {/* Catalog Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#E2E8F0]">
        <div>
          <div className="text-sm font-bold text-[#0F1E36] flex items-center gap-2">
            <Filter className="w-4 h-4 text-[#2563EB]" />
            <span>Nuclei Template Selection</span>
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 flex items-center gap-2">
            <span className="inline-flex items-center gap-1">
              <Database className="w-3 h-3 text-[#2563EB]" />
              Repository: <strong className="tabular-tech text-[#0F1E36]">{liveRepoVersion}</strong>
            </span>
            <span
              className={`px-1.5 py-0.5 rounded-[4px] text-[10px] font-bold border ${
                liveRepoStatus === 'Active'
                  ? 'bg-green-50 text-[#16A34A] border-green-200'
                  : 'bg-amber-50 text-amber-700 border-amber-200'
              }`}
            >
              {liveRepoStatus}
            </span>
          </div>
        </div>

        {/* 3 Metric Boxes: Selected / Matching / Available */}
        <div className="flex items-center gap-2 text-xs">
          <div className="px-3 py-1.5 rounded-[4px] bg-blue-50 border border-blue-200 text-center">
            <div className="text-[10px] text-slate-500">Selected</div>
            <div className="tabular-tech font-bold text-[#2563EB]">{selectedIds.length}</div>
          </div>
          <div className="px-3 py-1.5 rounded-[4px] bg-slate-50 border border-[#E2E8F0] text-center">
            <div className="text-[10px] text-slate-500">Matching</div>
            <div className="tabular-tech font-bold text-[#0F1E36]">{matchingCount}</div>
          </div>
          <div className="px-3 py-1.5 rounded-[4px] bg-green-50 border border-green-200 text-center">
            <div className="text-[10px] text-slate-500">Available</div>
            <div className="tabular-tech font-bold text-[#16A34A]">{availableCount}</div>
          </div>
        </div>
      </div>

      {/* Staging Only Warning */}
      {liveRepoStatus === 'Staging' && (
        <div className="p-2.5 rounded-[4px] bg-amber-50 border border-amber-200 text-amber-800 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>Staging Only: This repository version is for preview only. Execution is blocked until published.</span>
        </div>
      )}

      {/* Search & Filters */}
      <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
        <input
          type="text"
          value={idFilter}
          onChange={(e) => setIdFilter(e.target.value)}
          placeholder="Template ID (exact)"
          className="tabular-tech px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
        />
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2 left-2.5" />
          <input
            type="text"
            value={nameFilter}
            onChange={(e) => setNameFilter(e.target.value)}
            placeholder="Name (partial)"
            className="w-full pl-8 pr-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
          />
        </div>
        <input
          type="text"
          value={cveFilter}
          onChange={(e) => setCveFilter(e.target.value)}
          placeholder="CVE ID (exact)"
          className="tabular-tech px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
        />
        <select
          value={tagFilter}
          onChange={(e) => setTagFilter(e.target.value)}
          className="px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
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
          onChange={(e) => setProtocolFilter(e.target.value)}
          className="px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
        >
          <option value="all">All Protocols</option>
          <option value="http">HTTP</option>
          <option value="ssl/tls">SSL/TLS</option>
          <option value="headless">Headless</option>
        </select>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value as 'all' | SeverityLevel)}
          className="px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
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
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] pb-2">
        <div className="flex items-center gap-1.5">
          {(
            [
              { id: 'available', label: `Available Templates (${matchingCount})` },
              { id: 'selected', label: `Selected Templates (${selectedIds.length})` },
              { id: 'preview', label: 'Preview & Readiness' },
            ] as const
          ).map((tb) => (
            <button
              key={tb.id}
              type="button"
              onClick={() => setSubTab(tb.id)}
              className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] ${
                subTab === tb.id
                  ? 'bg-[#0F1E36] text-white'
                  : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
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
          }}
          className="px-2.5 py-1.5 text-xs font-medium border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50 flex items-center gap-1"
        >
          <RotateCcw className="w-3 h-3" />
          <span>Clear Filters</span>
        </button>
      </div>

      {/* Tab 1: Available Templates */}
      {subTab === 'available' && (
        <div className="space-y-2">
          <div className="flex items-center justify-end gap-2 text-xs">
            <button
              type="button"
              onClick={() => {
                setSelectedCache((prev) => {
                  const next = { ...prev };
                  for (const m of matchingTemplates) {
                    next[m.templateId] = m;
                  }
                  return next;
                });
                const merged = new Set([...selectedIds, ...matchingTemplates.map((m) => m.templateId)]);
                onChangeSelected(Array.from(merged));
                setReadinessChecked(false);
              }}
              className="text-[#2563EB] font-semibold hover:underline"
            >
              Select All Matching ({matchingTemplates.length})
            </button>
          </div>
          <div className="overflow-x-auto border border-[#E2E8F0] rounded-[6px]">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                  <th className="py-2 px-3 w-10">Select</th>
                  <th className="py-2 px-3">Template ID</th>
                  <th className="py-2 px-3">Name</th>
                  <th className="py-2 px-3">Severity</th>
                  <th className="py-2 px-3">Protocols</th>
                  <th className="py-2 px-3">Tags</th>
                  <th className="py-2 px-3">CVE IDs</th>
                  <th className="py-2 px-3 text-center">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] text-xs">
                {matchingTemplates.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="py-6 text-center text-slate-500">
                      No Matches: Adjust filters to view eligible templates.
                    </td>
                  </tr>
                ) : (
                  matchingTemplates.map((tpl) => (
                    <tr key={tpl.templateId} className="hover:bg-slate-50">
                      <td className="py-2 px-3 text-center">
                        <input
                          type="checkbox"
                          checked={selectedIds.includes(tpl.templateId)}
                          onChange={() => toggleId(tpl.templateId)}
                          className="accent-[#2563EB] w-3.5 h-3.5"
                        />
                      </td>
                      <td className="py-2 px-3 tabular-tech font-semibold text-[#0F1E36]">
                        {tpl.templateId}
                      </td>
                      <td className="py-2 px-3 font-medium">{tpl.name}</td>
                      <td className="py-2 px-3">
                        <SeverityBadge severity={tpl.severity} />
                      </td>
                      <td className="py-2 px-3 tabular-tech uppercase text-[11px]">
                        {tpl.protocols.join(', ')}
                      </td>
                      <td className="py-2 px-3 tabular-tech text-[11px] text-slate-500">
                        {tpl.tags.join(', ')}
                      </td>
                      <td className="py-2 px-3 tabular-tech text-[11px] text-[#2563EB]">
                        {tpl.cveIds.length > 0 ? tpl.cveIds.join(', ') : '—'}
                      </td>
                      <td className="py-2 px-3 text-center">
                        <button
                          type="button"
                          onClick={() => setDrawerTemplate(tpl)}
                          className="p-1 border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
                          title="Template Details"
                        >
                          <Eye className="w-3.5 h-3.5 text-[#2563EB]" />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 2: Selected Templates */}
      {subTab === 'selected' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-[#0F1E36]">
              Selected Templates ({selectedTemplates.length}) — Repository {liveRepoVersion}
            </span>
            <button
              type="button"
              onClick={() => {
                onChangeSelected([]);
                setReadinessChecked(false);
              }}
              className="px-2.5 py-1 text-[#DC2626] border border-red-200 bg-red-50 rounded-[4px] font-semibold flex items-center gap-1"
            >
              <Trash2 className="w-3 h-3" />
              <span>Clear Selection</span>
            </button>
          </div>
          {selectedTemplates.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500 border border-[#E2E8F0] rounded-[6px]">
              Selection Empty: Select one or more templates from Available Templates.
            </div>
          ) : (
            <div className="divide-y divide-[#E2E8F0] border border-[#E2E8F0] rounded-[6px]">
              {selectedTemplates.map((tpl) => (
                <div key={tpl.templateId} className="p-2.5 flex items-center justify-between text-xs">
                  <div className="flex items-center gap-2.5">
                    <SeverityBadge severity={tpl.severity} />
                    <span className="tabular-tech font-semibold">{tpl.templateId}</span>
                    <span className="text-slate-600">{tpl.name}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => toggleId(tpl.templateId)}
                    className="text-xs text-[#DC2626] hover:underline"
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Tab 3: Preview & Readiness */}
      {subTab === 'preview' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <p className="text-xs text-slate-600">
              Evaluate readiness, OAST/Headless requirements, and blocked reasons before starting.
            </p>
            <button
              type="button"
              disabled={selectedTemplates.length === 0}
              onClick={() => setReadinessChecked(true)}
              className="px-3 py-1.5 text-xs font-semibold text-white bg-[#2563EB] disabled:opacity-50 rounded-[4px]"
            >
              Review Selection
            </button>
          </div>

          {readinessChecked && (
            <div className="space-y-3">
              <div className="grid grid-cols-3 gap-2 text-xs">
                <div className="p-3 rounded-[6px] border border-[#E2E8F0] bg-slate-50">
                  <div className="text-slate-500">Selected</div>
                  <div className="tabular-tech text-lg font-bold">{selectedTemplates.length}</div>
                </div>
                <div className="p-3 rounded-[6px] border border-green-200 bg-green-50/40">
                  <div className="text-slate-600">Ready</div>
                  <div className="tabular-tech text-lg font-bold text-[#16A34A]">
                    {readinessSummary.ready.length}
                  </div>
                </div>
                <div className="p-3 rounded-[6px] border border-amber-200 bg-amber-50/40">
                  <div className="text-slate-600">Blocked / Conditional</div>
                  <div className="tabular-tech text-lg font-bold text-amber-700">
                    {readinessSummary.blocked.length}
                  </div>
                </div>
              </div>

              {readinessSummary.blocked.length > 0 && (
                <div className="p-3 rounded-[6px] border border-amber-200 bg-amber-50/50 space-y-1.5 text-xs">
                  <div className="font-bold text-amber-800 flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4" />
                    <span>Readiness Blocked / Conditional Templates (not silently dropped):</span>
                  </div>
                  {readinessSummary.blocked.map((b) => (
                    <div key={b.templateId} className="flex items-center justify-between text-amber-900">
                      <span className="tabular-tech font-semibold">{b.templateId}</span>
                      <span>Reason: {b.engineValidationStatus}</span>
                    </div>
                  ))}
                </div>
              )}

              {readinessSummary.ready.length > 0 && (
                <div className="p-3 rounded-[6px] border border-green-200 bg-green-50/40 text-xs flex items-center gap-2 text-[#16A34A] font-medium">
                  <CheckCircle2 className="w-4 h-4" />
                  <span>{readinessSummary.ready.length} template(s) passed policy &amp; readiness validation.</span>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Template Details Drawer (Read-Only) */}
      {drawerTemplate && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 flex justify-end">
          <div className="w-full max-w-md bg-white h-full border-l border-[#E2E8F0] p-5 flex flex-col justify-between overflow-y-auto">
            <div className="space-y-4 text-xs">
              <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-3">
                <span className="tabular-tech text-sm font-bold text-[#0F1E36]">
                  {drawerTemplate.templateId}
                </span>
                <button type="button" onClick={() => setDrawerTemplate(null)}>
                  <X className="w-4 h-4 text-slate-500" />
                </button>
              </div>
              <div>
                <div className="font-bold text-sm text-[#0F1E36]">{drawerTemplate.name}</div>
                <p className="text-slate-600 mt-1">{drawerTemplate.description}</p>
              </div>
              <div className="flex items-center gap-2">
                <SeverityBadge severity={drawerTemplate.severity} />
                <span className="px-2 py-0.5 border border-[#E2E8F0] rounded-[4px] bg-slate-50 font-semibold">
                  {drawerTemplate.securityStatus}
                </span>
                <span className="px-2 py-0.5 border border-[#E2E8F0] rounded-[4px] bg-slate-50">
                  {drawerTemplate.engineValidationStatus}
                </span>
              </div>
              <div>
                <div className="font-bold text-[#0F1E36] mb-1">Requirements</div>
                <ul className="list-disc pl-4 space-y-1 text-slate-600">
                  {drawerTemplate.requirements.map((r) => (
                    <li key={r}>{r}</li>
                  ))}
                </ul>
              </div>
              {drawerTemplate.references.length > 0 && (
                <div>
                  <div className="font-bold text-[#0F1E36] mb-1">References</div>
                  <ul className="space-y-1 text-[#2563EB] break-all">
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
              className="w-full py-2 text-xs font-semibold bg-[#0F1E36] text-white rounded-[4px]"
            >
              Close
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
