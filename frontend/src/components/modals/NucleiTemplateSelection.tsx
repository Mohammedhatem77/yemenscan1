import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  BarChart3,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Database,
  Eye,
  Filter,
  Info,
  Loader2,
  Plus,
  RotateCcw,
  Search,
  ShieldAlert,
  Sparkles,
  Tag,
  Trash2,
  X,
} from 'lucide-react';
import { NucleiPreviewResponseDto, NucleiTemplateItem, SeverityLevel } from '../../types/yemscan';
import { SeverityBadge } from '../common/Badges';
import {
  fetchMatchingNucleiTemplateIds,
  fetchNucleiCatalogFilters,
  fetchNucleiSelectionStats,
  NucleiSelectionStatsDto,
  previewNucleiSelection,
  queryNucleiTemplates,
  searchNucleiCatalogTags,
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
    protocols: ['ssl'],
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

const FALLBACK_TAGS = [
  'cve',
  'vkev',
  'misconfig',
  'exposure',
  'wordpress',
  'panel',
  'xss',
  'sqli',
  'tech',
  'apache',
  'nginx',
  'php',
  'api',
  'swagger',
  'ssl',
  'tls',
  'lfi',
  'ssrf',
];

interface NucleiReadinessState {
  checked: boolean;
  readyCount: number;
  evaluatedTarget: string;
}

const InfoTip: React.FC<{ title: string; text: string; align?: 'left' | 'right' }> = ({
  title,
  text,
  align = 'left',
}) => (
  <span className="relative inline-flex items-center group align-middle">
    <button
      type="button"
      tabIndex={0}
      aria-label={title}
      onClick={(e) => {
        e.preventDefault();
        e.stopPropagation();
      }}
      className="w-4 h-4 rounded-full border border-[#3B82F6] text-[#3B82F6] hover:bg-[#2563EB] hover:text-white text-[10px] font-extrabold leading-none inline-flex items-center justify-center transition-colors cursor-help"
    >
      !
    </button>
    <span
      role="tooltip"
      className={`pointer-events-none opacity-0 invisible group-hover:opacity-100 group-hover:visible group-focus-within:opacity-100 group-focus-within:visible transition-opacity duration-150 absolute bottom-full mb-2 z-50 w-64 p-2.5 rounded-[6px] bg-[#0F1E36] text-slate-100 border border-[#3B82F6]/60 shadow-xl text-[11px] font-normal leading-relaxed text-left ${
        align === 'right' ? 'right-0' : 'left-0'
      }`}
    >
      <strong className="block text-sky-300 font-bold mb-0.5">{title}</strong>
      <span>{text}</span>
    </span>
  </span>
);

interface NucleiTemplateSelectionProps {
  selectedIds: string[];
  onChangeSelected: (ids: string[]) => void;
  targetInput?: string;
  repositoryStatus?: 'Active' | 'Staging';
  repositoryVersion?: string;
  onVersionResolved?: (versionId: string, upstreamVersion: string) => void;
  onReadinessChange?: (state: NucleiReadinessState) => void;
  onStartScan?: () => void;
}

export const NucleiTemplateSelection: React.FC<NucleiTemplateSelectionProps> = ({
  selectedIds,
  onChangeSelected,
  targetInput = '',
  repositoryStatus = 'Active',
  repositoryVersion = 'v10.5.1',
  onVersionResolved,
  onReadinessChange,
}) => {
  const [step, setStep] = useState<'available' | 'selected' | 'preview'>('available');
  const [idFilter, setIdFilter] = useState('');
  const [nameFilter, setNameFilter] = useState('');
  const [cveFilter, setCveFilter] = useState('');
  const [tagFilter, setTagFilter] = useState('all');
  const [protocolFilter, setProtocolFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');
  const [sortBy, setSortBy] = useState<'severity' | 'template_id' | 'name'>('severity');
  const [pageSize, setPageSize] = useState<25 | 50 | 100>(25);

  // Four independent requirement exclusion filters + "Ready Now Only" shortcut
  const [excludeHeadless, setExcludeHeadless] = useState(false);
  const [excludeOast, setExcludeOast] = useState(false);
  const [excludeAuth, setExcludeAuth] = useState(false);
  const [excludeVars, setExcludeVars] = useState(false);
  const allReadyExcluded = excludeHeadless && excludeOast && excludeAuth && excludeVars;

  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [queryLoading, setQueryLoading] = useState(false);
  const [selectAllLoading, setSelectAllLoading] = useState(false);
  const [selectionNotice, setSelectionNotice] = useState<string | null>(null);
  const [drawerTemplate, setDrawerTemplate] = useState<NucleiTemplateItem | null>(null);

  // Match Stats panel
  const [showStats, setShowStats] = useState(false);
  const [statsLoading, setStatsLoading] = useState(false);
  const [statsData, setStatsData] = useState<NucleiSelectionStatsDto | null>(null);

  // Step 3 Preview & Readiness state
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewData, setPreviewData] = useState<NucleiPreviewResponseDto | null>(null);
  const [previewPage, setPreviewPage] = useState(1);
  const [readinessChecked, setReadinessChecked] = useState(false);

  // Catalog metadata
  const [liveVersionId, setLiveVersionId] = useState<string | undefined>(undefined);
  const [liveRepoVersion, setLiveRepoVersion] = useState(repositoryVersion);
  const [liveRepoStatus, setLiveRepoStatus] = useState<'Active' | 'Staging'>(repositoryStatus);
  const [liveTags, setLiveTags] = useState<string[]>([]);
  const [totalTagsCount, setTotalTagsCount] = useState<number>(0);
  const [liveProtocols, setLiveProtocols] = useState<string[]>([
    'http',
    'dns',
    'ssl',
    'network',
    'headless',
    'javascript',
  ]);

  // Unified Tag Picker modal
  const [tagsModalOpen, setTagsModalOpen] = useState(false);
  const [tagsModalSearch, setTagsModalSearch] = useState('');
  const [tagsModalPage, setTagsModalPage] = useState(1);
  const [tagsModalTotalPages, setTagsModalTotalPages] = useState(1);
  const [tagsModalTotal, setTagsModalTotal] = useState(0);
  const [tagsModalItems, setTagsModalItems] = useState<string[]>([]);
  const [tagsModalLoading, setTagsModalLoading] = useState(false);

  const [backendTemplates, setBackendTemplates] = useState<NucleiTemplateItem[] | null>(null);
  const [backendTotalAvailable, setBackendTotalAvailable] = useState<number | null>(null);
  const [backendTotalMatching, setBackendTotalMatching] = useState<number | null>(null);
  const [selectedCache, setSelectedCache] = useState<Record<string, NucleiTemplateItem>>({});

  // Selected Templates Step 2 client-side search & pagination for large selections
  const [selectedSearch, setSelectedSearch] = useState('');
  const [selectedPage, setSelectedPage] = useState(1);
  const masterCheckboxRef = useRef<HTMLInputElement | null>(null);

  const invalidateReadiness = () => {
    setReadinessChecked(false);
    setPreviewData(null);
    setPreviewError(null);
    setPreviewPage(1);
    onReadinessChange?.({ checked: false, readyCount: 0, evaluatedTarget: '' });
  };

  // Invalidate readiness whenever target changes
  useEffect(() => {
    invalidateReadiness();
  }, [targetInput]);

  // Load initial catalog metadata
  useEffect(() => {
    let active = true;
    fetchNucleiCatalogFilters()
      .then((f) => {
        if (!active) return;
        if (f.version_id) setLiveVersionId(f.version_id);
        if (f.upstream_version) setLiveRepoVersion(f.upstream_version);
        if (f.version_id && onVersionResolved) {
          onVersionResolved(f.version_id, f.upstream_version || repositoryVersion);
        }
        if (f.repository_status) {
          setLiveRepoStatus(f.repository_status.toLowerCase() === 'staging' ? 'Staging' : 'Active');
        }
        if (Array.isArray(f.top_tags) && f.top_tags.length > 0) {
          const parsed = f.top_tags
            .map((t) => (typeof t === 'string' ? t : t.tag))
            .filter(Boolean);
          if (parsed.length > 0) setLiveTags(parsed);
        }
        if (typeof f.total_tags_count === 'number' && f.total_tags_count > 0) {
          setTotalTagsCount(f.total_tags_count);
        }
        if (Array.isArray(f.protocols) && f.protocols.length > 0) {
          const cleanProtos = f.protocols.map((p) => String(p).toLowerCase()).filter(Boolean);
          if (cleanProtos.length > 0) setLiveProtocols(cleanProtos);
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

  // Reset to page 1 when filters, sort, or page size change
  useEffect(() => {
    setPage(1);
  }, [
    idFilter,
    nameFilter,
    cveFilter,
    tagFilter,
    protocolFilter,
    severityFilter,
    sortBy,
    pageSize,
    excludeHeadless,
    excludeOast,
    excludeAuth,
    excludeVars,
  ]);

  // Unified tag picker search
  useEffect(() => {
    if (!tagsModalOpen) return;
    let active = true;
    const timer = window.setTimeout(() => {
      setTagsModalLoading(true);
      searchNucleiCatalogTags({
        version_id: liveVersionId,
        search: tagsModalSearch.trim() || undefined,
        page: tagsModalPage,
        page_size: 100,
      })
        .then((res) => {
          if (!active) return;
          const parsed = res.tags
            .map((t) => (typeof t === 'string' ? t : t.tag))
            .filter(Boolean);
          setTagsModalItems(parsed);
          setTagsModalTotal(res.total_tags);
          setTagsModalTotalPages(Math.max(1, res.total_pages || 1));
        })
        .catch(() => {
          if (!active) return;
          const q = tagsModalSearch.trim().toLowerCase();
          const fallback = (liveTags.length > 0 ? liveTags : FALLBACK_TAGS).filter(
            (tg) => !q || tg.toLowerCase().includes(q)
          );
          setTagsModalItems(fallback);
          setTagsModalTotal(fallback.length);
          setTagsModalTotalPages(1);
        })
        .finally(() => {
          if (active) setTagsModalLoading(false);
        });
    }, 180);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [tagsModalOpen, tagsModalSearch, tagsModalPage, liveVersionId, liveTags]);

  // Query catalog templates
  useEffect(() => {
    let active = true;
    const timer = window.setTimeout(() => {
      setQueryLoading(true);
      queryNucleiTemplates({
        version_id: liveVersionId,
        template_ids: idFilter.trim() ? [idFilter.trim()] : undefined,
        name_search: nameFilter.trim() ? [nameFilter.trim()] : undefined,
        cve_ids: cveFilter.trim() ? [cveFilter.trim()] : undefined,
        tags: tagFilter !== 'all' ? [tagFilter] : undefined,
        protocols: protocolFilter !== 'all' ? [protocolFilter] : undefined,
        severities: severityFilter !== 'all' ? [severityFilter] : undefined,
        sort_by: sortBy,
        exclude_requires_headless: excludeHeadless,
        exclude_requires_interactsh: excludeOast,
        exclude_requires_authentication: excludeAuth,
        exclude_requires_variables: excludeVars,
        page,
        page_size: pageSize,
      })
        .then((res) => {
          if (!active) return;
          if (res.version_id && !liveVersionId) {
            setLiveVersionId(res.version_id);
          }
          if (res.items.length > 0 || (res.total_available ?? 0) > 0 || res.total_matching >= 0) {
            setBackendTemplates(res.items);
            setBackendTotalMatching(res.total_matching);
            setTotalPages(Math.max(1, res.total_pages || 1));
            const hasActiveFilters = Boolean(
              idFilter.trim() ||
                nameFilter.trim() ||
                cveFilter.trim() ||
                tagFilter !== 'all' ||
                protocolFilter !== 'all' ||
                severityFilter !== 'all' ||
                excludeHeadless ||
                excludeOast ||
                excludeAuth ||
                excludeVars
            );
            if (typeof res.total_available === 'number' && res.total_available > 0) {
              setBackendTotalAvailable(res.total_available);
            } else if (!hasActiveFilters && res.total_matching > 0) {
              setBackendTotalAvailable((prev) => prev ?? res.total_matching);
            }
          }
        })
        .catch(() => {
          // Keep local catalog fallback if query endpoint is unavailable
        })
        .finally(() => {
          if (active) setQueryLoading(false);
        });
    }, 200);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [
    liveVersionId,
    idFilter,
    nameFilter,
    cveFilter,
    tagFilter,
    protocolFilter,
    severityFilter,
    sortBy,
    pageSize,
    excludeHeadless,
    excludeOast,
    excludeAuth,
    excludeVars,
    page,
  ]);

  // Refresh Match Stats automatically while stats drawer is open
  useEffect(() => {
    if (!showStats) return;
    let active = true;
    const timer = window.setTimeout(() => {
      setStatsLoading(true);
      fetchNucleiSelectionStats({
        version_id: liveVersionId,
        template_ids: idFilter.trim() ? [idFilter.trim()] : undefined,
        name_search: nameFilter.trim() ? [nameFilter.trim()] : undefined,
        cve_ids: cveFilter.trim() ? [cveFilter.trim()] : undefined,
        tags: tagFilter !== 'all' ? [tagFilter] : undefined,
        protocols: protocolFilter !== 'all' ? [protocolFilter] : undefined,
        severities: severityFilter !== 'all' ? [severityFilter] : undefined,
        exclude_requires_headless: excludeHeadless,
        exclude_requires_interactsh: excludeOast,
        exclude_requires_authentication: excludeAuth,
        exclude_requires_variables: excludeVars,
      })
        .then((res) => {
          if (active) setStatsData(res);
        })
        .catch(() => {
          if (active) setStatsData(null);
        })
        .finally(() => {
          if (active) setStatsLoading(false);
        });
    }, 200);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [
    showStats,
    liveVersionId,
    idFilter,
    nameFilter,
    cveFilter,
    tagFilter,
    protocolFilter,
    severityFilter,
    excludeHeadless,
    excludeOast,
    excludeAuth,
    excludeVars,
  ]);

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
        protocolFilter === 'all' ||
        tpl.protocols.some(
          (p) =>
            p.toLowerCase() === protocolFilter.toLowerCase() ||
            (protocolFilter === 'ssl' && p.toLowerCase() === 'ssl/tls')
        );
      const mSev = severityFilter === 'all' || tpl.severity === severityFilter;
      const mHeadless = !excludeHeadless || !tpl.requiresHeadless && tpl.engineValidationStatus !== 'Requires Headless';
      const mOast = !excludeOast || !tpl.requiresInteractsh && tpl.engineValidationStatus !== 'OAST Deferred';
      const mAuth = !excludeAuth || !tpl.requiresAuthentication && tpl.engineValidationStatus !== 'Auth Required';
      const mVars = !excludeVars || !tpl.requiresVariables;
      return mId && mName && mCve && mTag && mProto && mSev && mHeadless && mOast && mAuth && mVars;
    });
  }, [
    eligibleTemplates,
    idFilter,
    nameFilter,
    cveFilter,
    tagFilter,
    protocolFilter,
    severityFilter,
    excludeHeadless,
    excludeOast,
    excludeAuth,
    excludeVars,
  ]);

  const matchingTemplates = backendTemplates ?? localMatchingTemplates;
  const availableCount = backendTotalAvailable ?? eligibleTemplates.length;
  const matchingCount = backendTotalMatching ?? matchingTemplates.length;

  const selectedIdSet = useMemo(() => new Set(selectedIds), [selectedIds]);

  // Page selection calculations for master checkbox & Select Current Page button
  const pageSelectedCount = useMemo(
    () => matchingTemplates.filter((t) => selectedIdSet.has(t.templateId)).length,
    [matchingTemplates, selectedIdSet]
  );
  const allPageSelected = matchingTemplates.length > 0 && pageSelectedCount === matchingTemplates.length;
  const somePageSelected = pageSelectedCount > 0 && pageSelectedCount < matchingTemplates.length;

  useEffect(() => {
    if (masterCheckboxRef.current) {
      masterCheckboxRef.current.indeterminate = somePageSelected;
    }
  }, [somePageSelected]);

  const selectedTemplates = useMemo(() => {
    const byId = new Map<string, NucleiTemplateItem>();
    for (const t of eligibleTemplates) byId.set(t.templateId, t);
    for (const t of matchingTemplates) byId.set(t.templateId, t);
    for (const [id, t] of Object.entries(selectedCache)) byId.set(id, t);
    return selectedIds.map((id) => {
      const existing = byId.get(id);
      if (existing) return existing;
      return {
        templateId: id,
        name: id,
        severity: 'unknown' as SeverityLevel,
        protocols: ['http' as const],
        tags: [],
        cveIds: [],
        securityStatus: 'Safe' as const,
        sequentialEligible: true,
        independentEligible: true,
        engineValidationStatus: 'Validated' as const,
        description: '',
        references: [],
        requirements: [],
      };
    });
  }, [eligibleTemplates, matchingTemplates, selectedCache, selectedIds]);

  const filteredSelectedTemplates = useMemo(() => {
    const q = selectedSearch.trim().toLowerCase();
    if (!q) return selectedTemplates;
    return selectedTemplates.filter(
      (t) =>
        t.templateId.toLowerCase().includes(q) ||
        t.name.toLowerCase().includes(q) ||
        t.cveIds.some((c) => c.toLowerCase().includes(q))
    );
  }, [selectedTemplates, selectedSearch]);

  const selectedPageSize = 50;
  const selectedTotalPages = Math.max(1, Math.ceil(filteredSelectedTemplates.length / selectedPageSize));
  const safeSelectedPage = Math.min(selectedPage, selectedTotalPages);
  const visibleSelectedTemplates = filteredSelectedTemplates.slice(
    (safeSelectedPage - 1) * selectedPageSize,
    safeSelectedPage * selectedPageSize
  );

  const toggleId = (id: string) => {
    invalidateReadiness();
    const tpl = matchingTemplates.find((t) => t.templateId === id);
    if (tpl) {
      setSelectedCache((prev) => ({ ...prev, [id]: tpl }));
    }
    if (selectedIdSet.has(id)) {
      onChangeSelected(selectedIds.filter((x) => x !== id));
    } else {
      onChangeSelected([...selectedIds, id]);
    }
  };

  const handleToggleCurrentPage = () => {
    if (matchingTemplates.length === 0) return;
    invalidateReadiness();
    setSelectionNotice(null);
    const pageIds = matchingTemplates.map((t) => t.templateId);
    if (allPageSelected) {
      const removeSet = new Set(pageIds);
      onChangeSelected(selectedIds.filter((id) => !removeSet.has(id)));
      setSelectionNotice(`Removed ${pageIds.length} template(s) from current page.`);
    } else {
      const nextCache: Record<string, NucleiTemplateItem> = { ...selectedCache };
      for (const m of matchingTemplates) nextCache[m.templateId] = m;
      setSelectedCache(nextCache);
      const merged = Array.from(new Set([...selectedIds, ...pageIds])).slice(0, 2000);
      const added = merged.length - selectedIds.length;
      onChangeSelected(merged);
      setSelectionNotice(
        added > 0
          ? `Added ${added} template(s) from page ${page}. Total selected: ${merged.length}.`
          : `All ${pageIds.length} template(s) on page ${page} are already in your selection.`
      );
    }
  };

  const handleAddAllMatching = async () => {
    setSelectionNotice(null);
    invalidateReadiness();
    if (backendTemplates === null || matchingCount <= matchingTemplates.length) {
      const nextCache: Record<string, NucleiTemplateItem> = { ...selectedCache };
      for (const m of matchingTemplates) nextCache[m.templateId] = m;
      setSelectedCache(nextCache);
      const merged = Array.from(new Set([...selectedIds, ...matchingTemplates.map((m) => m.templateId)])).slice(
        0,
        2000
      );
      const added = merged.length - selectedIds.length;
      onChangeSelected(merged);
      setSelectionNotice(`Added ${added} new template(s). Total selected: ${merged.length}.`);
      return;
    }
    setSelectAllLoading(true);
    try {
      const res = await fetchMatchingNucleiTemplateIds({
        version_id: liveVersionId,
        template_ids: idFilter.trim() ? [idFilter.trim()] : undefined,
        name_search: nameFilter.trim() ? [nameFilter.trim()] : undefined,
        cve_ids: cveFilter.trim() ? [cveFilter.trim()] : undefined,
        tags: tagFilter !== 'all' ? [tagFilter] : undefined,
        protocols: protocolFilter !== 'all' ? [protocolFilter] : undefined,
        severities: severityFilter !== 'all' ? [severityFilter] : undefined,
        exclude_requires_headless: excludeHeadless,
        exclude_requires_interactsh: excludeOast,
        exclude_requires_authentication: excludeAuth,
        exclude_requires_variables: excludeVars,
      });
      const cap = res.max_selection_size || 2000;
      const merged = Array.from(new Set([...selectedIds, ...res.template_ids])).slice(0, cap);
      const added = merged.length - selectedIds.length;
      onChangeSelected(merged);
      if (res.exceeds_selection_limit || selectedIds.length + res.template_ids.length > cap) {
        setSelectionNotice(
          `Added ${added} template(s) — capped at ${cap} templates (server policy maximum). Total selected: ${merged.length}.`
        );
      } else {
        setSelectionNotice(
          `Added ${added} new template(s) from ${res.template_ids.length} matching. Total selected: ${merged.length}.`
        );
      }
    } catch (err) {
      setSelectionNotice(err instanceof Error ? err.message : 'Could not fetch matching template IDs.');
    } finally {
      setSelectAllLoading(false);
    }
  };

  const handleToggleReadyNowShortcut = () => {
    const next = !allReadyExcluded;
    setExcludeHeadless(next);
    setExcludeOast(next);
    setExcludeAuth(next);
    setExcludeVars(next);
  };

  const handleRunRealPreview = async (targetPage = 1) => {
    if (selectedIds.length === 0) return;
    const trimmedTarget = targetInput.trim();
    setPreviewLoading(true);
    setPreviewError(null);
    if (targetPage === 1) {
      setReadinessChecked(false);
    }
    try {
      const res = await previewNucleiSelection({
        version_id: liveVersionId,
        template_ids: selectedIds,
        target: trimmedTarget || undefined,
        page: targetPage,
        page_size: 50,
      });
      setPreviewData(res);
      setPreviewPage(targetPage);
      setReadinessChecked(true);
      const readyCnt = res.target_evaluation
        ? res.target_evaluation.summary.ready_count
        : 0;
      onReadinessChange?.({
        checked: Boolean(trimmedTarget && res.target_evaluation),
        readyCount: readyCnt,
        evaluatedTarget: trimmedTarget,
      });
    } catch (err) {
      setPreviewData(null);
      setPreviewError(err instanceof Error ? err.message : 'Failed to evaluate target readiness.');
      onReadinessChange?.({ checked: false, readyCount: 0, evaluatedTarget: '' });
    } finally {
      setPreviewLoading(false);
    }
  };

  const goToStep = (nextStep: 'available' | 'selected' | 'preview') => {
    if (nextStep !== 'available' && selectedIds.length === 0) return;
    setStep(nextStep);
    if (nextStep === 'preview' && !readinessChecked && !previewLoading && selectedIds.length > 0) {
      void handleRunRealPreview(1);
    }
  };

  const formatProtocolLabel = (p: string): string => {
    const low = p.toLowerCase();
    if (low === 'ssl' || low === 'ssl/tls') return 'SSL / TLS';
    if (low === 'http') return 'HTTP';
    if (low === 'dns') return 'DNS';
    if (low === 'network') return 'Network';
    if (low === 'headless') return 'Headless';
    if (low === 'javascript') return 'JavaScript';
    return p.toUpperCase();
  };

  const topQuickTags = useMemo(
    () => (liveTags.length > 0 ? liveTags.slice(0, 18) : FALLBACK_TAGS),
    [liveTags]
  );

  const previewVerifiedReadyCount = previewData?.target_evaluation?.summary.ready_count ?? 0;

  return (
    <div className="enterprise-card p-4 space-y-4">
      {/* Catalog Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#E2E8F0]">
        <div>
          <div className="text-sm font-bold text-[#0F1E36] flex items-center gap-2">
            <Filter className="w-4 h-4 text-[#2563EB]" />
            <span>Nuclei Template Selection — Guided 3-Step Workflow</span>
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

      {/* Guided 3-Step Stepper Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
        {(
          [
            {
              id: 'available' as const,
              num: 1,
              title: 'Select Templates',
              sub: `${matchingCount.toLocaleString()} matching catalog`,
              done: selectedIds.length > 0 && step !== 'available',
              disabled: false,
            },
            {
              id: 'selected' as const,
              num: 2,
              title: `Review Selected (${selectedIds.length})`,
              sub: selectedIds.length > 0 ? 'Verify or trim your list' : 'Select templates in Step 1 first',
              done: selectedIds.length > 0 && step === 'preview',
              disabled: selectedIds.length === 0,
            },
            {
              id: 'preview' as const,
              num: 3,
              title: 'Preview & Readiness',
              sub:
                readinessChecked && previewVerifiedReadyCount > 0
                  ? `${previewVerifiedReadyCount} ready for target`
                  : 'Required before starting scan',
              done: readinessChecked && previewVerifiedReadyCount > 0,
              disabled: selectedIds.length === 0,
            },
          ] as const
        ).map((st) => {
          const isCurrent = step === st.id;
          return (
            <button
              key={st.id}
              type="button"
              disabled={st.disabled}
              onClick={() => goToStep(st.id)}
              className={`p-2.5 rounded-[6px] border text-left transition-colors flex items-center gap-2.5 disabled:opacity-45 disabled:cursor-not-allowed ${
                isCurrent
                  ? 'bg-[#0F1E36] text-white border-[#2563EB]'
                  : st.done
                  ? 'bg-green-50/60 border-green-200 text-[#0F1E36] hover:bg-green-50'
                  : 'bg-white border-[#E2E8F0] text-[#0F1E36] hover:bg-slate-50'
              }`}
            >
              <span
                className={`w-6 h-6 rounded-full text-xs font-bold flex items-center justify-center shrink-0 ${
                  isCurrent
                    ? 'bg-[#2563EB] text-white'
                    : st.done
                    ? 'bg-[#16A34A] text-white'
                    : 'bg-slate-200 text-slate-700'
                }`}
              >
                {st.done ? '✓' : st.num}
              </span>
              <div className="min-w-0">
                <div className="text-xs font-bold truncate">{st.title}</div>
                <div className={`text-[10px] truncate ${isCurrent ? 'text-slate-300' : 'text-slate-500'}`}>
                  {st.sub}
                </div>
              </div>
            </button>
          );
        })}
      </div>

      {/* STEP 1: SELECT TEMPLATES */}
      {step === 'available' && (
        <div className="space-y-3">
          {/* Structured 5-Row Filter Panel */}
          <div className="p-3.5 rounded-[6px] bg-slate-50 border border-[#E2E8F0] space-y-3.5 text-xs">
            {/* Row 1: Manual Search (3 Direct Lookup Inputs Side-by-Side) */}
            <div className="space-y-2 pb-3 border-b border-[#E2E8F0]">
              <div className="flex items-center gap-1.5 text-xs font-bold text-[#0F1E36]">
                <span>Manual Search (Direct Template Lookup)</span>
                <InfoTip
                  title="Manual Search"
                  text="Use these three fields when you already know an exact Template ID, part of a template name, or a specific CVE ID. Leave them empty to browse using the filter dropdowns below."
                />
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="space-y-1">
                  <label className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700">
                    <span>Template ID (Exact)</span>
                    <InfoTip
                      title="Template ID (Exact)"
                      text="Matches a template by its exact official Nuclei ID (e.g., http-missing-security-headers, waf-detect, or CVE-2021-41773)."
                    />
                  </label>
                  <input
                    type="text"
                    value={idFilter}
                    onChange={(e) => setIdFilter(e.target.value)}
                    placeholder="e.g., http-missing-security-headers"
                    className="tabular-tech w-full px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
                  />
                </div>
                <div className="space-y-1">
                  <label className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700">
                    <span>Template Name (Partial)</span>
                    <InfoTip
                      title="Template Name (Partial)"
                      text="Searches by keyword anywhere inside the template's human-readable title (e.g., wordpress, sql injection, swagger, or headers)."
                    />
                  </label>
                  <div className="relative">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2 left-2.5" />
                    <input
                      type="text"
                      value={nameFilter}
                      onChange={(e) => setNameFilter(e.target.value)}
                      placeholder="e.g., wordpress, sql injection..."
                      className="w-full pl-8 pr-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
                    />
                  </div>
                </div>
                <div className="space-y-1">
                  <label className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700">
                    <span>CVE ID (Exact)</span>
                    <InfoTip
                      title="CVE ID (Exact)"
                      text="Finds templates mapped to an exact CVE identifier (e.g., CVE-2021-44228 or CVE-2021-41773). Matching findings receive NVD CVSS, FIRST EPSS, and CISA KEV enrichment."
                      align="right"
                    />
                  </label>
                  <input
                    type="text"
                    value={cveFilter}
                    onChange={(e) => setCveFilter(e.target.value)}
                    placeholder="e.g., CVE-2021-41773"
                    className="tabular-tech w-full px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
                  />
                </div>
              </div>
            </div>

            {/* Row 2: Catalog Tags & Protocol (2 Fields Side-by-Side) */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pb-3 border-b border-[#E2E8F0]">
              <div className="space-y-1">
                <label className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700">
                  <span>Catalog Tags</span>
                  <InfoTip
                    title="Catalog Tags (All 8,438 Tags)"
                    text="Click to open the unified tag picker with quick popular tags (vkev, cve, misconfig, exposure, wordpress...) and full search across every tag in the Nuclei catalog."
                  />
                </label>
                <div className="flex items-stretch">
                  <button
                    type="button"
                    onClick={() => {
                      setTagsModalSearch('');
                      setTagsModalPage(1);
                      setTagsModalOpen(true);
                    }}
                    className={`flex-1 px-2.5 py-1.5 text-xs border rounded-[4px] bg-white hover:border-[#2563EB] flex items-center justify-between gap-1.5 text-left transition-colors ${
                      tagFilter !== 'all'
                        ? 'border-[#2563EB] text-[#2563EB] font-semibold'
                        : 'border-[#E2E8F0] text-slate-700'
                    }`}
                  >
                    <span className="inline-flex items-center gap-1.5 truncate">
                      <Tag className="w-3 h-3 text-[#2563EB] shrink-0" />
                      <span className="truncate">
                        {tagFilter !== 'all'
                          ? `Tag: ${tagFilter}`
                          : `Tags: All${totalTagsCount > 0 ? ` (${totalTagsCount.toLocaleString()})` : ''}`}
                      </span>
                    </span>
                    <ChevronDown className="w-3.5 h-3.5 text-[#3B82F6] shrink-0" />
                  </button>
                  {tagFilter !== 'all' && (
                    <button
                      type="button"
                      onClick={() => setTagFilter('all')}
                      className="ml-1.5 px-2.5 border border-[#E2E8F0] rounded-[4px] bg-white hover:bg-red-50 hover:text-[#DC2626] text-slate-500 text-xs font-bold"
                      title="Clear tag filter"
                    >
                      ×
                    </button>
                  )}
                </div>
              </div>

              <div className="space-y-1">
                <label className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700">
                  <span>Protocol</span>
                  <InfoTip
                    title="Template Protocol"
                    text="Filter templates by execution protocol: HTTP for web apps/URLs, SSL/TLS for certificates and ciphers, DNS for DNS records, Network for TCP/UDP services, Headless for browser checks, or JavaScript."
                    align="right"
                  />
                </label>
                <select
                  value={protocolFilter}
                  onChange={(e) => setProtocolFilter(e.target.value)}
                  className="w-full px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
                >
                  <option value="all">All Protocols ({liveProtocols.length})</option>
                  {liveProtocols.map((proto) => (
                    <option key={proto} value={proto}>
                      {formatProtocolLabel(proto)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {/* Row 3: Severity, Sort Order & Rows Per Page (3 Fields Side-by-Side) */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pb-3 border-b border-[#E2E8F0]">
              <div className="space-y-1">
                <label className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700">
                  <span>Severity</span>
                  <InfoTip
                    title="Severity Filter"
                    text="Filter templates by their official severity classification (Critical, High, Medium, Low, Info, or Unknown) to focus on specific risk tiers."
                  />
                </label>
                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value as 'all' | SeverityLevel)}
                  className="w-full px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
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

              <div className="space-y-1">
                <label className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700">
                  <span>Sort Order</span>
                  <InfoTip
                    title="Catalog Sort Order"
                    text="Controls how matching templates are ordered in the table below: highest severity first (Severity), alphabetically by Template ID, or alphabetically by Name."
                  />
                </label>
                <select
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value as 'severity' | 'template_id' | 'name')}
                  className="w-full px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
                >
                  <option value="severity">Sort: Severity</option>
                  <option value="template_id">Sort: Template ID</option>
                  <option value="name">Sort: Name</option>
                </select>
              </div>

              <div className="space-y-1">
                <label className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700">
                  <span>Rows Per Page</span>
                  <InfoTip
                    title="Table Rows Per Page"
                    text="Controls how many template rows appear on each page of the table below (25, 50, or 100). This is a display setting only and does not affect scan Concurrency."
                    align="right"
                  />
                </label>
                <select
                  value={pageSize}
                  onChange={(e) => setPageSize(Number(e.target.value) as 25 | 50 | 100)}
                  className="w-full px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
                >
                  <option value={25}>25 / page</option>
                  <option value={50}>50 / page</option>
                  <option value={100}>100 / page</option>
                </select>
              </div>
            </div>

            {/* Row 4: Requirement Exclusions & Match Stats (Unified Section Heading) */}
            <div className="space-y-2 pb-3 border-b border-[#E2E8F0]">
              <div className="flex items-center gap-1.5 text-xs font-bold text-[#0F1E36]">
                <span>Requirement Exclusions &amp; Match Statistics</span>
                <InfoTip
                  title="Requirement Exclusions & Match Stats"
                  text="Exclude templates that require unavailable runtime capabilities (Headless Chromium browser, external OAST/Interactsh server, authentication credentials, or custom variables). Toggle Match Stats to inspect the severity, protocol, and requirement breakdown of matching templates before selecting them."
                />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[4px] border border-[#E2E8F0] bg-white cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={excludeHeadless}
                    onChange={(e) => setExcludeHeadless(e.target.checked)}
                    className="accent-[#2563EB]"
                  />
                  <span>Exclude Headless</span>
                </label>
                <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[4px] border border-[#E2E8F0] bg-white cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={excludeOast}
                    onChange={(e) => setExcludeOast(e.target.checked)}
                    className="accent-[#2563EB]"
                  />
                  <span>Exclude OAST / Interactsh</span>
                </label>
                <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[4px] border border-[#E2E8F0] bg-white cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={excludeAuth}
                    onChange={(e) => setExcludeAuth(e.target.checked)}
                    className="accent-[#2563EB]"
                  />
                  <span>Exclude Auth</span>
                </label>
                <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[4px] border border-[#E2E8F0] bg-white cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={excludeVars}
                    onChange={(e) => setExcludeVars(e.target.checked)}
                    className="accent-[#2563EB]"
                  />
                  <span>Exclude Variables</span>
                </label>
                <button
                  type="button"
                  onClick={() => setShowStats((v) => !v)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] border flex items-center gap-1.5 transition-colors ${
                    showStats
                      ? 'bg-blue-50 text-[#2563EB] border-blue-300'
                      : 'bg-white text-slate-700 border-[#E2E8F0] hover:bg-slate-100'
                  }`}
                >
                  <BarChart3 className="w-3.5 h-3.5" />
                  <span>Match Stats</span>
                </button>
              </div>

              {showStats && (
                <div className="pt-2 border-t border-[#E2E8F0] space-y-1.5 text-[11px]">
                  {statsLoading ? (
                    <div className="text-slate-500 inline-flex items-center gap-1">
                      <Loader2 className="w-3 h-3 animate-spin" /> Loading matching statistics...
                    </div>
                  ) : statsData ? (
                    <div className="flex flex-wrap items-center gap-3 text-slate-600">
                      <span>
                        <strong>Matching:</strong> <span className="tabular-tech">{statsData.total_matching}</span>
                      </span>
                      <span className="inline-flex flex-wrap items-center gap-1">
                        <strong>Severity:</strong>
                        {Object.entries(statsData.by_severity).map(([k, v]) => (
                          <span key={k} className="tabular-tech px-1.5 py-0.5 rounded bg-white border border-[#E2E8F0]">
                            {k}: {v}
                          </span>
                        ))}
                      </span>
                      <span className="inline-flex flex-wrap items-center gap-1">
                        <strong>Protocols:</strong>
                        {Object.entries(statsData.by_protocol).map(([k, v]) => (
                          <span key={k} className="tabular-tech px-1.5 py-0.5 rounded bg-white border border-[#E2E8F0]">
                            {formatProtocolLabel(k)}: {v}
                          </span>
                        ))}
                      </span>
                      <span>
                        <strong>Requires:</strong> Headless ({statsData.requires_headless_count}) • OAST (
                        {statsData.requires_interactsh_count}) • Auth ({statsData.requires_authentication_count}) • Vars (
                        {statsData.requires_variables_count})
                      </span>
                    </div>
                  ) : (
                    <div className="text-slate-500">Match statistics unavailable for current query.</div>
                  )}
                </div>
              )}
            </div>

            {/* Row 5: Quick Readiness Filter (Ready Now Only) & Clear Filters */}
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700">
                  <span>Quick Readiness Filter</span>
                  <InfoTip
                    title="Ready Now Only (One-Click Shortcut)"
                    text="Toggles all four requirement exclusions above (Headless, OAST/Interactsh, Auth, and Variables) at once so only templates that can execute immediately on this server appear in the catalog."
                  />
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={handleToggleReadyNowShortcut}
                    className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] border flex items-center gap-1.5 transition-colors ${
                      allReadyExcluded
                        ? 'bg-emerald-50 text-[#16A34A] border-emerald-300'
                        : 'bg-white text-slate-700 border-[#E2E8F0] hover:bg-slate-100'
                    }`}
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    <span>Ready Now Only</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      setIdFilter('');
                      setNameFilter('');
                      setCveFilter('');
                      setTagFilter('all');
                      setProtocolFilter('all');
                      setSeverityFilter('all');
                      setSortBy('severity');
                      setExcludeHeadless(false);
                      setExcludeOast(false);
                      setExcludeAuth(false);
                      setExcludeVars(false);
                      setSelectionNotice(null);
                    }}
                    className="px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] rounded-[4px] bg-white hover:bg-slate-100 flex items-center gap-1.5"
                    title="Reset all search inputs, dropdown filters, and requirement exclusions"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    <span>Clear Filters</span>
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Cumulative Selection Helper + Page / Bulk Selection Controls */}
          <div className="p-2.5 rounded-[6px] bg-blue-50/70 border border-blue-200 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-start gap-1.5 text-[#0F1E36]">
              <Info className="w-3.5 h-3.5 text-[#2563EB] shrink-0 mt-0.5" />
              <span>
                <strong>Cumulative Selection:</strong> Filter templates, pick the current page or click{' '}
                <strong>+ Add All Matching</strong>, then change filters to add more groups.
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={matchingTemplates.length === 0}
                onClick={handleToggleCurrentPage}
                className="px-2.5 py-1 text-xs font-semibold rounded-[4px] border border-[#E2E8F0] bg-white hover:bg-slate-50 text-[#0F1E36] disabled:opacity-40"
              >
                {allPageSelected
                  ? `Deselect Page (${matchingTemplates.length})`
                  : `Select Page (${matchingTemplates.length})`}
              </button>
              <button
                type="button"
                disabled={selectAllLoading || matchingCount === 0}
                onClick={handleAddAllMatching}
                className="px-2.5 py-1 text-xs font-semibold rounded-[4px] bg-[#2563EB] hover:bg-[#1D4ED8] text-white disabled:opacity-50 inline-flex items-center gap-1"
              >
                {selectAllLoading ? (
                  <Loader2 className="w-3 h-3 animate-spin" />
                ) : (
                  <Plus className="w-3 h-3" />
                )}
                <span>
                  {selectAllLoading
                    ? 'Adding matching...'
                    : `Add All Matching (${matchingCount.toLocaleString()})`}
                </span>
              </button>
            </div>
          </div>

          {selectionNotice && (
            <div className="p-2 rounded-[4px] bg-emerald-50 border border-emerald-200 text-xs text-[#0F1E36] flex items-center justify-between">
              <span>{selectionNotice}</span>
              <button type="button" onClick={() => setSelectionNotice(null)} className="text-slate-500">
                ×
              </button>
            </div>
          )}

          {/* Table Meta Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-slate-500">
              {queryLoading ? (
                <span className="inline-flex items-center gap-1">
                  <Loader2 className="w-3 h-3 animate-spin" /> Loading catalog page...
                </span>
              ) : (
                <span>
                  Showing <strong className="tabular-tech text-[#0F1E36]">{matchingTemplates.length}</strong> row(s) — Page{' '}
                  <strong className="tabular-tech text-[#0F1E36]">{page}</strong> of{' '}
                  <strong className="tabular-tech text-[#0F1E36]">{totalPages}</strong> ({matchingCount.toLocaleString()} matching)
                </span>
              )}
            </span>
            {selectedIds.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  onChangeSelected([]);
                  invalidateReadiness();
                  setSelectionNotice('Cleared all selected templates.');
                }}
                className="text-[#DC2626] hover:underline font-semibold inline-flex items-center gap-1"
              >
                <Trash2 className="w-3 h-3" />
                <span>Clear All Selected ({selectedIds.length})</span>
              </button>
            )}
          </div>

          {/* Catalog Table with Master Page Select Checkbox */}
          <div className="overflow-x-auto border border-[#E2E8F0] rounded-[6px]">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                  <th className="py-2 px-3 w-10 text-center">
                    <input
                      ref={masterCheckboxRef}
                      type="checkbox"
                      checked={allPageSelected}
                      disabled={matchingTemplates.length === 0}
                      onChange={handleToggleCurrentPage}
                      className="accent-[#2563EB] w-3.5 h-3.5 cursor-pointer"
                      title="Select or deselect all templates visible on this page"
                    />
                  </th>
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
                          checked={selectedIdSet.has(tpl.templateId)}
                          onChange={() => toggleId(tpl.templateId)}
                          className="accent-[#2563EB] w-3.5 h-3.5 cursor-pointer"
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
                      <td className="py-2 px-3 tabular-tech text-[11px] text-[#2563EB] whitespace-nowrap">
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

          {/* Pagination + Step 1 -> Step 2 Footer */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#E2E8F0] text-xs">
            <div className="flex items-center gap-2">
              {totalPages > 1 && (
                <>
                  <button
                    type="button"
                    disabled={page <= 1 || queryLoading}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="px-2.5 py-1 border border-[#E2E8F0] rounded-[4px] bg-white hover:bg-slate-50 disabled:opacity-40 inline-flex items-center gap-1"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                    <span>Previous</span>
                  </button>
                  <span className="tabular-tech text-slate-600">
                    Page {page} / {totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={page >= totalPages || queryLoading}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    className="px-2.5 py-1 border border-[#E2E8F0] rounded-[4px] bg-white hover:bg-slate-50 disabled:opacity-40 inline-flex items-center gap-1"
                  >
                    <span>Next</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </>
              )}
            </div>
            <button
              type="button"
              disabled={selectedIds.length === 0}
              onClick={() => goToStep('selected')}
              className="px-3.5 py-1.5 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-45 disabled:cursor-not-allowed rounded-[4px] inline-flex items-center gap-1.5"
            >
              <span>Next: Review Selected ({selectedIds.length})</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* STEP 2: REVIEW SELECTED TEMPLATES */}
      {step === 'selected' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-[#0F1E36]">
              Step 2 — Selected Templates ({selectedTemplates.length}) — Repository {liveRepoVersion}
            </span>
            <div className="flex items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2 left-2.5" />
                <input
                  type="text"
                  value={selectedSearch}
                  onChange={(e) => {
                    setSelectedSearch(e.target.value);
                    setSelectedPage(1);
                  }}
                  placeholder="Filter selected IDs..."
                  className="pl-8 pr-2.5 py-1 text-xs border border-[#E2E8F0] rounded-[4px]"
                />
              </div>
              <button
                type="button"
                onClick={() => {
                  onChangeSelected([]);
                  invalidateReadiness();
                  setStep('available');
                }}
                className="px-2.5 py-1 text-[#DC2626] border border-red-200 bg-red-50 rounded-[4px] font-semibold flex items-center gap-1"
              >
                <Trash2 className="w-3 h-3" />
                <span>Clear Selection</span>
              </button>
            </div>
          </div>

          {visibleSelectedTemplates.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500 border border-[#E2E8F0] rounded-[6px]">
              {selectedTemplates.length === 0
                ? 'Selection Empty: Return to Step 1 and select one or more templates.'
                : 'No selected templates match your search filter.'}
            </div>
          ) : (
            <div className="divide-y divide-[#E2E8F0] border border-[#E2E8F0] rounded-[6px] max-h-96 overflow-y-auto">
              {visibleSelectedTemplates.map((tpl) => (
                <div key={tpl.templateId} className="p-2.5 flex items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2.5 min-w-0">
                    {tpl.severity !== 'unknown' && <SeverityBadge severity={tpl.severity} />}
                    <span className="tabular-tech font-semibold text-[#0F1E36]">{tpl.templateId}</span>
                    {tpl.name !== tpl.templateId && (
                      <span className="text-slate-600 truncate">{tpl.name}</span>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => toggleId(tpl.templateId)}
                    className="text-xs text-[#DC2626] hover:underline shrink-0"
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
          )}

          {selectedTotalPages > 1 && (
            <div className="flex items-center justify-between text-xs">
              <button
                type="button"
                disabled={safeSelectedPage <= 1}
                onClick={() => setSelectedPage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 border border-[#E2E8F0] rounded-[4px] bg-white disabled:opacity-40 inline-flex items-center gap-1"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Previous</span>
              </button>
              <span className="tabular-tech text-slate-600">
                Page {safeSelectedPage} / {selectedTotalPages} ({filteredSelectedTemplates.length} shown)
              </span>
              <button
                type="button"
                disabled={safeSelectedPage >= selectedTotalPages}
                onClick={() => setSelectedPage((p) => Math.min(selectedTotalPages, p + 1))}
                className="px-2.5 py-1 border border-[#E2E8F0] rounded-[4px] bg-white disabled:opacity-40 inline-flex items-center gap-1"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#E2E8F0]">
            <button
              type="button"
              onClick={() => setStep('available')}
              className="px-3 py-1.5 text-xs font-semibold border border-[#E2E8F0] rounded-[4px] bg-white hover:bg-slate-50 inline-flex items-center gap-1.5"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back to Add More Templates</span>
            </button>
            <button
              type="button"
              disabled={selectedIds.length === 0}
              onClick={() => goToStep('preview')}
              className="px-3.5 py-1.5 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-45 rounded-[4px] inline-flex items-center gap-1.5"
            >
              <span>Next: Preview &amp; Readiness</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* STEP 3: PREVIEW & READINESS (Authoritative Backend Evaluation — Required Gate) */}
      {step === 'preview' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-slate-600">
              Step 3 — Authoritative policy eligibility, target compatibility, and server runtime readiness check before launching.
            </p>
            <button
              type="button"
              disabled={selectedIds.length === 0 || previewLoading}
              onClick={() => handleRunRealPreview(1)}
              className="px-3.5 py-1.5 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 rounded-[4px] inline-flex items-center gap-1.5"
            >
              {previewLoading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              <span>
                {previewLoading
                  ? 'Evaluating Readiness...'
                  : readinessChecked
                  ? 'Re-evaluate Readiness'
                  : 'Evaluate Selection & Target Readiness'}
              </span>
            </button>
          </div>

          {!targetInput.trim() && (
            <div className="p-2.5 rounded-[4px] bg-amber-50 border border-amber-200 text-xs text-amber-800 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>Enter a target URL/domain above and click Evaluate Readiness so the scan can be unlocked.</span>
            </div>
          )}

          {previewError && (
            <div className="p-3 rounded-[6px] bg-red-50 border border-red-200 text-[#DC2626] text-xs font-medium flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              <span dir="auto">{previewError}</span>
            </div>
          )}

          {previewLoading && !previewData && (
            <div className="p-6 rounded-[6px] border border-[#E2E8F0] bg-slate-50 text-xs text-slate-600 flex items-center justify-center gap-2">
              <Loader2 className="w-4 h-4 animate-spin text-[#2563EB]" />
              <span>Evaluating {selectedIds.length} selected template(s) against server policy and target...</span>
            </div>
          )}

          {readinessChecked && previewData && (
            <div className="space-y-3">
              {previewData.target_evaluation ? (
                <>
                  <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs">
                    <div className="p-3 rounded-[6px] border border-[#E2E8F0] bg-slate-50">
                      <div className="text-slate-500">Evaluated</div>
                      <div className="tabular-tech text-lg font-bold text-[#0F1E36]">
                        {previewData.target_evaluation.summary.total_evaluated}
                      </div>
                    </div>
                    <div className="p-3 rounded-[6px] border border-green-200 bg-green-50/40">
                      <div className="text-slate-600">Ready Now</div>
                      <div className="tabular-tech text-lg font-bold text-[#16A34A]">
                        {previewData.target_evaluation.summary.ready_count}
                      </div>
                    </div>
                    <div className="p-3 rounded-[6px] border border-amber-200 bg-amber-50/40">
                      <div className="text-slate-600">Not Ready (Env / Policy)</div>
                      <div className="tabular-tech text-lg font-bold text-amber-700">
                        {previewData.target_evaluation.summary.compatible_but_not_ready_count}
                      </div>
                    </div>
                    <div className="p-3 rounded-[6px] border border-orange-200 bg-orange-50/40">
                      <div className="text-slate-600">Incompatible Target</div>
                      <div className="tabular-tech text-lg font-bold text-[#EA580C]">
                        {previewData.target_evaluation.summary.incompatible_target_count}
                      </div>
                    </div>
                    <div className="p-3 rounded-[6px] border border-red-200 bg-red-50/40">
                      <div className="text-slate-600">Ineligible / Scope</div>
                      <div className="tabular-tech text-lg font-bold text-[#DC2626]">
                        {previewData.target_evaluation.summary.ineligible_count +
                          previewData.target_evaluation.summary.out_of_scope_count}
                      </div>
                    </div>
                  </div>

                  <div className="p-2.5 rounded-[4px] bg-slate-50 border border-[#E2E8F0] text-[11px] text-slate-600 flex flex-wrap items-center gap-3">
                    <span>
                      Target: <strong className="tabular-tech text-[#0F1E36]">{previewData.target_evaluation.target}</strong>{' '}
                      ({previewData.target_evaluation.target_type})
                    </span>
                    <span>
                      Headless: <strong>{previewData.target_evaluation.server_capabilities.headless_available ? 'ON' : 'OFF'}</strong>
                    </span>
                    <span>
                      OAST/Interactsh:{' '}
                      <strong>{previewData.target_evaluation.server_capabilities.interactsh_available ? 'ON' : 'OFF'}</strong>
                    </span>
                    <span>
                      Auth Creds:{' '}
                      <strong>{previewData.target_evaluation.server_capabilities.auth_credentials_provided ? 'ON' : 'OFF'}</strong>
                    </span>
                  </div>

                  {previewData.target_evaluation.templates.some((t) => !t.overall_ready) && (
                    <div className="p-3 rounded-[6px] border border-amber-200 bg-amber-50/50 space-y-1.5 text-xs">
                      <div className="font-bold text-amber-800 flex items-center gap-1.5">
                        <ShieldAlert className="w-4 h-4" />
                        <span>Not Ready / Blocked Templates (Transparent Breakdown):</span>
                      </div>
                      <div className="max-h-48 overflow-y-auto divide-y divide-amber-200/60">
                        {previewData.target_evaluation.templates
                          .filter((t) => !t.overall_ready)
                          .map((b) => (
                            <div key={b.template_id} className="py-1.5 flex flex-wrap items-center justify-between gap-2 text-amber-900">
                              <span className="tabular-tech font-semibold">{b.template_id}</span>
                              <span className="text-[11px]">
                                {b.blocking_reasons.length > 0
                                  ? b.blocking_reasons.join(' • ')
                                  : b.engine_validation_status}
                              </span>
                            </div>
                          ))}
                      </div>
                    </div>
                  )}

                  {previewData.target_evaluation.summary.ready_count > 0 ? (
                    <div className="p-3 rounded-[6px] border border-green-200 bg-green-50/40 text-xs flex items-center gap-2 text-[#16A34A] font-medium">
                      <CheckCircle2 className="w-4 h-4" />
                      <span>
                        {previewData.target_evaluation.summary.ready_count} template(s) are 100% ready for immediate execution against{' '}
                        {previewData.target_evaluation.target}. Confirm authorization below to launch.
                      </span>
                    </div>
                  ) : (
                    <div className="p-3 rounded-[6px] border border-red-200 bg-red-50 text-xs flex items-center gap-2 text-[#DC2626] font-medium">
                      <ShieldAlert className="w-4 h-4" />
                      <span>
                        0 templates are ready for execution against {previewData.target_evaluation.target}. Return to Step 1 and select compatible Ready templates.
                      </span>
                    </div>
                  )}
                </>
              ) : (
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                  <div className="p-3 rounded-[6px] border border-[#E2E8F0] bg-slate-50">
                    <div className="text-slate-500">Total Selected</div>
                    <div className="tabular-tech text-lg font-bold">{previewData.total_selected}</div>
                  </div>
                  <div className="p-3 rounded-[6px] border border-amber-200 bg-amber-50/40">
                    <div className="text-slate-600">Requires Headless</div>
                    <div className="tabular-tech text-lg font-bold text-amber-700">
                      {previewData.execution_requirements_summary.requires_headless_count}
                    </div>
                  </div>
                  <div className="p-3 rounded-[6px] border border-amber-200 bg-amber-50/40">
                    <div className="text-slate-600">Requires Interactsh</div>
                    <div className="tabular-tech text-lg font-bold text-amber-700">
                      {previewData.execution_requirements_summary.requires_interactsh_count}
                    </div>
                  </div>
                  <div className="p-3 rounded-[6px] border border-amber-200 bg-amber-50/40">
                    <div className="text-slate-600">Requires Auth / Vars</div>
                    <div className="tabular-tech text-lg font-bold text-amber-700">
                      {previewData.execution_requirements_summary.requires_authentication_count +
                        previewData.execution_requirements_summary.requires_variables_count}
                    </div>
                  </div>
                </div>
              )}

              {previewData.warnings.length > 0 && (
                <div className="p-2.5 rounded-[4px] bg-amber-50 border border-amber-200 text-amber-800 text-xs space-y-1">
                  {previewData.warnings.map((w, idx) => (
                    <div key={idx} className="flex items-start gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      <span dir="auto">{w}</span>
                    </div>
                  ))}
                </div>
              )}

              {(() => {
                const effTotalPages = previewData.target_evaluation?.total_pages ?? previewData.total_pages ?? 1;
                if (effTotalPages <= 1) return null;
                return (
                  <div className="flex items-center justify-between pt-1 text-xs border-t border-[#E2E8F0]">
                    <button
                      type="button"
                      disabled={previewPage <= 1 || previewLoading}
                      onClick={() => handleRunRealPreview(Math.max(1, previewPage - 1))}
                      className="px-2.5 py-1 border border-[#E2E8F0] rounded-[4px] bg-white hover:bg-slate-50 disabled:opacity-40 inline-flex items-center gap-1"
                    >
                      <ChevronLeft className="w-3.5 h-3.5" />
                      <span>Previous Page</span>
                    </button>
                    <span className="tabular-tech text-slate-600">
                      Preview Page {previewPage} / {effTotalPages}
                    </span>
                    <button
                      type="button"
                      disabled={previewPage >= effTotalPages || previewLoading}
                      onClick={() => handleRunRealPreview(Math.min(effTotalPages, previewPage + 1))}
                      className="px-2.5 py-1 border border-[#E2E8F0] rounded-[4px] bg-white hover:bg-slate-50 disabled:opacity-40 inline-flex items-center gap-1"
                    >
                      <span>Next Page</span>
                      <ChevronRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                );
              })()}
            </div>
          )}

          <div className="flex items-center justify-between pt-2 border-t border-[#E2E8F0]">
            <button
              type="button"
              onClick={() => setStep('selected')}
              className="px-3 py-1.5 text-xs font-semibold border border-[#E2E8F0] rounded-[4px] bg-white hover:bg-slate-50 inline-flex items-center gap-1.5"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back to Review Selected</span>
            </button>
            <button
              type="button"
              onClick={() => setStep('available')}
              className="px-3 py-1.5 text-xs font-medium text-[#2563EB] hover:underline"
            >
              + Add More Templates (Step 1)
            </button>
          </div>
        </div>
      )}

      {/* Unified Tag Picker Modal (Quick Popular Tags + Full Search Across All 8,438 Tags) */}
      {tagsModalOpen && (
        <div
          className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4"
          onClick={() => setTagsModalOpen(false)}
        >
          <div
            className="w-full max-w-2xl bg-white rounded-[8px] border border-[#E2E8F0] p-5 space-y-3 text-xs shadow-xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-2.5">
              <div className="font-bold text-sm text-[#0F1E36] flex items-center gap-2">
                <Tag className="w-4 h-4 text-[#2563EB]" />
                <span>Select Tag — All Nuclei Catalog Tags ({(tagsModalTotal || totalTagsCount).toLocaleString()})</span>
              </div>
              <button type="button" onClick={() => setTagsModalOpen(false)}>
                <X className="w-4 h-4 text-slate-500" />
              </button>
            </div>

            {/* Popular Tags Quick Chips */}
            <div className="space-y-1.5">
              <div className="text-[11px] font-semibold text-slate-500">Popular Tags (Quick Pick):</div>
              <div className="flex flex-wrap gap-1.5">
                {topQuickTags.map((tg) => (
                  <button
                    key={tg}
                    type="button"
                    onClick={() => {
                      setTagFilter(tg);
                      setTagsModalOpen(false);
                    }}
                    className={`tabular-tech px-2 py-0.5 rounded-[4px] border text-[11px] font-semibold transition-colors ${
                      tagFilter === tg
                        ? 'bg-[#2563EB] text-white border-[#2563EB]'
                        : 'bg-blue-50/70 text-[#2563EB] border-blue-200 hover:bg-blue-100'
                    }`}
                  >
                    {tg}
                  </button>
                ))}
              </div>
            </div>

            {/* Search All 8,438 Tags */}
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2 left-2.5" />
              <input
                type="text"
                value={tagsModalSearch}
                onChange={(e) => {
                  setTagsModalSearch(e.target.value);
                  setTagsModalPage(1);
                }}
                placeholder="Search any tag across the entire catalog (e.g., wordpress, apache, cve-2024, sqli, xss, panel)..."
                className="w-full pl-8 pr-3 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
              />
            </div>

            <div className="min-h-[160px] max-h-60 overflow-y-auto p-2.5 bg-slate-50 border border-[#E2E8F0] rounded-[6px]">
              {tagsModalLoading ? (
                <div className="py-10 text-center text-slate-500 inline-flex items-center justify-center w-full gap-1.5">
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Searching catalog tags...</span>
                </div>
              ) : tagsModalItems.length === 0 ? (
                <div className="py-10 text-center text-slate-500">No tags match your search.</div>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {tagsModalItems.map((tg) => (
                    <button
                      key={tg}
                      type="button"
                      onClick={() => {
                        setTagFilter(tg);
                        setTagsModalOpen(false);
                      }}
                      className={`tabular-tech px-2 py-1 rounded-[4px] border text-[11px] font-medium transition-colors ${
                        tagFilter === tg
                          ? 'bg-[#2563EB] text-white border-[#2563EB]'
                          : 'bg-white text-slate-700 border-[#E2E8F0] hover:border-[#2563EB] hover:text-[#2563EB]'
                      }`}
                    >
                      {tg}
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="flex items-center justify-between pt-1">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={tagsModalPage <= 1 || tagsModalLoading}
                  onClick={() => setTagsModalPage((p) => Math.max(1, p - 1))}
                  className="px-2.5 py-1 border border-[#E2E8F0] rounded-[4px] bg-white hover:bg-slate-50 disabled:opacity-40 inline-flex items-center gap-1"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                  <span>Previous</span>
                </button>
                <span className="tabular-tech text-slate-600">
                  Page {tagsModalPage} / {tagsModalTotalPages}
                </span>
                <button
                  type="button"
                  disabled={tagsModalPage >= tagsModalTotalPages || tagsModalLoading}
                  onClick={() => setTagsModalPage((p) => Math.min(tagsModalTotalPages, p + 1))}
                  className="px-2.5 py-1 border border-[#E2E8F0] rounded-[4px] bg-white hover:bg-slate-50 disabled:opacity-40 inline-flex items-center gap-1"
                >
                  <span>Next</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
              <button
                type="button"
                onClick={() => {
                  setTagFilter('all');
                  setTagsModalOpen(false);
                }}
                className="px-3 py-1 border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50 font-semibold text-slate-700"
              >
                Reset to All Tags
              </button>
            </div>
          </div>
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
