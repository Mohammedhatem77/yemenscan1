import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Copy,
  Database,
  Info,
  Loader2,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { ScanJobItem, SeverityLevel, ToolId } from '../../types/yemscan';
import { SeverityBadge } from '../common/Badges';
import {
  refreshSecurityEnrichment,
  saveStandaloneResultsToDb,
} from '../../services/yemscanApi';

interface StandaloneToolResultsPanelProps {
  scan: ScanJobItem;
  rawResults: Record<string, unknown> | null | undefined;
  onChainToTool?: (tool: ToolId, target: string) => void;
  onRefreshScan?: () => Promise<void> | void;
}

function asArray<T = Record<string, unknown>>(val: unknown): T[] {
  return Array.isArray(val) ? (val as T[]) : [];
}

function asRecord(val: unknown): Record<string, unknown> {
  return val && typeof val === 'object' && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : {};
}

function asStr(val: unknown, fallback = ''): string {
  if (val === undefined || val === null) return fallback;
  return String(val);
}

function asNum(val: unknown, fallback = 0): number {
  if (typeof val === 'number' && !Number.isNaN(val)) return val;
  const parsed = Number(val);
  return Number.isNaN(parsed) ? fallback : parsed;
}

function normalizeSev(raw: unknown): SeverityLevel {
  const s = String(raw || 'unknown').toLowerCase().trim();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' || s === 'info') {
    return s;
  }
  if (s === 'informational') return 'info';
  return 'unknown';
}

function riskBadgeCls(level: string): string {
  const l = level.toLowerCase();
  if (l === 'critical') return 'bg-[#EF4444]/20 text-[#F87171] border-[#EF4444]/35';
  if (l === 'high') return 'bg-[#F97316]/20 text-[#FB923C] border-[#F97316]/35';
  if (l === 'medium') return 'bg-[#EAB308]/20 text-[#FDE68A] border-[#EAB308]/35';
  if (l === 'low') return 'bg-[#10B981]/10 text-[#34D399] border-[#10B981]/35';
  return 'bg-[#161F33] text-slate-300 border-[#1E293B]';
}

function secGradeCls(grade: string): string {
  const g = grade.toUpperCase();
  if (g === 'A' || g === 'A+') return 'bg-[#10B981]/10 text-[#34D399] border-[#10B981]/35';
  if (g === 'B') return 'bg-[#152238] text-[#38BDF8] border-[#3B82F6]/35';
  if (g === 'C') return 'bg-[#EAB308]/10 text-[#FACC15] border-[#EAB308]/35';
  return 'bg-[#EF4444]/10 text-[#F87171] border-[#EF4444]/35';
}

function buildCurlFallback(url: string, method = 'GET'): string {
  const m = (method || 'GET').toUpperCase();
  const safeUrl = url.replace(/'/g, "'\\''");
  return m === 'GET' ? `curl -ik '${safeUrl}'` : `curl -ik -X ${m} '${safeUrl}'`;
}

export function buildPlainTextExport(
  tool: ToolId,
  raw: Record<string, unknown>
): string {
  if (tool === 'origin') {
    const origins = asArray<Record<string, unknown>>(raw.verified_origins);
    const lines = [
      `Target: ${asStr(raw.domain || raw.target)}`,
      `Behind WAF/CDN: ${raw.is_behind_waf ? 'YES' : 'NO'} (${asStr(raw.waf_provider, 'Direct')})`,
      `WAF Bypassed: ${raw.waf_bypassed ? 'YES' : 'NO'}`,
      `Diagnosis: ${asStr(raw.diagnosis_status)}`,
    ];
    if (origins.length > 0) {
      lines.push('Verified Origin IPs:');
      for (const o of origins) {
        const srcs = asArray<string>(o.leak_sources).join(', ');
        lines.push(`- ${asStr(o.origin_ip)} [${asStr(o.confidence, 'HIGH')}]${srcs ? ` (sources: ${srcs})` : ''}`);
      }
    }
    return lines.join('\n');
  }
  if (tool === 'subfinder') {
    const details = asArray<Record<string, unknown>>(raw.subdomain_details);
    if (details.length > 0) {
      return details
        .map((d) => {
          const ips = asArray<string>(d.resolved_ips).join(',');
          return `${asStr(d.host)} [${asStr(d.dns_status, 'unknown')}]${ips ? ` -> ${ips}` : ''}`;
        })
        .join('\n');
    }
    return asArray<string>(raw.subdomains).join('\n');
  }
  if (tool === 'naabu') {
    const details = asArray<Record<string, unknown>>(raw.port_details);
    if (details.length > 0) {
      return details
        .map((p) => `${asStr(p.host)}:${asStr(p.port)}/${asStr(p.protocol, 'tcp')} (${asStr(p.service)} | ${asStr(p.risk_level, 'low')})`)
        .join('\n');
    }
    return asArray<string>(raw.open_ports).join('\n');
  }
  if (tool === 'httpx') {
    const wt = asArray<Record<string, unknown>>(raw.web_targets);
    if (wt.length > 0) {
      return wt
        .map((w) => `[${asStr(w.status_code, '-')}] ${asStr(w.url)}${w.title ? ` — ${asStr(w.title)}` : ''}`)
        .join('\n');
    }
    return asArray<string>(raw.active_urls).join('\n');
  }
  if (tool === 'kiterunner') {
    const eps = asArray<Record<string, unknown>>(raw.api_endpoints);
    return eps
      .map((e) => `[${asStr(e.method, 'GET')}] [${asStr(e.status_code, '-')}] ${asStr(e.url || e.path)}`)
      .join('\n');
  }
  if (tool === 'wapiti') {
    const findings = asArray<Record<string, unknown>>(raw.findings);
    return findings
      .map(
        (f) =>
          `[${asStr(f.severity, 'info').toUpperCase()}] ${asStr(f.title || f.name || f.category)} -> ${asStr(f.url)}${f.parameter ? ` (param: ${asStr(f.parameter)})` : ''}`
      )
      .join('\n');
  }
  if (tool === 'nuclei') {
    const findings = asArray<Record<string, unknown>>(raw.findings);
    return findings
      .map((f) => {
        const sev = asStr(f.effective_severity || f.severity, 'info').toUpperCase();
        const tid = asStr(f.template_id, 'template');
        const matcher = asStr(f.matcher_name).trim();
        const title = asStr(f.name || f.title || tid);
        const target = asStr(f.matched_at || f.url || f.host);
        return `[${sev}] ${tid}${matcher ? ` [${matcher}]` : ''} — ${title} -> ${target}`;
      })
      .join('\n');
  }
  return JSON.stringify(raw, null, 2);
}

export const StandaloneToolResultsPanel: React.FC<StandaloneToolResultsPanelProps> = ({
  scan,
  rawResults,
  onChainToTool,
  onRefreshScan,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [subfinderPage, setSubfinderPage] = useState(1);
  const [naabuFilter, setNaabuFilter] = useState<'all' | 'web' | 'high'>('all');
  const [httpxFilter, setHttpxFilter] = useState<'all' | '2xx' | '3xx' | '4xx5xx' | 'https' | 'missing'>('all');
  const [krFilter, setKrFilter] = useState<'all' | 'sensitive' | '2xx' | '401403' | 'write'>('all');
  const [wapitiFilter, setWapitiFilter] = useState<'all' | 'crit_high' | 'medium' | 'low' | 'info'>('all');
  const [nucleiFilter, setNucleiFilter] = useState<'all' | 'crit_high' | 'medium' | 'low' | 'info' | 'kev'>('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [savingDb, setSavingDb] = useState(false);
  const [saveDbMsg, setSaveDbMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [refreshingEnrich, setRefreshingEnrich] = useState(false);
  const [enrichMsg, setEnrichMsg] = useState<string | null>(null);
  const [showAnomalies, setShowAnomalies] = useState(false);
  const [showAdditionals, setShowAdditionals] = useState(false);

  useEffect(() => {
    setSubfinderPage(1);
  }, [scan.scanId, searchQuery]);

  useEffect(() => {
    setSearchQuery('');
    setNaabuFilter('all');
    setHttpxFilter('all');
    setKrFilter('all');
    setWapitiFilter('all');
    setNucleiFilter('all');
  }, [scan.scanId]);

  const tool = scan.tool;
  const raw = rawResults || null;

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 2000);
    } catch {
      // Clipboard fallback ignored cleanly
    }
  };

  const handleSaveToDb = async () => {
    if (!tool || !raw) return;
    setSavingDb(true);
    setSaveDbMsg(null);
    try {
      const payloadWithScanId: Record<string, unknown> = {
        scan_id: scan.scanId,
        ...raw,
      };
      const resp = await saveStandaloneResultsToDb(tool, scan.target, payloadWithScanId);
      setSaveDbMsg({ ok: true, text: resp.message || `Saved to DB (${resp.scan_id}).` });
    } catch (err) {
      setSaveDbMsg({
        ok: false,
        text: err instanceof Error ? err.message : 'Failed to save standalone results to database.',
      });
    } finally {
      setSavingDb(false);
    }
  };

  const handleRefreshEnrichment = async () => {
    setRefreshingEnrich(true);
    setEnrichMsg(null);
    try {
      const status = await refreshSecurityEnrichment();
      const kevCnt = asNum(status.cisa_kev_entries_count, 0);
      const cweCnt = asNum(status.cwe_definitions_count, 0);
      setEnrichMsg(`Enrichment verified (CISA KEV: ${kevCnt.toLocaleString()} • MITRE CWE: ${cweCnt}).`);
      if (onRefreshScan) {
        await onRefreshScan();
      }
    } catch (err) {
      setEnrichMsg(err instanceof Error ? err.message : 'Enrichment refresh failed.');
    } finally {
      setRefreshingEnrich(false);
    }
  };

  const warnings = useMemo(() => (raw ? asArray<string>(raw.warnings) : []), [raw]);

  if (!tool) return null;

  if (!raw || Object.keys(raw).length === 0) {
    return (
      <div className="bento-card p-4 text-xs text-slate-300 flex items-center gap-2">
        <Info className="w-4 h-4 text-[#38BDF8] shrink-0" />
        <span>
          {['Created', 'Scheduled', 'Running'].includes(scan.status)
            ? `Standalone ${tool} scan is executing in background worker. Rich diagnostics and tool outputs will render automatically on completion.`
            : `No cached standalone result payload loaded yet. Click Refresh above to load structured ${tool} results.`}
        </span>
      </div>
    );
  }

  const diagnosisStatus = asStr(raw.diagnosis_status);
  const errorMsg = asStr(raw.error_message);
  const summaryText = asStr(raw.summary || raw.diagnostic_reason);
  const plainText = buildPlainTextExport(tool, raw);

  return (
    <div className="space-y-4">
      {/* Shared Standalone Diagnostics & Actions Header */}
      <div className="bento-card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="px-2.5 py-1 text-[11px] font-bold uppercase tracking-wide rounded-[4px] bg-[#152238] text-white tabular-tech">
              {tool}
            </span>
            {diagnosisStatus && (
              <span className="px-2.5 py-1 text-[11px] font-semibold rounded-[4px] bg-[#152238] text-[#38BDF8] border border-[#3B82F6]/35 tabular-tech">
                {diagnosisStatus}
              </span>
            )}
            {Boolean(raw.wildcard_detected) && (
              <span className="px-2 py-0.5 text-[11px] font-semibold rounded-[4px] bg-[#EAB308]/10 text-[#FDE68A] border border-[#EAB308]/35">
                Wildcard DNS Detected
              </span>
            )}
            {Boolean(raw.port_spoofing_suspected) && (
              <span className="px-2 py-0.5 text-[11px] font-semibold rounded-[4px] bg-[#EF4444]/10 text-[#F87171] border border-[#EF4444]/35">
                Port Spoofing / Firewall Tarpit Suspected
              </span>
            )}
            {Boolean(raw.dns_unresolved) && (
              <span className="px-2 py-0.5 text-[11px] font-semibold rounded-[4px] bg-[#EAB308]/10 text-[#FDE68A] border border-[#EAB308]/35">
                DNS Unresolved
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => copyText('plain', plainText)}
              className="px-2.5 py-1.5 text-xs font-semibold border border-[#1E293B] rounded-[4px] bg-[#0D1321] hover:bg-[#162033]/75 inline-flex items-center gap-1"
            >
              {copiedKey === 'plain' ? (
                <Check className="w-3.5 h-3.5 text-[#34D399]" />
              ) : (
                <Copy className="w-3.5 h-3.5 text-slate-300" />
              )}
              <span>{copiedKey === 'plain' ? 'Copied' : 'Copy Plain Text'}</span>
            </button>

            {(tool === 'nuclei' || tool === 'wapiti') && (
              <button
                type="button"
                disabled={refreshingEnrich}
                onClick={handleRefreshEnrichment}
                className="px-2.5 py-1.5 text-xs font-semibold border border-[#3B82F6]/35 bg-[#152238] text-[#38BDF8] hover:bg-[#3B82F6]/25 disabled:opacity-60 rounded-[4px] inline-flex items-center gap-1"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${refreshingEnrich ? 'animate-spin' : ''}`} />
                <span>{refreshingEnrich ? 'Refreshing...' : 'Refresh Enrichment'}</span>
              </button>
            )}

            <button
              type="button"
              disabled={savingDb}
              onClick={handleSaveToDb}
              className="px-3 py-1.5 text-xs font-semibold text-white bg-[#16A34A] hover:bg-green-700 disabled:opacity-60 rounded-[4px] inline-flex items-center gap-1"
            >
              {savingDb ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Database className="w-3.5 h-3.5" />}
              <span>{savingDb ? 'Saving...' : 'Save to DB'}</span>
            </button>
          </div>
        </div>

        {errorMsg && (
          <div className="p-2.5 rounded-[4px] bg-[#EF4444]/10 border border-[#EF4444]/35 text-[#F87171] text-xs font-medium flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
            <span dir="auto">{errorMsg}</span>
          </div>
        )}

        {summaryText && summaryText !== errorMsg && (
          <div dir="auto" className="p-2.5 rounded-[4px] bg-[#090D16] border border-[#1E293B] text-xs text-slate-200">
            {summaryText}
          </div>
        )}

        {saveDbMsg && (
          <div
            className={`p-2.5 rounded-[4px] border text-xs flex items-center gap-2 font-medium ${
              saveDbMsg.ok
                ? 'bg-[#10B981]/10 border-[#10B981]/35 text-[#34D399]'
                : 'bg-[#EF4444]/10 border-[#EF4444]/35 text-[#F87171]'
            }`}
          >
            {saveDbMsg.ok ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <ShieldAlert className="w-4 h-4 shrink-0" />}
            <span dir="auto">{saveDbMsg.text}</span>
          </div>
        )}

        {enrichMsg && (
          <div dir="auto" className="p-2.5 rounded-[4px] bg-[#152238] border border-[#3B82F6]/35 text-xs text-white font-medium">
            {enrichMsg}
          </div>
        )}

        {warnings.length > 0 && (
          <div className="p-2.5 rounded-[4px] bg-[#EAB308]/10 border border-[#EAB308]/35 text-[#FDE68A] text-xs space-y-1">
            {warnings.map((w, i) => (
              <div key={i} className="flex items-start gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                <span dir="auto">{w}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 1. ORIGIN RECON */}
      {tool === 'origin' && (() => {
        const isBehindWaf = Boolean(raw.is_behind_waf);
        const wafBypassed = Boolean(raw.waf_bypassed);
        const wafProvider = asStr(raw.waf_provider, isBehindWaf ? 'WAF/CDN' : 'Direct');
        const currentIps = asArray<string>(raw.current_ips);
        const verifiedOrigins = asArray<Record<string, unknown>>(raw.verified_origins);
        const candidateSources = asRecord(raw.candidate_sources);
        const candidateEntries = Object.entries(candidateSources);

        return (
          <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="bento-card p-3">
                <div className="text-slate-400">WAF / CDN Protection</div>
                <div className="text-sm font-bold text-white mt-1 flex items-center gap-1.5">
                  <Shield className="w-4 h-4 text-[#38BDF8]" />
                  <span>{isBehindWaf ? wafProvider : 'Direct Hosting'}</span>
                </div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">WAF Bypass Exposure</div>
                <div className={`text-sm font-bold mt-1 ${wafBypassed ? 'text-[#F87171]' : 'text-[#34D399]'}`}>
                  {wafBypassed ? 'EXPOSED ORIGIN' : 'Not Bypassed'}
                </div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Verified Origins</div>
                <div className="tabular-tech text-xl font-bold text-white mt-0.5">{verifiedOrigins.length}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Candidate IPs</div>
                <div className="tabular-tech text-xl font-bold text-white mt-0.5">
                  {asNum(raw.candidate_ips_found, candidateEntries.length)}
                </div>
              </div>
            </div>

            {asStr(raw.waf_detection_evidence) && (
              <div className="bento-card p-3 text-xs text-slate-300 flex flex-wrap items-baseline gap-1.5">
                <strong className="text-white">WAF Detection Evidence:</strong>
                <span dir="auto">{asStr(raw.waf_detection_evidence)}</span>
              </div>
            )}

            {currentIps.length > 0 && (
              <div className="bento-card p-3.5 text-xs space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <strong className="text-white">
                    {isBehindWaf ? 'Current Edge / Resolved IPs:' : 'Direct Server Resolved IPs:'}
                  </strong>
                  {!isBehindWaf && (
                    <span className="px-2 py-0.5 text-[10px] font-semibold rounded bg-[#10B981]/10 text-[#34D399] border border-[#10B981]/35">
                      Direct Hosting — Direct Chaining Enabled
                    </span>
                  )}
                </div>
                {isBehindWaf ? (
                  <div className="tabular-tech text-[#38BDF8]">{currentIps.join(', ')}</div>
                ) : (
                  <div className="divide-y divide-[#1E293B]/75 border border-[#1E293B] rounded-[6px]">
                    {currentIps.map((ip, idx) => (
                      <div key={idx} className="p-2.5 flex flex-wrap items-center justify-between gap-2">
                        <span className="tabular-tech font-bold text-[#38BDF8]">{ip}</span>
                        {onChainToTool && ip && (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => onChainToTool('naabu', ip)}
                              className="px-2 py-1 text-[11px] font-semibold border border-[#1E293B] rounded-[4px] hover:bg-[#162033]/75 inline-flex items-center gap-1"
                            >
                              <span>Naabu</span>
                              <ArrowRight className="w-3 h-3" />
                            </button>
                            <button
                              type="button"
                              onClick={() => onChainToTool('httpx', `http://${ip}`)}
                              className="px-2 py-1 text-[11px] font-semibold border border-[#1E293B] rounded-[4px] hover:bg-[#162033]/75 inline-flex items-center gap-1"
                            >
                              <span>HTTPX</span>
                              <ArrowRight className="w-3 h-3" />
                            </button>
                            <button
                              type="button"
                              onClick={() => onChainToTool('nuclei', `http://${ip}`)}
                              className="px-2 py-1 text-[11px] font-semibold border border-[#EF4444]/35 bg-[#EF4444]/10 text-[#F87171] rounded-[4px] hover:bg-[#EF4444]/25 inline-flex items-center gap-1"
                            >
                              <span>Nuclei</span>
                              <ArrowRight className="w-3 h-3" />
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {verifiedOrigins.length > 0 && (
              <div className="bento-card overflow-hidden">
                <div className="px-4 py-2.5 bg-[#090D16] border-b border-[#1E293B] text-xs font-bold text-white">
                  Verified Origin Servers ({verifiedOrigins.length})
                </div>
                <div className="divide-y divide-[#1E293B]/75">
                  {verifiedOrigins.map((item, idx) => {
                    const ip = asStr(item.origin_ip);
                    const sources = asArray<string>(item.leak_sources);
                    return (
                      <div key={idx} className="p-3.5 text-xs flex flex-wrap items-center justify-between gap-3">
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <span className="tabular-tech text-sm font-bold text-[#F87171]">{ip}</span>
                            <span className="px-2 py-0.5 text-[10px] font-bold rounded bg-[#EF4444]/10 text-[#F87171] border border-[#EF4444]/35">
                              {asStr(item.confidence, 'HIGH')}
                            </span>
                          </div>
                          {asStr(item.evidence) && <div className="text-slate-300">{asStr(item.evidence)}</div>}
                          {sources.length > 0 && (
                            <div className="text-[11px] text-slate-400">
                              Leak Sources: <span className="tabular-tech text-white">{sources.join(', ')}</span>
                            </div>
                          )}
                        </div>
                        {onChainToTool && ip && (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => onChainToTool('naabu', ip)}
                              className="px-2 py-1 text-[11px] font-semibold border border-[#1E293B] rounded-[4px] hover:bg-[#162033]/75 inline-flex items-center gap-1"
                            >
                              <span>Naabu</span>
                              <ArrowRight className="w-3 h-3" />
                            </button>
                            <button
                              type="button"
                              onClick={() => onChainToTool('httpx', `http://${ip}`)}
                              className="px-2 py-1 text-[11px] font-semibold border border-[#1E293B] rounded-[4px] hover:bg-[#162033]/75 inline-flex items-center gap-1"
                            >
                              <span>HTTPX</span>
                              <ArrowRight className="w-3 h-3" />
                            </button>
                            <button
                              type="button"
                              onClick={() => onChainToTool('nuclei', `http://${ip}`)}
                              className="px-2 py-1 text-[11px] font-semibold border border-[#EF4444]/35 bg-[#EF4444]/10 text-[#F87171] rounded-[4px] hover:bg-[#EF4444]/25 inline-flex items-center gap-1"
                            >
                              <span>Nuclei</span>
                              <ArrowRight className="w-3 h-3" />
                            </button>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {candidateEntries.length > 0 && (
              <div className="bento-card overflow-hidden">
                <div className="px-4 py-2.5 bg-[#090D16] border-b border-[#1E293B] text-xs font-bold text-white">
                  Candidate IPs &amp; Passive Leak Attribution ({candidateEntries.length})
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="bg-[#090D16] border-b border-[#1E293B] text-[11px] text-slate-300">
                        <th className="py-2 px-3">Candidate IP</th>
                        <th className="py-2 px-3">Discovery / Leak Sources</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E293B]/75">
                      {candidateEntries.map(([ip, srcs]) => (
                        <tr key={ip} className="hover:bg-[#162033]/75">
                          <td className="py-2 px-3 tabular-tech font-semibold text-white">{ip}</td>
                          <td className="py-2 px-3 tabular-tech text-slate-300">
                            {asArray<string>(srcs).join(', ') || '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        );
      })()}

      {/* 2. SUBFINDER */}
      {tool === 'subfinder' && (() => {
        const details = asArray<Record<string, unknown>>(raw.subdomain_details);
        const fallbackSubs = asArray<string>(raw.subdomains);
        const rows: Array<Record<string, unknown>> =
          details.length > 0
            ? details
            : fallbackSubs.map((h) => ({ host: h, category_label: 'Web', priority: 'normal', dns_status: 'unknown', resolved_ips: [], sources: [] }));
        const q = searchQuery.trim().toLowerCase();
        const filtered = q
          ? rows.filter((r) => asStr(r.host).toLowerCase().includes(q) || asStr(r.category_label).toLowerCase().includes(q))
          : rows;
        const liveHosts = rows
          .filter((r) => asStr(r.dns_status).toLowerCase() === 'live')
          .map((r) => `https://${asStr(r.host)}`);
        const pageSize = 200;
        const totalFiltered = filtered.length;
        const totalPages = Math.max(1, Math.ceil(totalFiltered / pageSize));
        const safePage = Math.min(Math.max(1, subfinderPage), totalPages);
        const startIdx = (safePage - 1) * pageSize;
        const endIdx = Math.min(startIdx + pageSize, totalFiltered);
        const pageRows = filtered.slice(startIdx, endIdx);

        return (
          <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-xs">
              <div className="bento-card p-3">
                <div className="text-slate-400">Valid Subdomains</div>
                <div className="tabular-tech text-xl font-bold text-white mt-0.5">{asNum(raw.subdomains_count, rows.length)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Live DNS</div>
                <div className="tabular-tech text-xl font-bold text-[#34D399] mt-0.5">{asNum(raw.live_count, liveHosts.length)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Unresolved</div>
                <div className="tabular-tech text-xl font-bold text-slate-300 mt-0.5">{asNum(raw.unresolved_count, 0)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">High Priority</div>
                <div className="tabular-tech text-xl font-bold text-[#FB923C] mt-0.5">{asNum(raw.high_priority_count, 0)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Passive Sources</div>
                <div className="tabular-tech text-xl font-bold text-[#38BDF8] mt-0.5">
                  {Object.keys(asRecord(raw.sources_summary)).length}
                </div>
              </div>
            </div>

            <div className="bento-card overflow-hidden">
              <div className="px-4 py-2.5 bg-[#090D16] border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-2">
                <div className="relative flex-1 min-w-[200px] max-w-sm">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2 left-2.5" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter subdomains..."
                    className="w-full pl-8 pr-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
                  />
                </div>
                {onChainToTool && liveHosts.length > 0 && (
                  <button
                    type="button"
                    onClick={() => onChainToTool('httpx', liveHosts.slice(0, 50).join('\n'))}
                    className="px-2.5 py-1 text-xs font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] rounded-[4px] inline-flex items-center gap-1"
                  >
                    <span>Send Live ({Math.min(liveHosts.length, 50)}) to HTTPX</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-[#090D16] border-b border-[#1E293B] text-[11px] text-slate-300">
                      <th className="py-2 px-3">Subdomain</th>
                      <th className="py-2 px-3">Category / Priority</th>
                      <th className="py-2 px-3">DNS &amp; IPs</th>
                      <th className="py-2 px-3">Sources</th>
                      <th className="py-2 px-3 text-center">Chain Tool</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E293B]/75">
                    {pageRows.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-6 text-center text-slate-400">No subdomains discovered.</td>
                      </tr>
                    ) : (
                      pageRows.map((row, idx) => {
                        const host = asStr(row.host);
                        const ips = asArray<string>(row.resolved_ips);
                        const srcs = asArray<string>(row.sources);
                        const isInternal = Boolean(row.is_internal_ip);
                        const dnsSt = asStr(row.dns_status, 'unknown');
                        return (
                          <tr key={`${startIdx + idx}-${host}`} className="hover:bg-[#162033]/75">
                            <td className="py-2 px-3 tabular-tech font-semibold text-white">{host}</td>
                            <td className="py-2 px-3">
                              <span className="px-2 py-0.5 text-[10px] font-semibold rounded border bg-[#090D16] border-[#1E293B]">
                                {asStr(row.category_label || row.category, 'Web')}
                              </span>{' '}
                              <span className={`px-2 py-0.5 text-[10px] font-semibold rounded border ${riskBadgeCls(asStr(row.priority, 'low'))}`}>
                                {asStr(row.priority, 'normal')}
                              </span>
                            </td>
                            <td className="py-2 px-3 tabular-tech">
                              <span className={`px-1.5 py-0.5 text-[10px] font-semibold rounded border ${dnsSt === 'live' ? 'bg-[#10B981]/10 text-[#34D399] border-[#10B981]/35' : 'bg-[#161F33] text-slate-300 border-[#1E293B]'}`}>
                                {dnsSt}
                              </span>{' '}
                              {isInternal && (
                                <span className="px-1.5 py-0.5 text-[10px] font-bold rounded bg-[#EF4444]/20 text-[#F87171] border border-[#EF4444]/35">
                                  Internal DNS Leak
                                </span>
                              )}{' '}
                              <span className="text-slate-300">{ips.join(', ')}</span>
                            </td>
                            <td className="py-2 px-3 tabular-tech text-[11px] text-slate-400">{srcs.slice(0, 4).join(', ') || '—'}</td>
                            <td className="py-2 px-3 text-center">
                              {onChainToTool && (
                                <div className="inline-flex items-center gap-1">
                                  <button
                                    type="button"
                                    onClick={() => onChainToTool('naabu', host)}
                                    className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                  >
                                    Naabu
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => onChainToTool('httpx', `https://${host}`)}
                                    className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                  >
                                    HTTPX
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => onChainToTool('origin', host)}
                                    className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                  >
                                    Origin
                                  </button>
                                </div>
                              )}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
              {totalFiltered > 0 && (
                <div className="px-4 py-2.5 bg-[#090D16] border-t border-[#1E293B] flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="tabular-tech text-slate-300">
                    Showing <strong className="text-white">{startIdx + 1}–{endIdx}</strong> of{' '}
                    <strong className="text-white">{totalFiltered}</strong>
                    {q && totalFiltered !== rows.length ? ` (filtered from ${rows.length})` : ''}
                  </span>
                  {totalPages > 1 && (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={safePage <= 1}
                        onClick={() => setSubfinderPage((p) => Math.max(1, p - 1))}
                        className="px-2.5 py-1 border border-[#1E293B] rounded-[4px] bg-[#0D1321] hover:bg-[#162033] disabled:opacity-40 inline-flex items-center gap-1 font-semibold"
                      >
                        <ChevronLeft className="w-3.5 h-3.5" />
                        <span>Previous</span>
                      </button>
                      <span className="tabular-tech text-slate-300">
                        Page <strong className="text-white">{safePage}</strong> / {totalPages}
                      </span>
                      <button
                        type="button"
                        disabled={safePage >= totalPages}
                        onClick={() => setSubfinderPage((p) => Math.min(totalPages, p + 1))}
                        className="px-2.5 py-1 border border-[#1E293B] rounded-[4px] bg-[#0D1321] hover:bg-[#162033] disabled:opacity-40 inline-flex items-center gap-1 font-semibold"
                      >
                        <span>Next</span>
                        <ChevronRight className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        );
      })()}

      {/* 3. NAABU */}
      {tool === 'naabu' && (() => {
        const details = asArray<Record<string, unknown>>(raw.port_details);
        const fallbackPorts = asArray<string>(raw.open_ports);
        const rows: Array<Record<string, unknown>> =
          details.length > 0
            ? details
            : fallbackPorts.map((ep) => {
                const idx = ep.lastIndexOf(':');
                return {
                  host: idx > 0 ? ep.slice(0, idx) : scan.target,
                  port: idx > 0 ? ep.slice(idx + 1) : ep,
                  protocol: 'tcp',
                  service: 'TCP',
                  category: 'network',
                  risk_level: 'low',
                };
              });
        const webUrls = rows
          .map((r) => asStr(r.web_url))
          .filter(Boolean);
        const webRowsCount = rows.filter((p) => Boolean(p.is_web) || Boolean(asStr(p.web_url))).length;
        const highRiskRowsCount = rows.filter((p) => {
          const r = asStr(p.risk_level).toLowerCase();
          return r === 'high' || r === 'critical';
        }).length;
        const q = searchQuery.trim().toLowerCase();
        const filteredRows = rows.filter((p) => {
          if (naabuFilter === 'web' && !(Boolean(p.is_web) || Boolean(asStr(p.web_url)))) {
            return false;
          }
          if (naabuFilter === 'high') {
            const r = asStr(p.risk_level).toLowerCase();
            if (r !== 'high' && r !== 'critical') return false;
          }
          if (q) {
            const hay = `${asStr(p.host)}:${asStr(p.port)} ${asStr(p.service)} ${asStr(p.ip)} ${asStr(p.exposure_note)} ${asStr(p.category_label)} ${asStr(p.risk_level)}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        });

        return (
          <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-xs">
              <div className="bento-card p-3">
                <div className="text-slate-400">Open Ports</div>
                <div className="tabular-tech text-xl font-bold text-white mt-0.5">{asNum(raw.open_ports_count, rows.length)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Web Ports</div>
                <div className="tabular-tech text-xl font-bold text-[#38BDF8] mt-0.5">{asNum(raw.web_ports_count, webUrls.length)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">High-Risk Exposed</div>
                <div className="tabular-tech text-xl font-bold text-[#F87171] mt-0.5">{asNum(raw.high_risk_ports_count, 0)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Scan Mode</div>
                <div className="tabular-tech text-sm font-bold text-white mt-1">{asStr(raw.ports_mode, 'curated-34')}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Resolved IPs</div>
                <div className="tabular-tech text-xs font-semibold text-slate-200 mt-1 break-all">
                  {asArray<string>(raw.resolved_ips).join(', ') || '—'}
                </div>
              </div>
            </div>

            <div className="bento-card overflow-hidden">
              <div className="px-4 py-2.5 bg-[#090D16] border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-bold text-white">Discovered Open Ports ({rows.length})</span>
                {onChainToTool && webUrls.length > 0 && (
                  <button
                    type="button"
                    onClick={() => onChainToTool('httpx', webUrls.join('\n'))}
                    className="px-2.5 py-1 text-xs font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] rounded-[4px] inline-flex items-center gap-1"
                  >
                    <span>Probe Web URLs ({webUrls.length}) in HTTPX</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
              <div className="px-4 py-2 bg-[#0D1321] border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-2">
                <div className="relative flex-1 min-w-[200px] max-w-sm">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2 left-2.5" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter by port, service, IP, or note..."
                    className="w-full pl-8 pr-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  {(
                    [
                      { id: 'all', label: `All (${rows.length})` },
                      { id: 'web', label: `Web Ports (${webRowsCount})` },
                      { id: 'high', label: `High Risk (${highRiskRowsCount})` },
                    ] as const
                  ).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setNaabuFilter(f.id)}
                      className={`px-2.5 py-1 text-xs font-semibold rounded-[4px] border transition-colors ${
                        naabuFilter === f.id
                          ? 'bg-[#152238] text-white border-[#3B82F6]/50'
                          : 'bg-[#0D1321] text-slate-200 border-[#1E293B] hover:bg-[#162033]/75'
                      }`}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-[#090D16] border-b border-[#1E293B] text-[11px] text-slate-300">
                      <th className="py-2 px-3">Host : Port</th>
                      <th className="py-2 px-3">Service</th>
                      <th className="py-2 px-3">Risk Level</th>
                      <th className="py-2 px-3">IP</th>
                      <th className="py-2 px-3">Exposure Note</th>
                      <th className="py-2 px-3 text-center">Chain</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E293B]/75">
                    {filteredRows.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-6 text-center text-slate-400">
                          {rows.length === 0 ? 'No open ports detected.' : 'No ports match the current filter.'}
                        </td>
                      </tr>
                    ) : (
                      filteredRows.map((p, idx) => {
                        const webUrl = asStr(p.web_url);
                        const risk = asStr(p.risk_level, 'low');
                        return (
                          <tr key={idx} className="hover:bg-[#162033]/75">
                            <td className="py-2 px-3 tabular-tech font-semibold text-white">
                              {asStr(p.host)}:{asStr(p.port)}/{asStr(p.protocol, 'tcp')}
                            </td>
                            <td className="py-2 px-3 font-medium">{asStr(p.service)}</td>
                            <td className="py-2 px-3">
                              <span className={`px-2 py-0.5 text-[10px] font-bold uppercase rounded border ${riskBadgeCls(risk)}`}>
                                {risk}
                              </span>
                            </td>
                            <td className="py-2 px-3 tabular-tech text-slate-300">{asStr(p.ip, '—')}</td>
                            <td className="py-2 px-3 text-slate-300">{asStr(p.exposure_note, '—')}</td>
                            <td className="py-2 px-3 text-center">
                              {onChainToTool && webUrl ? (
                                <button
                                  type="button"
                                  onClick={() => onChainToTool('httpx', webUrl)}
                                  className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                >
                                  HTTPX →
                                </button>
                              ) : (
                                <span className="text-slate-400">—</span>
                              )}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        );
      })()}

      {/* 4. HTTPX */}
      {tool === 'httpx' && (() => {
        const webTargets = asArray<Record<string, unknown>>(raw.web_targets);
        const fallbackUrls = asArray<string>(raw.active_urls);
        const rows: Array<Record<string, unknown>> =
          webTargets.length > 0 ? webTargets : fallbackUrls.map((u) => ({ url: u }));

        const getCode = (w: Record<string, unknown>) => {
          const n = Number(w.status_code);
          return Number.isFinite(n) && n > 0 ? n : 0;
        };
        const isHttpsRow = (w: Record<string, unknown>) => {
          const u = asStr(w.url).toLowerCase();
          return u.startsWith('https://') || asStr(w.scheme).toLowerCase() === 'https';
        };
        const hasMissingHdrs = (w: Record<string, unknown>) => {
          const sec = asRecord(w.security_headers);
          return Boolean(sec.evaluated) && asArray<string>(sec.missing).length > 0;
        };

        const cnt2xx = rows.filter((w) => {
          const sc = getCode(w);
          return sc >= 200 && sc < 300;
        }).length;
        const cnt3xx = rows.filter((w) => {
          const sc = getCode(w);
          return sc >= 300 && sc < 400;
        }).length;
        const cnt4xx5xx = rows.filter((w) => getCode(w) >= 400).length;
        const cntHttps = rows.filter(isHttpsRow).length;
        const cntMissing = rows.filter(hasMissingHdrs).length;

        const q = searchQuery.trim().toLowerCase();
        const filteredRows = rows.filter((w) => {
          const sc = getCode(w);
          if (httpxFilter === '2xx' && !(sc >= 200 && sc < 300)) return false;
          if (httpxFilter === '3xx' && !(sc >= 300 && sc < 400)) return false;
          if (httpxFilter === '4xx5xx' && sc < 400) return false;
          if (httpxFilter === 'https' && !isHttpsRow(w)) return false;
          if (httpxFilter === 'missing' && !hasMissingHdrs(w)) return false;
          if (q) {
            const tech = asArray<string>(w.tech || w.technologies).join(' ');
            const hay = `${asStr(w.url)} ${asStr(w.redirect_url)} ${asStr(w.final_url)} ${asStr(w.title)} ${asStr(w.webserver)} ${tech} ${asStr(w.host_ip)} ${asStr(w.cdn_name)} ${sc}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        });

        const statusBadgeCls = (sc: number) => {
          if (sc >= 200 && sc < 300) return 'bg-[#10B981]/10 text-[#34D399] border-[#10B981]/35';
          if (sc >= 300 && sc < 400) return 'bg-[#EAB308]/10 text-[#FACC15] border-[#EAB308]/35';
          if (sc >= 400) return 'bg-[#EF4444]/10 text-[#F87171] border-[#EF4444]/35';
          return 'bg-[#161F33] text-slate-300 border-[#1E293B]';
        };

        return (
          <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-xs">
              <div className="bento-card p-3">
                <div className="text-slate-400">Input Targets</div>
                <div className="tabular-tech text-xl font-bold text-white mt-0.5">{asNum(raw.input_targets_count, rows.length)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Live Web URLs</div>
                <div className="tabular-tech text-xl font-bold text-[#34D399] mt-0.5">{asNum(raw.total_active_urls, rows.length)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">CDN Detected</div>
                <div className="tabular-tech text-xl font-bold text-[#38BDF8] mt-0.5">{asNum(raw.cdn_detected_count, 0)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Missing Sec Headers</div>
                <div className="tabular-tech text-xl font-bold text-[#FB923C] mt-0.5">{asNum(raw.missing_security_headers_count, 0)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Protocol Mismatch</div>
                <div className="tabular-tech text-xl font-bold text-[#FACC15] mt-0.5">{asNum(raw.protocol_mismatch_count, 0)}</div>
              </div>
            </div>

            <div className="bento-card overflow-hidden">
              <div className="px-4 py-2.5 bg-[#090D16] border-b border-[#1E293B] text-xs font-bold text-white">
                Live Web Services, OWASP Security Headers &amp; TLS ({rows.length})
              </div>
              <div className="px-4 py-2 bg-[#0D1321] border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-2">
                <div className="relative flex-1 min-w-[200px] max-w-sm">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2 left-2.5" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter by URL, title, tech, server, or IP..."
                    className="w-full pl-8 pr-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  {(
                    [
                      { id: 'all', label: `All (${rows.length})` },
                      { id: '2xx', label: `2xx (${cnt2xx})` },
                      { id: '3xx', label: `3xx (${cnt3xx})` },
                      { id: '4xx5xx', label: `4xx/5xx (${cnt4xx5xx})` },
                      { id: 'https', label: `HTTPS (${cntHttps})` },
                      { id: 'missing', label: `Missing Headers (${cntMissing})` },
                    ] as const
                  ).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setHttpxFilter(f.id)}
                      className={`px-2.5 py-1 text-xs font-semibold rounded-[4px] border transition-colors ${
                        httpxFilter === f.id
                          ? 'bg-[#152238] text-white border-[#3B82F6]/50'
                          : 'bg-[#0D1321] text-slate-200 border-[#1E293B] hover:bg-[#162033]/75'
                      }`}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-[#090D16] border-b border-[#1E293B] text-[11px] text-slate-300">
                      <th className="py-2 px-3">Live URL</th>
                      <th className="py-2 px-3">Status / Title</th>
                      <th className="py-2 px-3">Tech &amp; Server</th>
                      <th className="py-2 px-3">OWASP Headers</th>
                      <th className="py-2 px-3">TLS / IP</th>
                      <th className="py-2 px-3 text-center">Chain Tool</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E293B]/75">
                    {filteredRows.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-6 text-center text-slate-400">
                          {rows.length === 0 ? 'No live web services responded.' : 'No live web services match the current filter.'}
                        </td>
                      </tr>
                    ) : (
                      filteredRows.map((w, idx) => {
                        const url = asStr(w.url);
                        const sc = getCode(w);
                        const sec = asRecord(w.security_headers);
                        const tls = asRecord(w.tls_summary);
                        const tech = asArray<string>(w.tech || w.technologies);
                        const missingHdrs = asArray<string>(sec.missing);
                        const rawRedirect = asStr(w.redirect_url) || (asStr(w.final_url) && asStr(w.final_url) !== url ? asStr(w.final_url) : '') || asStr(w.location);
                        const redirectDest = rawRedirect && rawRedirect !== url ? rawRedirect : '';
                        const chainCodes = asArray<number | string>(w.chain_status_codes).map(String).filter(Boolean);
                        const isRedirectResp = Boolean(w.is_redirect_response || sec.is_redirect_response || (sc >= 300 && sc < 400));
                        const contentLen = typeof w.content_length === 'number' && Number.isFinite(w.content_length) ? w.content_length : null;
                        const tlsIssuer = asStr(tls.issuer_org);
                        const tlsWarnings = asArray<string>(tls.warnings);
                        return (
                          <tr key={idx} className="hover:bg-[#162033]/75">
                            <td className="py-2 px-3 break-all">
                              <div className="tabular-tech font-semibold text-[#38BDF8]">{url}</div>
                              {redirectDest && (
                                <div className="tabular-tech text-[11px] text-[#FACC15] mt-0.5">
                                  ↪ {redirectDest}
                                </div>
                              )}
                              {contentLen !== null && (
                                <div className="tabular-tech text-[10px] text-slate-400 mt-0.5">
                                  {contentLen.toLocaleString()} B
                                </div>
                              )}
                            </td>
                            <td className="py-2 px-3">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className={`tabular-tech px-1.5 py-0.5 text-[11px] font-bold rounded border ${statusBadgeCls(sc)}`}>
                                  {sc > 0 ? sc : '—'}
                                </span>
                                {chainCodes.length > 1 && (
                                  <span className="tabular-tech text-[10px] text-slate-400">
                                    {chainCodes.join(' → ')}
                                  </span>
                                )}
                              </div>
                              {asStr(w.title) && (
                                <div dir="auto" className="text-[11px] text-slate-300 truncate max-w-[220px] mt-0.5">
                                  {asStr(w.title)}
                                </div>
                              )}
                            </td>
                            <td className="py-2 px-3 text-[11px]">
                              {asStr(w.webserver) && <div className="font-semibold text-white">{asStr(w.webserver)}</div>}
                              <div className="text-slate-400">{tech.slice(0, 5).join(', ') || '—'}</div>
                            </td>
                            <td className="py-2 px-3">
                              {sec.evaluated && asStr(sec.grade) ? (
                                <div className="space-y-0.5">
                                  <span className={`px-2 py-0.5 text-[10px] font-bold rounded border tabular-tech ${secGradeCls(asStr(sec.grade))}`}>
                                    Grade {asStr(sec.grade)} ({asNum(sec.score, 0)}%)
                                  </span>
                                  {missingHdrs.length > 0 ? (
                                    <div className="text-[10px] text-slate-400" title={missingHdrs.join(', ')}>
                                      Missing: {missingHdrs.slice(0, 3).join(', ')}
                                      {missingHdrs.length > 3 ? ` +${missingHdrs.length - 3}` : ''}
                                    </div>
                                  ) : (
                                    <div className="text-[10px] text-[#34D399]">All core headers present</div>
                                  )}
                                  {isRedirectResp && (
                                    <div className="text-[10px] text-[#FACC15]">
                                      ↪ 3xx redirect — probe final target for full grade
                                    </div>
                                  )}
                                </div>
                              ) : (
                                <span className="text-slate-400">—</span>
                              )}
                            </td>
                            <td className="py-2 px-3 tabular-tech text-[11px]">
                              {asStr(tls.tls_version) && (
                                <div
                                  className="font-semibold text-white"
                                  title={asStr(tls.cipher) ? `Cipher: ${asStr(tls.cipher)}` : undefined}
                                >
                                  {asStr(tls.tls_version)}
                                  {tlsIssuer ? ` (${tlsIssuer})` : tls.cipher ? ` • ${asStr(tls.cipher)}` : ''}
                                </div>
                              )}
                              {tlsWarnings.length > 0 && (
                                <div dir="auto" className="text-[10px] text-[#F87171]">
                                  {tlsWarnings.join(' • ')}
                                </div>
                              )}
                              <div className="text-slate-400">
                                {asStr(w.host_ip, '—')}
                                {asStr(w.cdn_name) ? ` (${asStr(w.cdn_name)})` : ''}
                              </div>
                            </td>
                            <td className="py-2 px-3 text-center">
                              {onChainToTool && (
                                <div className="inline-flex items-center gap-1">
                                  <button
                                    type="button"
                                    onClick={() => onChainToTool('kiterunner', url)}
                                    className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                  >
                                    KR
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => onChainToTool('wapiti', url)}
                                    className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                  >
                                    Wapiti
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => onChainToTool('nuclei', url)}
                                    className="px-2 py-0.5 text-[10px] font-semibold border border-[#EF4444]/35 bg-[#EF4444]/10 text-[#F87171] rounded hover:bg-[#EF4444]/25"
                                  >
                                    Nuclei
                                  </button>
                                </div>
                              )}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        );
      })()}

      {/* 5. KITERUNNER */}
      {tool === 'kiterunner' && (() => {
        const eps = asArray<Record<string, unknown>>(raw.api_endpoints);
        const fStats = asRecord(raw.filter_stats);
        const diagCat = asStr(raw.filter_diagnosis_category || fStats.diagnosis_category);
        const resolvedOriginUrl = asStr(raw.target_url);
        const showOriginBadge = Boolean(
          resolvedOriginUrl && resolvedOriginUrl.replace(/\/+$/, '') !== scan.target.replace(/\/+$/, '')
        );
        const spaFilteredCount = asNum(fStats.wildcard_filtered, 0);
        const rootFilteredCount = asNum(fStats.root_path_filtered, 0);
        const canaryFilteredCount = asNum(fStats.canary_filtered, 0);
        const redirectFilteredCount = asNum(fStats.redirect_filtered, 0);

        const getCode = (ep: Record<string, unknown>) => {
          const n = Number(ep.status_code);
          return Number.isFinite(n) && n > 0 ? n : 0;
        };
        const isSensitiveEp = (ep: Record<string, unknown>) => {
          const r = asStr(ep.risk_level).toLowerCase();
          return (
            r === 'critical' ||
            r === 'high' ||
            Boolean(ep.is_swagger_or_doc) ||
            Boolean(ep.is_auth_endpoint) ||
            Boolean(ep.is_actuator)
          );
        };
        const isWriteMethod = (ep: Record<string, unknown>) => {
          const m = asStr(ep.method, 'GET').toUpperCase();
          return m === 'POST' || m === 'PUT' || m === 'PATCH' || m === 'DELETE';
        };

        const cntSensitive = eps.filter(isSensitiveEp).length;
        const cnt2xx = eps.filter((ep) => {
          const sc = getCode(ep);
          return sc >= 200 && sc < 300;
        }).length;
        const cnt401403 = eps.filter((ep) => {
          const sc = getCode(ep);
          return sc === 401 || sc === 403;
        }).length;
        const cntWrite = eps.filter(isWriteMethod).length;

        const q = searchQuery.trim().toLowerCase();
        const filteredEps = eps.filter((ep) => {
          const sc = getCode(ep);
          if (krFilter === 'sensitive' && !isSensitiveEp(ep)) return false;
          if (krFilter === '2xx' && !(sc >= 200 && sc < 300)) return false;
          if (krFilter === '401403' && !(sc === 401 || sc === 403)) return false;
          if (krFilter === 'write' && !isWriteMethod(ep)) return false;
          if (q) {
            const hay = `${asStr(ep.method)} ${asStr(ep.url || ep.path)} ${sc} ${asStr(ep.category)} ${asStr(ep.category_label)} ${asStr(ep.risk_level)} ${asStr(ep.security_note)}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        });

        const krStatusCls = (sc: number) => {
          if (sc >= 200 && sc < 300) return 'bg-[#10B981]/10 text-[#34D399] border-[#10B981]/35';
          if (sc === 401 || sc === 403) return 'bg-[#F97316]/10 text-[#FB923C] border-[#F97316]/35';
          if (sc >= 300 && sc < 400) return 'bg-[#EAB308]/10 text-[#FACC15] border-[#EAB308]/35';
          if (sc >= 400) return 'bg-[#EF4444]/10 text-[#F87171] border-[#EF4444]/35';
          return 'bg-[#161F33] text-slate-300 border-[#1E293B]';
        };

        const krMethodCls = (m: string) => {
          if (m === 'POST' || m === 'PUT' || m === 'PATCH' || m === 'DELETE') {
            return 'bg-[#EAB308]/10 text-[#FACC15] border border-[#EAB308]/35';
          }
          return 'bg-[#152238] text-sky-300 border border-[#3B82F6]/50';
        };

        return (
          <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-6 gap-2.5 text-xs">
              <div className="bento-card p-3">
                <div className="text-slate-400">API Endpoints</div>
                <div className="tabular-tech text-xl font-bold text-white mt-0.5">{asNum(raw.total_api_endpoints, eps.length)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Sensitive</div>
                <div className="tabular-tech text-xl font-bold text-[#F87171] mt-0.5">{asNum(raw.sensitive_endpoints_count, cntSensitive)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Swagger / Docs</div>
                <div className="tabular-tech text-xl font-bold text-[#38BDF8] mt-0.5">{asNum(raw.swagger_count, 0)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Auth Routes</div>
                <div className="tabular-tech text-xl font-bold text-[#FB923C] mt-0.5">{asNum(raw.auth_count, 0)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Actuator</div>
                <div className="tabular-tech text-xl font-bold text-[#FACC15] mt-0.5">{asNum(raw.actuator_count, 0)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">WAF / 429 Filtered</div>
                <div className="tabular-tech text-xl font-bold text-slate-300 mt-0.5">
                  {asNum(fStats.waf_block_filtered, 0) + asNum(fStats.rate_limit_filtered, 0)}
                </div>
              </div>
            </div>

            {diagCat && (
              <div className="bento-card p-3 text-xs flex flex-wrap items-center justify-between gap-2">
                <span className="flex flex-wrap items-center gap-1.5">
                  <span>
                    Filter Diagnosis: <strong className="tabular-tech text-white">{diagCat}</strong>
                  </span>
                  {asStr(raw.wordlist) && <span className="text-slate-400">• Wordlist: <span className="tabular-tech">{asStr(raw.wordlist)}</span></span>}
                  {showOriginBadge && (
                    <span className="text-slate-400">
                      • Origin: <strong className="tabular-tech text-[#38BDF8]">{resolvedOriginUrl}</strong>
                    </span>
                  )}
                </span>
                <span className="tabular-tech text-slate-400">
                  Raw Events: {asNum(raw.raw_event_count, 0)} • Duplicates: {asNum(raw.duplicate_count, 0)} • SPA/Wildcard: {spaFilteredCount}
                  {rootFilteredCount > 0 ? ` • Root(/): ${rootFilteredCount}` : ''}
                  {canaryFilteredCount > 0 ? ` • Canary: ${canaryFilteredCount}` : ''}
                  {redirectFilteredCount > 0 ? ` • Redirects: ${redirectFilteredCount}` : ''}
                </span>
              </div>
            )}

            <div className="bento-card overflow-hidden">
              <div className="px-4 py-2.5 bg-[#090D16] border-b border-[#1E293B] text-xs font-bold text-white">
                Discovered API Routes ({eps.length})
              </div>
              <div className="px-4 py-2 bg-[#0D1321] border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-2">
                <div className="relative flex-1 min-w-[200px] max-w-sm">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2 left-2.5" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter by path, method, category, or status..."
                    className="w-full pl-8 pr-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  {(
                    [
                      { id: 'all', label: `All (${eps.length})` },
                      { id: 'sensitive', label: `Sensitive / High (${cntSensitive})` },
                      { id: '2xx', label: `2xx (${cnt2xx})` },
                      { id: '401403', label: `401/403 (${cnt401403})` },
                      { id: 'write', label: `POST/PUT/DEL (${cntWrite})` },
                    ] as const
                  ).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setKrFilter(f.id)}
                      className={`px-2.5 py-1 text-xs font-semibold rounded-[4px] border transition-colors ${
                        krFilter === f.id
                          ? 'bg-[#152238] text-white border-[#3B82F6]/50'
                          : 'bg-[#0D1321] text-slate-200 border-[#1E293B] hover:bg-[#162033]/75'
                      }`}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-[#090D16] border-b border-[#1E293B] text-[11px] text-slate-300">
                      <th className="py-2 px-3">Method</th>
                      <th className="py-2 px-3">Endpoint / URL</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 px-3">Size</th>
                      <th className="py-2 px-3">Sensitivity &amp; Security Note</th>
                      <th className="py-2 px-3 text-center">PoC / Chain</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E293B]/75">
                    {filteredEps.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-6 text-center text-slate-400">
                          {eps.length === 0 ? 'No exposed API routes discovered.' : 'No API routes match the current filter.'}
                        </td>
                      </tr>
                    ) : (
                      filteredEps.map((ep, idx) => {
                        const url = asStr(ep.url || ep.path);
                        const method = asStr(ep.method, 'GET').toUpperCase();
                        const sc = getCode(ep);
                        const risk = asStr(ep.risk_level, 'low').toLowerCase();
                        const catLabel = asStr(ep.category_label || ep.category, 'API Route');
                        const secNote = asStr(ep.security_note);
                        const curlCmd = asStr(ep.curl_command) || buildCurlFallback(url, method);
                        return (
                          <tr key={idx} className="hover:bg-[#162033]/75">
                            <td className="py-2 px-3">
                              <span className={`tabular-tech px-2 py-0.5 text-[10px] font-bold rounded ${krMethodCls(method)}`}>
                                {method}
                              </span>
                            </td>
                            <td className="py-2 px-3 tabular-tech text-[#38BDF8] break-all">{url}</td>
                            <td className="py-2 px-3">
                              <span className={`tabular-tech px-1.5 py-0.5 text-[11px] font-bold rounded border ${krStatusCls(sc)}`}>
                                {sc > 0 ? sc : '—'}
                              </span>
                            </td>
                            <td className="py-2 px-3 tabular-tech text-slate-300">{asNum(ep.content_length ?? ep.length, 0)} B</td>
                            <td className="py-2 px-3">
                              <div className="flex flex-wrap items-center gap-1">
                                <span className={`px-2 py-0.5 text-[10px] font-bold uppercase rounded border ${riskBadgeCls(risk)}`}>
                                  {risk}
                                </span>
                                <span dir="auto" className="px-2 py-0.5 text-[10px] font-semibold rounded border bg-[#090D16] border-[#1E293B] text-white">
                                  {catLabel}
                                </span>
                                {Boolean(ep.is_swagger_or_doc) && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-bold rounded bg-[#152238] text-[#38BDF8] border border-[#3B82F6]/35">
                                    Swagger/Docs
                                  </span>
                                )}
                                {Boolean(ep.is_auth_endpoint) && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-bold rounded bg-[#F97316]/10 text-[#FB923C] border border-[#F97316]/35">
                                    Auth
                                  </span>
                                )}
                                {Boolean(ep.is_actuator) && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-bold rounded bg-[#EF4444]/10 text-[#F87171] border border-[#EF4444]/35">
                                    Actuator
                                  </span>
                                )}
                              </div>
                              {secNote && (
                                <div dir="auto" className="text-[11px] text-slate-300 mt-1">
                                  {secNote}
                                </div>
                              )}
                            </td>
                            <td className="py-2 px-3 text-center">
                              <div className="inline-flex flex-wrap items-center justify-center gap-1">
                                <button
                                  type="button"
                                  onClick={() => copyText(`kr-${idx}`, curlCmd)}
                                  className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033] inline-flex items-center gap-1"
                                  title={curlCmd}
                                >
                                  <Terminal className="w-3 h-3" />
                                  <span>{copiedKey === `kr-${idx}` ? 'Copied' : 'curl'}</span>
                                </button>
                                {onChainToTool && url.startsWith('http') && (
                                  <>
                                    <button
                                      type="button"
                                      onClick={() => onChainToTool('httpx', url)}
                                      className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                    >
                                      HTTPX
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => onChainToTool('wapiti', url)}
                                      className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                    >
                                      Wapiti
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => onChainToTool('nuclei', url)}
                                      className="px-2 py-0.5 text-[10px] font-semibold border border-[#EF4444]/35 bg-[#EF4444]/10 text-[#F87171] rounded hover:bg-[#EF4444]/25"
                                    >
                                      Nuclei
                                    </button>
                                  </>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        );
      })()}

      {/* 6. WAPITI */}
      {tool === 'wapiti' && (() => {
        const findings = asArray<Record<string, unknown>>(raw.findings);
        const anomalies = asArray<Record<string, unknown>>(raw.anomalies);
        const additionals = asArray<Record<string, unknown>>(raw.additionals);
        const mods = asArray<string>(raw.modules_executed);

        const cntCritHigh = findings.filter((f) => {
          const s = normalizeSev(f.severity);
          return s === 'critical' || s === 'high';
        }).length;
        const cntMed = findings.filter((f) => normalizeSev(f.severity) === 'medium').length;
        const cntLow = findings.filter((f) => normalizeSev(f.severity) === 'low').length;
        const cntInfo = findings.filter((f) => {
          const s = normalizeSev(f.severity);
          return s === 'info' || s === 'unknown';
        }).length;

        const q = searchQuery.trim().toLowerCase();
        const filteredFindings = findings.filter((f) => {
          const s = normalizeSev(f.severity);
          if (wapitiFilter === 'crit_high' && s !== 'critical' && s !== 'high') return false;
          if (wapitiFilter === 'medium' && s !== 'medium') return false;
          if (wapitiFilter === 'low' && s !== 'low') return false;
          if (wapitiFilter === 'info' && s !== 'info' && s !== 'unknown') return false;
          if (q) {
            const hay = `${asStr(f.title || f.name || f.category)} ${asStr(f.info || f.description)} ${asStr(f.url)} ${asStr(f.parameter)} ${asStr(f.cwe_id)} ${asStr(f.owasp_category)} ${asStr(f.remediation || f.solution)}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        });

        return (
          <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-6 gap-2.5 text-xs">
              <div className="bento-card p-3">
                <div className="text-slate-400">Profile</div>
                <div className="tabular-tech text-sm font-bold uppercase text-[#38BDF8] mt-1">{asStr(raw.profile, 'safe')}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Crawled Pages</div>
                <div className="tabular-tech text-xl font-bold text-white mt-0.5">{asNum(raw.crawled_pages, 0)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Findings</div>
                <div className="tabular-tech text-xl font-bold text-[#F87171] mt-0.5">{findings.length}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Anomalies</div>
                <div className="tabular-tech text-xl font-bold text-[#FACC15] mt-0.5">{asNum(raw.anomalies_count, anomalies.length)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Additionals</div>
                <div className="tabular-tech text-xl font-bold text-[#38BDF8] mt-0.5">{asNum(raw.additionals_count, additionals.length)}</div>
              </div>
              <div className="bento-card p-3">
                <div className="text-slate-400">Duration</div>
                <div className="tabular-tech text-sm font-bold text-white mt-1">
                  {asNum(raw.execution_duration_seconds, 0).toFixed(1)}s
                </div>
              </div>
            </div>

            {mods.length > 0 && (
              <div className="bento-card p-3 text-xs">
                <strong className="text-white">Modules Executed ({mods.length}):</strong>{' '}
                <span className="tabular-tech text-slate-300">{mods.join(', ')}</span>
              </div>
            )}

            <div className="bento-card overflow-hidden">
              <div className="px-4 py-2.5 bg-[#090D16] border-b border-[#1E293B] text-xs font-bold text-white">
                Wapiti DAST Findings ({findings.length})
              </div>
              <div className="px-4 py-2 bg-[#0D1321] border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-2">
                <div className="relative flex-1 min-w-[200px] max-w-sm">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2 left-2.5" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter by vulnerability, URL, parameter, CWE, or OWASP..."
                    className="w-full pl-8 pr-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  {(
                    [
                      { id: 'all', label: `All (${findings.length})` },
                      { id: 'crit_high', label: `Critical / High (${cntCritHigh})` },
                      { id: 'medium', label: `Medium (${cntMed})` },
                      { id: 'low', label: `Low (${cntLow})` },
                      { id: 'info', label: `Info (${cntInfo})` },
                    ] as const
                  ).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setWapitiFilter(f.id)}
                      className={`px-2.5 py-1 text-xs font-semibold rounded-[4px] border transition-colors ${
                        wapitiFilter === f.id
                          ? 'bg-[#152238] text-white border-[#3B82F6]/50'
                          : 'bg-[#0D1321] text-slate-200 border-[#1E293B] hover:bg-[#162033]/75'
                      }`}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-[#090D16] border-b border-[#1E293B] text-[11px] text-slate-300">
                      <th className="py-2 px-3">Severity</th>
                      <th className="py-2 px-3">Vulnerability</th>
                      <th className="py-2 px-3">URL &amp; Parameter</th>
                      <th className="py-2 px-3">CWE / OWASP / WSTG</th>
                      <th className="py-2 px-3">Remediation</th>
                      <th className="py-2 px-3 text-center">PoC / Chain</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E293B]/75">
                    {filteredFindings.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-6 text-center text-slate-400">
                          {findings.length === 0
                            ? asNum(raw.crawled_pages, 0) === 0 ||
                              asStr(raw.diagnosis_status) === 'zero_pages_crawled' ||
                              asStr(raw.diagnosis_status) === 'dns_unresolved'
                              ? 'Inconclusive: 0 pages crawled — target may be unreachable, blocked by WAF/Anti-Bot, or failed DNS resolution.'
                              : 'No DAST vulnerabilities detected across crawled pages.'
                            : 'No findings match the current filter.'}
                        </td>
                      </tr>
                    ) : (
                      filteredFindings.map((f, idx) => {
                        const fUrl = asStr(f.url);
                        const rem = asStr(f.remediation || f.solution);
                        const fMethod = asStr(f.method, 'GET').toUpperCase();
                        const wpLvl =
                          f.wapiti_level !== undefined && f.wapiti_level !== null && String(f.wapiti_level) !== ''
                            ? `L${String(f.wapiti_level)}`
                            : '';
                        const wpMod = asStr(f.wapiti_module || asRecord(f.source_evidence).module);
                        const wpWstg = asArray<string>(f.wapiti_wstg || asRecord(f.source_evidence).wstg);
                        const cweVal = asStr(f.cwe_id);
                        const owaspVal = asStr(f.owasp_category);
                        const hasClassification = Boolean(cweVal || owaspVal || wpMod || wpWstg.length > 0);
                        const curlCmd = asStr(f.curl_command) || buildCurlFallback(fUrl, fMethod);
                        return (
                          <tr key={idx} className="hover:bg-[#162033]/75">
                            <td className="py-2 px-3">
                              <div className="space-y-1">
                                <SeverityBadge severity={normalizeSev(f.severity)} />
                                <div className="flex flex-wrap items-center gap-1">
                                  {wpLvl && (
                                    <span className="tabular-tech px-1.5 py-0.5 text-[10px] font-semibold rounded bg-[#161F33] border border-[#1E293B] text-slate-200">
                                      {wpLvl}
                                    </span>
                                  )}
                                  <span className="tabular-tech px-1.5 py-0.5 text-[10px] font-semibold rounded bg-[#161F33] border border-[#1E293B] text-slate-200">
                                    {fMethod}
                                  </span>
                                </div>
                              </div>
                            </td>
                            <td className="py-2 px-3">
                              <div className="font-semibold text-white">{asStr(f.title || f.name || f.category)}</div>
                              {asStr(f.info || f.description) && (
                                <div dir="auto" className="text-[11px] text-slate-400 line-clamp-2">{asStr(f.info || f.description)}</div>
                              )}
                            </td>
                            <td className="py-2 px-3 tabular-tech">
                              <div className="text-[#38BDF8] break-all">{fUrl}</div>
                              {asStr(f.parameter) && (
                                <div className="text-[10px] text-slate-400">
                                  {fMethod} • param: <strong>{asStr(f.parameter)}</strong>
                                </div>
                              )}
                            </td>
                            <td className="py-2 px-3 text-[11px] tabular-tech text-slate-300">
                              {hasClassification ? (
                                <div className="space-y-1">
                                  {cweVal && <div className="font-semibold text-white">{cweVal}</div>}
                                  {owaspVal && <div className="text-slate-400">{owaspVal}</div>}
                                  <div className="flex flex-wrap items-center gap-1">
                                    {wpMod && (
                                      <span className="px-1.5 py-0.5 text-[10px] font-semibold uppercase rounded bg-[#161F33] border border-[#1E293B] text-slate-200">
                                        {wpMod}
                                      </span>
                                    )}
                                    {wpWstg.slice(0, 3).map((tag) => (
                                      <span
                                        key={tag}
                                        className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-[#EAB308]/10 text-[#FDE68A] border border-[#EAB308]/35"
                                      >
                                        {tag}
                                      </span>
                                    ))}
                                    {wpWstg.length > 3 && (
                                      <span className="text-[10px] text-slate-400">+{wpWstg.length - 3}</span>
                                    )}
                                  </div>
                                </div>
                              ) : (
                                <span className="text-slate-400">—</span>
                              )}
                            </td>
                            <td className="py-2 px-3 text-[11px] text-slate-300 max-w-[240px]">
                              {rem ? (
                                <div dir="auto" className="line-clamp-3" title={rem}>
                                  {rem}
                                </div>
                              ) : (
                                <span className="text-slate-400">—</span>
                              )}
                            </td>
                            <td className="py-2 px-3 text-center">
                              <div className="inline-flex flex-wrap items-center justify-center gap-1">
                                <button
                                  type="button"
                                  onClick={() => copyText(`wp-${idx}`, curlCmd)}
                                  className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033] inline-flex items-center gap-1"
                                  title={curlCmd}
                                >
                                  <Terminal className="w-3 h-3" />
                                  <span>{copiedKey === `wp-${idx}` ? 'Copied' : 'curl'}</span>
                                </button>
                                {onChainToTool && fUrl.startsWith('http') && (
                                  <>
                                    <button
                                      type="button"
                                      onClick={() => onChainToTool('httpx', fUrl)}
                                      className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                    >
                                      HTTPX
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => onChainToTool('kiterunner', fUrl)}
                                      className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                    >
                                      KR
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => onChainToTool('nuclei', fUrl)}
                                      className="px-2 py-0.5 text-[10px] font-semibold border border-[#EF4444]/35 bg-[#EF4444]/10 text-[#F87171] rounded hover:bg-[#EF4444]/25"
                                    >
                                      Nuclei
                                    </button>
                                  </>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {anomalies.length > 0 && (
              <div className="bento-card p-3 space-y-2 text-xs">
                <button
                  type="button"
                  onClick={() => setShowAnomalies((s) => !s)}
                  className="w-full flex items-center justify-between font-bold text-[#FDE68A]"
                >
                  <span>Wapiti Anomalies ({anomalies.length})</span>
                  <span>{showAnomalies ? 'Hide' : 'Show'}</span>
                </button>
                {showAnomalies && (
                  <div className="divide-y divide-[#1E293B]/75 border-t border-[#1E293B] pt-2">
                    {anomalies.map((a, i) => (
                      <div key={i} className="py-1.5">
                        <strong className="text-white">{asStr(a.category || a.name, 'Anomaly')}</strong>:{' '}
                        <span className="text-slate-300">{asStr(a.info || a.description)}</span>{' '}
                        {asStr(a.url) && <span className="tabular-tech text-[#38BDF8]">({asStr(a.url)})</span>}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {additionals.length > 0 && (
              <div className="bento-card p-3 space-y-2 text-xs">
                <button
                  type="button"
                  onClick={() => setShowAdditionals((s) => !s)}
                  className="w-full flex items-center justify-between font-bold text-white"
                >
                  <span>Wapiti Additional Observations ({additionals.length})</span>
                  <span>{showAdditionals ? 'Hide' : 'Show'}</span>
                </button>
                {showAdditionals && (
                  <div className="divide-y divide-[#1E293B]/75 border-t border-[#1E293B] pt-2">
                    {additionals.map((a, i) => (
                      <div key={i} className="py-1.5">
                        <strong className="text-white">{asStr(a.category || a.name, 'Additional')}</strong>:{' '}
                        <span className="text-slate-300">{asStr(a.info || a.description)}</span>{' '}
                        {asStr(a.url) && <span className="tabular-tech text-[#38BDF8]">({asStr(a.url)})</span>}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })()}

      {/* 7. NUCLEI */}
      {tool === 'nuclei' && (() => {
        const lc = asRecord(raw.template_lifecycle);
        const findings = asArray<Record<string, unknown>>(raw.findings);
        const lifecycleItems = [
          { key: 'selected', label: 'Selected', cls: 'bg-[#090D16] text-white border-[#1E293B]' },
          { key: 'compatible', label: 'Compatible', cls: 'bg-[#152238] text-[#38BDF8] border-[#3B82F6]/35' },
          { key: 'ready', label: 'Ready', cls: 'bg-[#10B981]/10 text-[#34D399] border-[#10B981]/35' },
          { key: 'dispatched', label: 'Dispatched', cls: 'bg-indigo-500/15 text-indigo-300 border-indigo-400/35' },
          { key: 'executed', label: 'Executed', cls: 'bg-[#152238] text-white border-[#3B82F6]/50' },
          { key: 'failed', label: 'Failed', cls: 'bg-[#EF4444]/10 text-[#F87171] border-[#EF4444]/35' },
          { key: 'with_findings', label: 'With Findings', cls: 'bg-[#EAB308]/10 text-[#FDE68A] border-[#EAB308]/35' },
        ];

        const getNucSev = (f: Record<string, unknown>) => normalizeSev(f.effective_severity || f.severity);
        const cntCritHigh = findings.filter((f) => {
          const s = getNucSev(f);
          return s === 'critical' || s === 'high';
        }).length;
        const cntMed = findings.filter((f) => getNucSev(f) === 'medium').length;
        const cntLow = findings.filter((f) => getNucSev(f) === 'low').length;
        const cntInfo = findings.filter((f) => {
          const s = getNucSev(f);
          return s === 'info' || s === 'unknown';
        }).length;
        const cntKev = findings.filter((f) => Boolean(f.is_cisa_kev)).length;

        const q = searchQuery.trim().toLowerCase();
        const filteredFindings = findings.filter((f) => {
          const sev = getNucSev(f);
          if (nucleiFilter === 'crit_high' && sev !== 'critical' && sev !== 'high') return false;
          if (nucleiFilter === 'medium' && sev !== 'medium') return false;
          if (nucleiFilter === 'low' && sev !== 'low') return false;
          if (nucleiFilter === 'info' && sev !== 'info' && sev !== 'unknown') return false;
          if (nucleiFilter === 'kev' && !Boolean(f.is_cisa_kev)) return false;
          if (q) {
            const cves = asArray<string>(f.cve_ids).join(' ');
            const cwes = asArray<string>(f.cwe_ids).join(' ');
            const extracted = asArray<string>(f.extracted_results).join(' ');
            const hay = `${asStr(f.name || f.title)} ${asStr(f.template_id)} ${asStr(f.matcher_name)} ${asStr(f.matched_at || f.url || f.host)} ${cves} ${asStr(f.cve_id)} ${cwes} ${asStr(f.cwe_id)} ${asStr(f.owasp_category)} ${extracted}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        });

        return (
          <div className="space-y-4">
            {/* Persistent 7-State Template Lifecycle Strip */}
            <div className="bento-card p-4 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-bold text-white">Nuclei 7-State Template Lifecycle</span>
                <div className="flex flex-wrap items-center gap-2 text-[11px] tabular-tech text-slate-400">
                  {asStr(raw.upstream_version) && <span>Catalog: <strong>{asStr(raw.upstream_version)}</strong></span>}
                  {asStr(raw.policy_version) && <span>Policy: <strong>{asStr(raw.policy_version)}</strong></span>}
                  {raw.execution_duration_seconds !== undefined && (
                    <span>Duration: <strong>{asNum(raw.execution_duration_seconds, 0).toFixed(1)}s</strong></span>
                  )}
                </div>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-7 gap-2 text-xs">
                {lifecycleItems.map((it) => (
                  <div key={it.key} className={`p-2.5 rounded-[6px] border text-center ${it.cls}`}>
                    <div className="text-[10px] opacity-80">{it.label}</div>
                    <div className="tabular-tech text-lg font-bold mt-0.5">{asNum(lc[it.key], 0)}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* Nuclei Findings Table with Search, Filters, Matcher Name, Full Enrichment, References & Chaining */}
            <div className="bento-card overflow-hidden">
              <div className="px-4 py-2.5 bg-[#090D16] border-b border-[#1E293B] text-xs font-bold text-white">
                Nuclei Matched Findings ({findings.length})
              </div>
              {findings.length > 0 && (
                <div className="px-4 py-2 bg-[#0D1321] border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-2">
                  <div className="relative flex-1 min-w-[200px] max-w-sm">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2 left-2.5" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Filter by title, template ID, CVE, CWE, OWASP, or URL..."
                      className="w-full pl-8 pr-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
                    />
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 text-xs">
                    {(
                      [
                        { id: 'all', label: `All (${findings.length})` },
                        { id: 'crit_high', label: `Critical / High (${cntCritHigh})` },
                        { id: 'medium', label: `Medium (${cntMed})` },
                        { id: 'low', label: `Low (${cntLow})` },
                        { id: 'info', label: `Info (${cntInfo})` },
                        { id: 'kev', label: `CISA KEV (${cntKev})` },
                      ] as const
                    ).map((fBtn) => (
                      <button
                        key={fBtn.id}
                        type="button"
                        onClick={() => setNucleiFilter(fBtn.id)}
                        className={`px-2.5 py-1 rounded-[4px] border font-semibold transition-colors ${
                          nucleiFilter === fBtn.id
                            ? fBtn.id === 'kev'
                              ? 'bg-[#DC2626] text-white border-[#DC2626]'
                              : 'bg-[#152238] text-white border-[#3B82F6]/50'
                            : 'bg-[#0D1321] text-slate-200 border-[#1E293B] hover:bg-[#162033]/75'
                        }`}
                      >
                        {fBtn.label}
                      </button>
                    ))}
                  </div>
                </div>
              )}
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-[#090D16] border-b border-[#1E293B] text-[11px] text-slate-300">
                      <th className="py-2 px-3">Severity</th>
                      <th className="py-2 px-3">Template / Matcher</th>
                      <th className="py-2 px-3">Matched At</th>
                      <th className="py-2 px-3">Enrichment (CVE / CVSS / KEV / EPSS / CWE / OWASP)</th>
                      <th className="py-2 px-3 text-center">PoC / Chain</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E293B]/75">
                    {filteredFindings.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-6 text-center text-slate-400">
                          {findings.length === 0
                            ? asNum(lc.executed, 0) === 0 && asNum(lc.selected, 0) > 0
                              ? 'No templates were executed (check readiness or target compatibility in the 7-State Lifecycle above).'
                              : 'No vulnerabilities matched for the executed templates.'
                            : 'No findings match the current filter.'}
                        </td>
                      </tr>
                    ) : (
                      filteredFindings.map((f, idx) => {
                        const tid = asStr(f.template_id);
                        const matcher = asStr(f.matcher_name);
                        const matchedAt = asStr(f.matched_at || f.url || f.affected_url || f.host);
                        const isHttpTarget = /^https?:\/\//i.test(matchedAt);
                        const extracted = asArray<string>(f.extracted_results);
                        const cves = asArray<string>(f.cve_ids);
                        const cveLabel = cves.length > 0 ? cves.join(', ') : asStr(f.cve_id);
                        const cwes = asArray<string>(f.cwe_ids);
                        const cweLabel = cwes.length > 0 ? cwes.join(', ') : asStr(f.cwe_id);
                        const owaspLabel = asStr(f.owasp_category);
                        const enrStatus = asStr(f.enrichment_status);
                        const refLinks = asArray<string>(f.references)
                          .filter((r) => /^https?:\/\//i.test(r))
                          .slice(0, 2);
                        const curlCmd = asStr(f.curl_command) || buildCurlFallback(matchedAt);
                        return (
                          <tr key={idx} className="hover:bg-[#162033]/75">
                            <td className="py-2 px-3">
                              <SeverityBadge severity={getNucSev(f)} />
                            </td>
                            <td className="py-2 px-3">
                              <div className="font-semibold text-white">{asStr(f.name || f.title || tid)}</div>
                              <div className="flex flex-wrap items-center gap-1.5 mt-0.5">
                                <span className="tabular-tech text-[11px] text-slate-400">{tid}</span>
                                {matcher && (
                                  <span className="tabular-tech px-1.5 py-0.5 text-[10px] font-semibold rounded bg-indigo-500/15 text-indigo-300 border border-indigo-400/35">
                                    matcher: {matcher}
                                  </span>
                                )}
                              </div>
                              {extracted.length > 0 && (
                                <div className="tabular-tech text-[10px] text-slate-300 mt-1 break-all">
                                  Extracted: {extracted.slice(0, 3).join(', ')}
                                </div>
                              )}
                              {refLinks.length > 0 && (
                                <div className="mt-1 space-y-0.5 text-[10px]">
                                  {refLinks.map((refUrl) => (
                                    <div key={refUrl}>
                                      <a
                                        href={refUrl}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="text-[#38BDF8] hover:underline break-all"
                                      >
                                        {refUrl} ↗
                                      </a>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </td>
                            <td className="py-2 px-3 tabular-tech text-[#38BDF8] break-all">{matchedAt}</td>
                            <td className="py-2 px-3 tabular-tech text-[11px]">
                              <div className="space-y-1">
                                <div className="flex flex-wrap items-center gap-1">
                                  {cveLabel && <span className="font-semibold text-white">{cveLabel}</span>}
                                  {Boolean(f.is_cisa_kev) && (
                                    <span className="px-1.5 py-0.5 text-[10px] font-bold rounded bg-[#EF4444]/20 text-[#F87171] border border-[#EF4444]/35">
                                      CISA KEV
                                    </span>
                                  )}
                                  {typeof f.cvss_score === 'number' && (
                                    <span className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-[#161F33] border border-[#1E293B]">
                                      CVSS {f.cvss_score.toFixed(1)}
                                      {asStr(f.cvss_version) ? ` v${asStr(f.cvss_version)}` : ''}
                                    </span>
                                  )}
                                  {Boolean(f.cvss_is_stale) && (
                                    <span className="px-1 py-0.5 text-[9px] font-semibold rounded bg-[#EAB308]/20 text-[#FDE68A]">
                                      Stale
                                    </span>
                                  )}
                                  {typeof f.epss_score === 'number' && (
                                    <span className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-indigo-500/15 text-indigo-300 border border-indigo-400/35">
                                      EPSS {(f.epss_score * 100).toFixed(1)}%
                                    </span>
                                  )}
                                  {enrStatus && enrStatus.toUpperCase() !== 'NOT_APPLICABLE' && (
                                    <span className="px-1.5 py-0.5 text-[9px] font-semibold rounded bg-[#161F33] border border-[#1E293B] text-slate-300">
                                      {enrStatus}
                                    </span>
                                  )}
                                </div>
                                {(cweLabel || owaspLabel) && (
                                  <div className="text-[10px] text-slate-400">
                                    {cweLabel && <span className="font-semibold text-slate-200 mr-1.5">{cweLabel}</span>}
                                    {owaspLabel && <span>{owaspLabel}</span>}
                                  </div>
                                )}
                                {!cveLabel && typeof f.cvss_score !== 'number' && !cweLabel && !owaspLabel && (
                                  <span className="text-slate-400">No CVE</span>
                                )}
                              </div>
                            </td>
                            <td className="py-2 px-3 text-center">
                              <div className="inline-flex flex-wrap items-center justify-center gap-1">
                                <button
                                  type="button"
                                  onClick={() => copyText(`nuc-${idx}`, curlCmd)}
                                  className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033] inline-flex items-center gap-1"
                                  title={curlCmd}
                                >
                                  <Terminal className="w-3 h-3" />
                                  <span>{copiedKey === `nuc-${idx}` ? 'Copied' : 'curl'}</span>
                                </button>
                                {onChainToTool && isHttpTarget && (
                                  <>
                                    <button
                                      type="button"
                                      onClick={() => onChainToTool('httpx', matchedAt)}
                                      className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                    >
                                      HTTPX
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => onChainToTool('kiterunner', matchedAt)}
                                      className="px-2 py-0.5 text-[10px] font-semibold border border-[#1E293B] rounded hover:bg-[#162033]"
                                    >
                                      KR
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => onChainToTool('wapiti', matchedAt)}
                                      className="px-2 py-0.5 text-[10px] font-semibold border border-[#F97316]/35 bg-[#F97316]/10 text-[#FB923C] rounded hover:bg-[#F97316]/25"
                                    >
                                      Wapiti
                                    </button>
                                  </>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
};
