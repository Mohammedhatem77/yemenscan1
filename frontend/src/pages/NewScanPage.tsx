import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Cpu,
  Globe,
  Loader2,
  Network,
  Play,
  Radar,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { ScanMode, ToolId } from '../types/yemscan';
import { validateMultiTargetInput, validateTargetInput } from '../utils/security';
import { fetchTargetPolicy, TargetPolicyInfo } from '../services/yemscanApi';
import { NucleiTemplateSelection } from '../components/modals/NucleiTemplateSelection';
import { useLanguage } from '../i18n';

interface NewScanPageProps {
  onBack: () => void;
  onStartSequential: (domain: string) => Promise<void>;
  onStartIndependent: (
    tool: ToolId,
    targetInput: string,
    selectedTemplateIds: string[],
    options: Record<string, string>
  ) => Promise<void>;
  initialMode?: ScanMode;
  initialTool?: ToolId;
  initialTarget?: string;
}

const INDEPENDENT_TOOLS: Array<{
  id: ToolId;
  name: string;
  purpose: string;
  inputLabel: string;
  expectedFormat: string;
  inputPlaceholder: string;
  icon: React.ReactNode;
}> = [
  {
    id: 'origin',
    name: 'Origin Recon',
    purpose: 'Origin Server IP & WAF/CDN Bypass Audit',
    inputLabel: 'Root Domain',
    expectedFormat: 'Authorized external root domain (e.g., example.ye)',
    inputPlaceholder: 'example.ye',
    icon: <Shield className="w-4 h-4 text-[#38BDF8]" />,
  },
  {
    id: 'subfinder',
    name: 'Subfinder',
    purpose: 'Passive Subdomain Enumeration & DNS Triage',
    inputLabel: 'Root Domain',
    expectedFormat: 'Authorized external root domain (e.g., example.ye)',
    inputPlaceholder: 'example.ye',
    icon: <Globe className="w-4 h-4 text-[#06B6D4]" />,
  },
  {
    id: 'naabu',
    name: 'Naabu',
    purpose: 'Open Port & Exposure Risk Discovery',
    inputLabel: 'Domain / Host / IP',
    expectedFormat: 'Single authorized external host, domain, or IP (no wide CIDR / internal LAN)',
    inputPlaceholder: 'api.example.ye',
    icon: <Network className="w-4 h-4 text-[#3B82F6]" />,
  },
  {
    id: 'httpx',
    name: 'HTTPX',
    purpose: 'Live Web Probing, Tech, OWASP Headers & TLS',
    inputLabel: 'Targets (Single or Multiple — One Per Line)',
    expectedFormat: 'One or more external hostnames or HTTP/HTTPS URLs (one per line)',
    inputPlaceholder: 'https://example.ye\nhttps://api.example.ye',
    icon: <Server className="w-4 h-4 text-[#10B981]" />,
  },
  {
    id: 'kiterunner',
    name: 'Kiterunner',
    purpose: 'API Route, Swagger & Sensitive Endpoint Discovery',
    inputLabel: 'Target Web URL',
    expectedFormat: 'Valid HTTP/HTTPS web service URL',
    inputPlaceholder: 'https://api.example.ye',
    icon: <Radar className="w-4 h-4 text-[#A855F7]" />,
  },
  {
    id: 'wapiti',
    name: 'Wapiti',
    purpose: 'Profile-Driven DAST Assessment (Safe / Light / Deep)',
    inputLabel: 'Target URL',
    expectedFormat: 'Authorized external HTTP/HTTPS web application URL',
    inputPlaceholder: 'https://example.ye',
    icon: <Cpu className="w-4 h-4 text-[#F97316]" />,
  },
  {
    id: 'nuclei',
    name: 'Nuclei',
    purpose: 'Catalog-Driven Vulnerability Template Scan',
    inputLabel: 'Target Domain / URL',
    expectedFormat: 'External domain or URL matching selected template protocols',
    inputPlaceholder: 'https://example.ye',
    icon: <ShieldAlert className="w-4 h-4 text-[#EF4444]" />,
  },
];

const NAABU_PRESETS: Array<{ value: string; label: string }> = [
  { value: 'default', label: 'Curated 34 High-Value Ports (Default)' },
  { value: 'top-100', label: 'Top 100 Ports' },
  { value: 'top-1000', label: 'Top 1000 Ports' },
  { value: '80,443,8080,8443,8000,8888,3000,5000', label: 'Web Ports Only (80,443,8080,8443...)' },
  { value: '21,22,25,53,80,110,143,443,465,587,993,995,3306,5432,6379,8080,8443', label: 'Common Services + DBs' },
  { value: 'custom', label: 'Custom Port List / Range...' },
];

const WAPITI_PROFILES: Array<{
  value: 'safe' | 'dast_light' | 'deep';
  label: string;
  desc: string;
}> = [
  {
    value: 'safe',
    label: 'Safe (Read-Only — No Forms)',
    desc: '8 passive modules: headers, CSP, cookies, disclosure, stacktrace, HTTPS redirect & unsecure password',
  },
  {
    value: 'dast_light',
    label: 'DAST Light (Balanced)',
    desc: '10 balanced modules: Safe passive suite + CSRF & Open Redirect (enables form crawling)',
  },
  {
    value: 'deep',
    label: 'Deep Assessment (Full Active)',
    desc: '18 comprehensive modules: DAST Light + XSS, Permanent XSS, SQL, TimeSQL, File, SSRF, CRLF & LDAP',
  },
];

const WAPITI_MODULE_PRESETS: Array<{ label: string; modules: string }> = [
  { label: 'Profile Default (Use Selected Profile Modules)', modules: '' },
  {
    label: 'Safe Passive Suite (Headers / CSP / Cookies / Disclosure)',
    modules:
      'http_headers,csp,cookieflags,information_disclosure,stacktrace_disclosure,https_redirect,inconsistent_redirection,unsecure_password',
  },
  { label: 'XSS & CSRF (xss, permanentxss, csrf)', modules: 'xss,permanentxss,csrf' },
  { label: 'SQL Injection (sql, timesql)', modules: 'sql,timesql' },
  { label: 'Files, SSRF, CRLF & XXE (file, ssrf, crlf, xxe)', modules: 'file,ssrf,crlf,xxe' },
  {
    label: 'Redirects, Cookies & Headers (redirect, cookieflags, http_headers, csp)',
    modules: 'redirect,cookieflags,http_headers,csp',
  },
  {
    label: 'SSL, HTTP Methods, Fingerprint & Backup (ssl, methods, wapp, backup, htaccess)',
    modules: 'ssl,methods,wapp,backup,htaccess',
  },
];

export const NewScanPage: React.FC<NewScanPageProps> = ({
  onBack,
  onStartSequential,
  onStartIndependent,
  initialMode,
  initialTool,
  initialTarget,
}) => {
  const { tr } = useLanguage();
  const [mode, setMode] = useState<ScanMode>(initialMode || 'sequential');
  const [targetInput, setTargetInput] = useState(initialTarget || '');
  const [authorized, setAuthorized] = useState(false);
  const [selectedTool, setSelectedTool] = useState<ToolId>(initialTool || 'origin');
  const [showAdvanced, setShowAdvanced] = useState(true);
  const [selectedTemplates, setSelectedTemplates] = useState<string[]>([]);
  const [nucleiRepoStatus, setNucleiRepoStatus] = useState<'Active' | 'Staging'>('Active');
  const [nucleiVersionId, setNucleiVersionId] = useState<string>('');
  const [nucleiUpstreamVersion, setNucleiUpstreamVersion] = useState<string>('');
  const [nucleiRateLimit, setNucleiRateLimit] = useState<string>('150');
  const [nucleiConcurrency, setNucleiConcurrency] = useState<string>('25');
  const [nucleiReadiness, setNucleiReadiness] = useState<{
    checked: boolean;
    readyCount: number;
    evaluatedTarget: string;
  }>({ checked: false, readyCount: 0, evaluatedTarget: '' });
  const [portPreset, setPortPreset] = useState('default');
  const [customPorts, setCustomPorts] = useState('');
  const [wapitiProfile, setWapitiProfile] = useState<'safe' | 'dast_light' | 'deep'>('safe');
  const [wapitiModules, setWapitiModules] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [modeNotice, setModeNotice] = useState<string | null>(null);
  const topBannerRef = useRef<HTMLDivElement | null>(null);
  const [targetPolicy, setTargetPolicy] = useState<TargetPolicyInfo>({
    environment: 'production',
    local_lab_enabled: false,
    registered_lab_targets: [],
  });

  useEffect(() => {
    let active = true;
    void fetchTargetPolicy().then((policy) => {
      if (active) setTargetPolicy(policy);
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (initialMode) setMode(initialMode);
    if (initialTool) setSelectedTool(initialTool);
    if (initialTarget !== undefined && initialTarget !== '') {
      setTargetInput(initialTarget);
      setErrorMsg(null);
    }
  }, [initialMode, initialTool, initialTarget]);

  const showErrorTop = (msg: string) => {
    setErrorMsg(msg);
    window.setTimeout(() => {
      topBannerRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }, 30);
  };

  const validation = validateTargetInput(targetInput, undefined, undefined, {
    localLabEnabled: targetPolicy.local_lab_enabled,
    registeredLabTargets: targetPolicy.registered_lab_targets,
  });
  const multiValidation = validateMultiTargetInput(targetInput);

  // Spec p.7: Retain target only if valid for new mode; reset incompatible settings with notice
  const handleModeSwitch = (nextMode: ScanMode) => {
    if (nextMode === mode) return;
    setMode(nextMode);
    setErrorMsg(null);
    setShowAdvanced(true);
    setSelectedTemplates([]);
    setPortPreset('default');
    setCustomPorts('');
    setWapitiProfile('safe');
    setWapitiModules('');
    if (targetInput.trim() && !validation.valid) {
      setTargetInput('');
      setModeNotice('Incompatible target input was cleared when switching scan mode.');
    } else if (targetInput.trim()) {
      setModeNotice('Target retained; mode-specific tool settings were reset.');
    }
  };

  const handleToolChange = (nextTool: ToolId) => {
    if (nextTool === selectedTool) return;
    setSelectedTool(nextTool);
    setShowAdvanced(true);
    setErrorMsg(null);
    if (nextTool !== 'nuclei' && selectedTemplates.length > 0) {
      setSelectedTemplates([]);
      setModeNotice('Nuclei template selection was cleared when switching independent tool.');
    }
  };

  const handleResetToolSettings = () => {
    setPortPreset('default');
    setCustomPorts('');
    setWapitiProfile('safe');
    setWapitiModules('');
    setNucleiRateLimit('150');
    setNucleiConcurrency('25');
    setErrorMsg(null);
    setModeNotice('Tool settings reset to approved defaults.');
  };

  const handleSubmitSequential = async () => {
    if (submitting) return;
    if (!validation.valid || !validation.normalizedHost) {
      setErrorMsg(
        validation.errorCode === 'SSRF_BLOCKED'
          ? targetPolicy.local_lab_enabled
            ? 'Scope Rejected: Loopback, link-local, and unregistered internal targets are blocked.'
            : 'Scope Rejected: Loopback, link-local, and internal reserved ranges are blocked.'
          : targetPolicy.local_lab_enabled && targetPolicy.registered_lab_targets.length > 0
          ? 'Invalid Target: Enter a valid public external domain (e.g., example.ye) or a registered local lab target.'
          : 'Invalid Target: Enter a valid external root domain or URL (e.g., example.ye).'
      );
      return;
    }
    if (!authorized) {
      setErrorMsg('Authorization confirmation is mandatory before starting a scan.');
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const submitTarget =
        validation.isLabTarget && validation.normalizedTarget
          ? validation.normalizedTarget
          : validation.normalizedHost;
      await onStartSequential(submitTarget);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Scheduling Failed';
      setErrorMsg(
        msg === 'Failed to fetch'
          ? 'Runtime Unavailable: Unable to reach the scan scheduling service.'
          : msg
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmitIndependent = async () => {
    if (submitting) return;
    if (selectedTool === 'httpx') {
      if (!multiValidation.valid) {
        showErrorTop(
          multiValidation.errorCode === 'SSRF_BLOCKED'
            ? `Scope Rejected (SSRF Guard): Internal or loopback address blocked (${multiValidation.invalidItems.join(', ')}).`
            : multiValidation.errorCode === 'EMPTY'
            ? 'Invalid Input: Please enter one or more valid domains/URLs (one per line).'
            : `Invalid Input: One or more targets are malformed (${multiValidation.invalidItems.join(', ')}).`
        );
        return;
      }
    } else if (!validation.valid) {
      showErrorTop(
        validation.errorCode === 'SSRF_BLOCKED'
          ? 'Scope Rejected (SSRF Guard): Internal, loopback, metadata, or userinfo-spoofed addresses are blocked.'
          : 'Invalid Input: Target must match the selected tool input format.'
      );
      return;
    }

    if (selectedTool === 'nuclei') {
      if (nucleiRepoStatus === 'Staging') {
        showErrorTop(
          'Staging Only: The active Nuclei repository version is in Staging preview and cannot be executed.'
        );
        return;
      }
      if (selectedTemplates.length === 0) {
        showErrorTop('Validation Failed: Complete Step 1 and select at least one Nuclei template.');
        return;
      }
      if (
        !nucleiReadiness.checked ||
        nucleiReadiness.readyCount <= 0 ||
        nucleiReadiness.evaluatedTarget !== targetInput.trim()
      ) {
        showErrorTop(
          'Readiness Required: Complete Step 3 (Preview & Readiness) and verify at least 1 Ready template for this target before starting.'
        );
        return;
      }
    }
    if (selectedTool === 'naabu' && portPreset === 'custom' && !customPorts.trim()) {
      showErrorTop('Validation Failed: Enter custom ports (e.g., 80,443,8080 or 1-1024) or choose a preset.');
      return;
    }
    if (!authorized) {
      showErrorTop('Authorization confirmation is mandatory before starting an independent scan.');
      return;
    }

    setSubmitting(true);
    setErrorMsg(null);
    try {
      let normalizedValue: string;
      if (selectedTool === 'httpx') {
        normalizedValue =
          validation.isLabTarget && validation.normalizedTarget
            ? validation.normalizedTarget
            : multiValidation.targets.join('\n');
      } else if (validation.isLabTarget && validation.normalizedTarget) {
        if (selectedTool === 'naabu') {
          normalizedValue = validation.normalizedTarget.replace(/^https?:\/\//i, '').split('/')[0];
        } else {
          normalizedValue = validation.normalizedTarget;
        }
      } else if (selectedTool === 'kiterunner' || selectedTool === 'wapiti') {
        normalizedValue = /^https?:\/\//i.test(targetInput.trim())
          ? targetInput.trim()
          : `https://${validation.normalizedHost}`;
      } else if (selectedTool === 'nuclei') {
        normalizedValue = /^https?:\/\//i.test(targetInput.trim())
          ? targetInput.trim()
          : validation.normalizedHost || targetInput.trim();
      } else {
        normalizedValue = validation.normalizedHost || targetInput.trim();
      }

      const resolvedPorts = portPreset === 'custom' ? customPorts.trim() : portPreset;
      await onStartIndependent(selectedTool, normalizedValue, selectedTemplates, {
        portPreset: resolvedPorts,
        ports: resolvedPorts,
        wapitiProfile,
        wapitiModules: wapitiModules.trim(),
        ...(nucleiVersionId ? { nucleiVersionId } : {}),
        ...(nucleiUpstreamVersion ? { nucleiUpstreamVersion } : {}),
        nucleiRateLimit: String(Math.min(300, Math.max(1, parseInt(nucleiRateLimit, 10) || 150))),
        nucleiConcurrency: String(Math.min(50, Math.max(1, parseInt(nucleiConcurrency, 10) || 25))),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Scheduling Failed';
      showErrorTop(
        msg === 'Failed to fetch'
          ? 'Tool Unavailable: Unable to reach the backend independent tool runner.'
          : msg
      );
    } finally {
      setSubmitting(false);
    }
  };

  const currentToolMeta =
    INDEPENDENT_TOOLS.find((t) => t.id === selectedTool) || INDEPENDENT_TOOLS[0];
  const hasSupportedAdvanced = selectedTool === 'naabu' || selectedTool === 'wapiti';

  return (
    <div ref={topBannerRef} className="space-y-4">
      {/* Mode Selector Header (Spec p.7: Sequential Scanning vs Independent Scanning) */}
      <div className="bento-card p-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => handleModeSwitch('sequential')}
            className={`px-4 py-2 text-xs font-semibold rounded-lg border transition-all ${
              mode === 'sequential'
                ? 'bg-[#152238] text-white border-[#3B82F6]/50 shadow-[inset_0_0_16px_rgba(59,130,246,0.12)]'
                : 'bg-[#0D1321] text-slate-400 border-[#1E293B] hover:text-slate-200'
            }`}
          >
            {tr('Sequential Scanning', 'الفحص المتسلسل الشامل')}
          </button>
          <button
            type="button"
            onClick={() => handleModeSwitch('independent')}
            className={`px-4 py-2 text-xs font-semibold rounded-lg border transition-all ${
              mode === 'independent'
                ? 'bg-[#152238] text-white border-[#3B82F6]/50 shadow-[inset_0_0_16px_rgba(59,130,246,0.12)]'
                : 'bg-[#0D1321] text-slate-400 border-[#1E293B] hover:text-slate-200'
            }`}
          >
            {tr('Independent Scanning', 'فحص الأدوات المستقلة')}
          </button>
        </div>

        <button
          type="button"
          onClick={onBack}
          className="px-3 py-1.5 text-xs font-medium text-slate-300 bg-[#0D1321] border border-[#1E293B] rounded-lg hover:bg-[#162033] hover:text-white flex items-center gap-1.5 transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>{tr('Back', 'رجوع')}</span>
        </button>
      </div>

      {modeNotice && (
        <div className="p-3 rounded-lg bg-[#3B82F6]/10 border border-[#3B82F6]/30 text-xs text-slate-200 flex items-center justify-between">
          <span>{modeNotice}</span>
          <button
            type="button"
            onClick={() => setModeNotice(null)}
            className="text-slate-400 hover:text-white px-1"
          >
            ×
          </button>
        </div>
      )}

      {errorMsg && (
        <div className="p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/35 text-red-200 text-xs font-medium flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-[#EF4444] shrink-0" />
          <span dir="auto">{errorMsg}</span>
        </div>
      )}

      {/* ================================================================== */}
      {/* SEQUENTIAL SCANNING (Spec p.7)                                     */}
      {/* ================================================================== */}
      {mode === 'sequential' && (
        <div className="space-y-4">
          {/* Target Configuration & Scope Summary */}
          <div className="bento-card p-4 space-y-3">
            <h3 className="text-sm font-bold text-white">
              {tr('Target Configuration', 'إعداد النطاق المستهدف')}
            </h3>
            <div>
              <label htmlFor="seq-target" className="block text-xs font-semibold text-slate-300 mb-1.5">
                {tr('Target Domain', 'النطاق المستهدف')}
              </label>
              <input
                id="seq-target"
                type="text"
                value={targetInput}
                onChange={(e) => {
                  setTargetInput(e.target.value);
                  setErrorMsg(null);
                }}
                placeholder={
                  targetPolicy.local_lab_enabled && targetPolicy.registered_lab_targets.length > 0
                    ? `example.ye (or ${targetPolicy.registered_lab_targets[0].display_target})`
                    : 'example.ye (or https://example.ye — automatically normalized)'
                }
                className="tabular-tech w-full px-3.5 py-2.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
              />
              {targetPolicy.local_lab_enabled && targetPolicy.registered_lab_targets.length > 0 && (
                <div className="mt-2.5 p-2.5 rounded-lg bg-[#152238]/80 border border-[#3B82F6]/30 text-xs flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-slate-200">Local Lab Mode:</span>
                  {targetPolicy.registered_lab_targets.map((lt) => (
                    <button
                      key={lt.id}
                      type="button"
                      onClick={() => {
                        setTargetInput(lt.display_target);
                        setErrorMsg(null);
                      }}
                      className="tabular-tech px-2 py-0.5 rounded bg-[#090D16] border border-[#3B82F6]/40 text-[#38BDF8] hover:border-[#38BDF8] font-medium transition-colors"
                      title={lt.description || lt.id}
                    >
                      {lt.display_target}
                    </button>
                  ))}
                </div>
              )}

              {targetInput.trim() && validation.valid && validation.normalizedHost && (
                <div className="mt-2.5 p-3 rounded-lg bg-[#0D1321] border border-[#1E293B] text-xs space-y-1">
                  {validation.isLabTarget && validation.normalizedTarget ? (
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-slate-300">
                        Authorized Local Lab Target:{' '}
                        <strong className="tabular-tech text-[#38BDF8]">
                          {validation.normalizedTarget}
                        </strong>
                      </span>
                      <span className="text-[11px] text-slate-400">
                        Isolated Docker lab scope ({validation.matchedLabId}) — infrastructure remains strictly blocked
                      </span>
                    </div>
                  ) : (
                    <>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-slate-300">
                          Normalized Target Domain:{' '}
                          <strong className="tabular-tech text-[#38BDF8]">
                            {validation.normalizedHost}
                          </strong>
                        </span>
                        <span className="px-2 py-0.5 rounded bg-[#10B981]/15 text-[#34D399] border border-[#10B981]/30 font-mono text-[10.5px]">
                          External Scope Valid
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400">
                        <strong>Scope Summary:</strong> Includes primary root domain and server-verified authorized subdomains only. Related third-party or externally redirected assets are never assumed in-scope.
                      </p>
                    </>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Workflow Preview (Spec p.7: Nuclei & Wapiti use independent appropriate inputs; no manual overrides) */}
          <div className="bento-card p-4 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-bold text-white">Workflow Preview</h3>
              <span className="text-[11px] font-mono text-slate-400">
                Server-managed automatic configuration
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-medium">
              {[
                'Initial Security Assessment (No WAF Bypass)',
                'Subfinder',
                'Naabu',
                'HTTPX',
                'Scope Classification',
                'Kiterunner',
                'Wapiti DAST',
                'Unified Input Inventory',
              ].map((step) => (
                <React.Fragment key={step}>
                  <span className="px-2.5 py-1.5 rounded-md bg-[#0D1321] border border-[#1E293B] text-slate-200">
                    {step}
                  </span>
                  <span className="text-slate-500">→</span>
                </React.Fragment>
              ))}
              <div className="inline-flex flex-col gap-1 px-2.5 py-1.5 rounded-md bg-[#152238] border border-[#3B82F6]/40 text-white">
                <span>Nuclei (Eligible Templates)</span>
                <span className="text-[10px] text-[#38BDF8]">
                  + Wapiti (Independent Web Inputs)
                </span>
              </div>

              <span className="text-slate-500">→</span>
              <span className="px-2.5 py-1.5 rounded-md bg-[#10B981]/15 border border-[#10B981]/35 text-[#34D399]">
                Result Processing
              </span>
            </div>

            <div className="p-3 rounded-lg bg-[#EAB308]/10 border border-[#EAB308]/30 text-[#FDE68A] text-xs flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-[#EAB308] shrink-0 mt-0.5" />
              <span>
                Tool parameters, rate bounds, and eligible templates are selected dynamically by the backend. No manual template, port, or speed overrides exist in Sequential Scanning; specific templates or stages may be skipped or blocked based on scope, safety, or runtime readiness.
              </span>
            </div>
          </div>

          {/* Authorization & Submit */}
          <div className="bento-card p-4 space-y-3.5">
            <label className="flex items-center gap-2.5 text-xs font-medium text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
                className="accent-[#3B82F6] w-4 h-4 rounded"
              />
              <span>
                {tr(
                  'I confirm that I am authorized to scan this target',
                  'أقرّ بأنني أملك تصريحًا رسميًا لفحص هذا النطاق المستهدف'
                )}
              </span>
            </label>

            <div className="flex items-center justify-end gap-2.5 pt-1 border-t border-[#1E293B]">
              <button
                type="button"
                onClick={onBack}
                className="px-4 py-2 text-xs font-semibold text-slate-300 bg-[#0D1321] border border-[#1E293B] rounded-lg hover:bg-[#162033] hover:text-white"
              >
                {tr('Back', 'رجوع')}
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleSubmitSequential()}
                className="px-4 py-2 text-xs font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 rounded-lg flex items-center gap-1.5 shadow-[0_0_18px_rgba(59,130,246,0.3)] transition-all"
              >
                {submitting ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Play className="w-3.5 h-3.5" />
                )}
                <span>
                  {submitting
                    ? tr('Submitting...', 'جاري الإطلاق...')
                    : tr('Start Sequential Scan', 'بدء الفحص المتسلسل')}
                </span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ================================================================== */}
      {/* INDEPENDENT SCANNING (Spec pp.8–11)                                */}
      {/* ================================================================== */}
      {mode === 'independent' && (
        <div className="space-y-4">
          {/* Select Tool: All 7 Official Independent Tools (Dark Bento Grid) */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {INDEPENDENT_TOOLS.map((tool) => {
              const active = selectedTool === tool.id;
              return (
                <button
                  key={tool.id}
                  type="button"
                  onClick={() => handleToolChange(tool.id)}
                  className={`bento-card p-3.5 text-left transition-all ${
                    active
                      ? 'border-[#3B82F6]/60 bg-[#152238] shadow-[inset_0_0_18px_rgba(59,130,246,0.1)]'
                      : 'hover:border-[#2A3A54]'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-bold text-white flex items-center gap-2">
                      {tool.icon}
                      <span>{tool.name}</span>
                    </span>
                    {active && <CheckCircle2 className="w-4 h-4 text-[#38BDF8]" />}
                  </div>
                  <div className="text-xs text-slate-300 mt-1">{tool.purpose}</div>
                  <div className="text-[11px] font-mono text-slate-400 mt-1.5">
                    Input: {tool.inputLabel}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Tool-Specific Target & Basic/Advanced Settings */}
          <div className="bento-card p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E293B] pb-2.5">
              <div>
                <h3 className="text-sm font-bold text-white">
                  {currentToolMeta.name} — {tr('Configuration', 'إعدادات الأداة')}
                </h3>
                <p className="text-[11px] text-slate-400 mt-0.5">{currentToolMeta.expectedFormat}</p>
              </div>

              <div className="flex items-center gap-2">
                {hasSupportedAdvanced && (
                  <button
                    type="button"
                    onClick={() => setShowAdvanced((s) => !s)}
                    className="px-2.5 py-1 text-xs font-semibold text-[#38BDF8] bg-[#0D1321] border border-[#1E293B] rounded-md hover:text-white"
                  >
                    {showAdvanced ? 'Hide Tool Options' : 'Show Tool Options'}
                  </button>
                )}
                <button
                  type="button"
                  onClick={handleResetToolSettings}
                  className="px-2.5 py-1 text-xs text-slate-300 bg-[#0D1321] border border-[#1E293B] rounded-md hover:text-white inline-flex items-center gap-1"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>Reset Settings</span>
                </button>
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="block text-xs font-semibold text-slate-300">
                  {currentToolMeta.inputLabel}
                </label>
                {selectedTool === 'httpx' && targetInput.trim() && (
                  <span
                    className={`tabular-tech text-[11px] px-2 py-0.5 rounded border font-semibold ${
                      multiValidation.valid
                        ? 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35'
                        : 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35'
                    }`}
                  >
                    {multiValidation.valid
                      ? `${multiValidation.targets.length} valid target(s)`
                      : `${multiValidation.invalidItems.length} invalid target(s)`}
                  </span>
                )}
              </div>
              {selectedTool === 'httpx' ? (
                <textarea
                  rows={4}
                  value={targetInput}
                  onChange={(e) => {
                    setTargetInput(e.target.value);
                    setErrorMsg(null);
                  }}
                  placeholder={currentToolMeta.inputPlaceholder}
                  className="tabular-tech w-full px-3.5 py-2.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
                />
              ) : (
                <input
                  type="text"
                  value={targetInput}
                  onChange={(e) => {
                    setTargetInput(e.target.value);
                    setErrorMsg(null);
                  }}
                  placeholder={currentToolMeta.inputPlaceholder}
                  className="tabular-tech w-full px-3.5 py-2.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
                />
              )}
            </div>

            {showAdvanced && selectedTool === 'naabu' && (
              <div className="space-y-3">
                <div>
                  <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                    Authorized Port Preset{' '}
                    <span className="font-normal text-slate-400">(Select preset or Custom)</span>
                  </label>
                  <select
                    value={portPreset}
                    onChange={(e) => setPortPreset(e.target.value)}
                    className="w-full sm:w-auto px-3 py-2 text-xs font-medium bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
                  >
                    {NAABU_PRESETS.map((p) => (
                      <option key={p.value} value={p.value}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                </div>
                {portPreset === 'custom' && (
                  <div>
                    <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                      Custom Ports / Ranges
                    </label>
                    <input
                      type="text"
                      value={customPorts}
                      onChange={(e) => setCustomPorts(e.target.value)}
                      placeholder="e.g., 80,443,8080,8443 or 1-1000"
                      className="tabular-tech w-full px-3.5 py-2 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
                    />
                  </div>
                )}
              </div>
            )}

            {showAdvanced && selectedTool === 'wapiti' && (() => {
              const matchedPreset = WAPITI_MODULE_PRESETS.find((p) => p.modules === wapitiModules.trim());
              const presetSelectValue = matchedPreset ? matchedPreset.modules : '__custom__';
              const handleWapitiPresetChange = (val: string) => {
                if (val === '__custom__') return;
                setWapitiModules(val);
                const low = val.toLowerCase();
                const isActiveAttackPreset =
                  low.includes('xss') ||
                  low.includes('sql') ||
                  low.includes('file') ||
                  low.includes('ssrf') ||
                  low.includes('xxe');
                if (isActiveAttackPreset && wapitiProfile === 'safe') {
                  setWapitiProfile('dast_light');
                }
              };
              return (
                <div className="space-y-3.5">
                  <div>
                    <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                      Wapiti Scan Profile
                    </label>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                      {WAPITI_PROFILES.map((prof) => (
                        <button
                          key={prof.value}
                          type="button"
                          onClick={() => setWapitiProfile(prof.value)}
                          className={`p-3 text-left rounded-lg border text-xs transition-all ${
                            wapitiProfile === prof.value
                              ? 'border-[#3B82F6]/65 bg-[#152238] shadow-[inset_0_0_16px_rgba(59,130,246,0.12)]'
                              : 'border-[#1E293B] bg-[#0D1321] hover:border-[#2A3A54]'
                          }`}
                        >
                          <div className="font-bold text-white">{prof.label}</div>
                          <div className="text-[11px] text-slate-400 mt-1">{prof.desc}</div>
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="space-y-2.5">
                    <div>
                      <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                        Wapiti 3.3.2 Module Preset{' '}
                        <span className="font-normal text-slate-400">(7 official suites or Custom)</span>
                      </label>
                      <select
                        value={presetSelectValue}
                        onChange={(e) => handleWapitiPresetChange(e.target.value)}
                        className="w-full sm:w-auto px-3 py-2 text-xs font-medium bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
                      >
                        {WAPITI_MODULE_PRESETS.map((mp) => (
                          <option key={mp.label} value={mp.modules}>
                            {mp.label}
                          </option>
                        ))}
                        {!matchedPreset && <option value="__custom__">Custom Modules Override</option>}
                      </select>
                    </div>
                    <div>
                      <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                        Wapiti 3.3.2 Official Modules (Optional Manual Override)
                      </label>
                      <input
                        type="text"
                        value={wapitiModules}
                        onChange={(e) => setWapitiModules(e.target.value)}
                        placeholder="Leave empty for Profile Default (or enter any of the 38 official Wapiti 3.3.2 modules, e.g., sql,timesql)"
                        className="tabular-tech w-full px-3.5 py-2 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
                      />
                    </div>
                  </div>
                </div>
              );
            })()}
          </div>

          {/* Nuclei Speed Controls + Guided 3-Step Template Selection */}
          {selectedTool === 'nuclei' && (
            <>
              <div className="bento-card p-4 space-y-3">
                <div className="text-xs font-bold text-white">
                  Nuclei Execution Speed Controls
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div>
                    <label className="block font-semibold text-slate-300 mb-1.5">
                      Rate Limit (Requests / Second)
                    </label>
                    <select
                      value={nucleiRateLimit}
                      onChange={(e) => setNucleiRateLimit(e.target.value)}
                      className="w-full px-3 py-2 text-xs font-medium bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
                    >
                      <option value="50">50 req/s — Gentle (Low Server Load)</option>
                      <option value="100">100 req/s — Moderate</option>
                      <option value="150">150 req/s — Balanced (Default)</option>
                      <option value="250">250 req/s — Fast</option>
                      <option value="300">300 req/s — Maximum Allowed</option>
                    </select>
                    <div className="text-[11px] text-slate-400 mt-1">
                      Maximum HTTP requests sent per second to the target (1–300).
                    </div>
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-300 mb-1.5">
                      Parallel Templates (Concurrency)
                    </label>
                    <select
                      value={nucleiConcurrency}
                      onChange={(e) => setNucleiConcurrency(e.target.value)}
                      className="w-full px-3 py-2 text-xs font-medium bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
                    >
                      <option value="5">5 parallel templates — Very Gentle</option>
                      <option value="10">10 parallel templates — Gentle</option>
                      <option value="25">25 parallel templates — Balanced (Default)</option>
                      <option value="40">40 parallel templates — Fast</option>
                      <option value="50">50 parallel templates — Maximum Allowed</option>
                    </select>
                    <div className="text-[11px] text-slate-400 mt-1">
                      Templates executed simultaneously by the scanner (not table rows per page).
                    </div>
                  </div>
                </div>
              </div>
              <NucleiTemplateSelection
                selectedIds={selectedTemplates}
                onChangeSelected={setSelectedTemplates}
                targetInput={targetInput}
                onVersionResolved={(vid, upVer) => {
                  setNucleiVersionId(vid);
                  setNucleiUpstreamVersion(upVer);
                }}
                onRepoStatusResolved={setNucleiRepoStatus}
                onReadinessChange={setNucleiReadiness}
              />
            </>
          )}

          {/* Review & Authorization (Single tool only, no automatic chaining) */}
          {(() => {
            const isNuclei = selectedTool === 'nuclei';
            const nucleiTargetReady = isNuclei && validation.valid && Boolean(targetInput.trim());
            const nucleiTemplatesReady = isNuclei && selectedTemplates.length > 0;
            const nucleiPreviewVerified =
              isNuclei &&
              nucleiReadiness.checked &&
              nucleiReadiness.readyCount > 0 &&
              nucleiReadiness.evaluatedTarget === targetInput.trim();
            const nucleiStagingBlocked = isNuclei && nucleiRepoStatus === 'Staging';
            const nucleiGateBlocked =
              isNuclei &&
              (!nucleiTargetReady ||
                !nucleiTemplatesReady ||
                !nucleiPreviewVerified ||
                nucleiStagingBlocked ||
                !authorized);

            let nucleiBlockHint = '';
            if (isNuclei) {
              if (nucleiStagingBlocked) {
                nucleiBlockHint = 'Execution disabled while repository is in Staging Only state.';
              } else if (!nucleiTargetReady) {
                nucleiBlockHint = 'Enter a valid authorized target domain/URL above.';
              } else if (!nucleiTemplatesReady) {
                nucleiBlockHint = 'Step 1 required: Select at least one Nuclei template.';
              } else if (!nucleiPreviewVerified) {
                nucleiBlockHint =
                  nucleiReadiness.checked && nucleiReadiness.readyCount === 0
                    ? 'Step 3 found 0 ready templates — adjust your selection before launching.'
                    : 'Step 3 required: Complete Preview & Readiness evaluation to enable scanning.';
              } else if (!authorized) {
                nucleiBlockHint = 'Confirm target authorization checkbox to launch the scan.';
              }
            }

            return (
              <div className="bento-card p-4 space-y-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-[#1E293B]">
                  <div className="flex items-center gap-2 text-xs font-bold text-white">
                    <ShieldCheck className="w-4 h-4 text-[#10B981]" />
                    <span>Review &amp; Authorization ({currentToolMeta.name} Only — No Chained Tools)</span>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400">
                    Single-tool isolated execution • No automatic chaining
                  </span>
                </div>

                {isNuclei ? (
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-2 text-[11px]">
                    {[
                      { ok: nucleiTargetReady, label: 'Target Valid' },
                      { ok: nucleiTemplatesReady, label: `Step 1: Templates (${selectedTemplates.length})` },
                      {
                        ok: nucleiPreviewVerified,
                        label: nucleiPreviewVerified
                          ? `Step 3: Verified (${nucleiReadiness.readyCount} Ready)`
                          : 'Step 3: Readiness Pending',
                      },
                      { ok: authorized, label: 'Authorization Confirmed' },
                    ].map((chk) => (
                      <div
                        key={chk.label}
                        className={`px-2.5 py-2 rounded-lg border flex items-center gap-1.5 font-semibold ${
                          chk.ok
                            ? 'bg-[#10B981]/10 border-[#10B981]/35 text-[#34D399]'
                            : 'bg-[#0D1321] border-[#1E293B] text-slate-400'
                        }`}
                      >
                        <CheckCircle2 className={`w-3.5 h-3.5 shrink-0 ${chk.ok ? 'text-[#34D399]' : 'text-slate-500'}`} />
                        <span>{chk.label}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
                    <div className="p-2.5 rounded-lg bg-[#0D1321] border border-[#1E293B]">
                      <div className="text-slate-400 text-[11px]">Selected Tool</div>
                      <div className="font-semibold text-white mt-0.5">{currentToolMeta.name}</div>
                    </div>
                    <div className="p-2.5 rounded-lg bg-[#0D1321] border border-[#1E293B]">
                      <div className="text-slate-400 text-[11px]">Normalized Target</div>
                      <div className="tabular-tech font-semibold text-[#38BDF8] mt-0.5 truncate">
                        {selectedTool === 'httpx'
                          ? multiValidation.valid
                            ? `${multiValidation.targets.length} target(s)`
                            : 'Pending valid input'
                          : validation.valid && validation.normalizedHost
                          ? validation.normalizedHost
                          : 'Pending valid input'}
                      </div>
                    </div>
                    <div className="p-2.5 rounded-lg bg-[#0D1321] border border-[#1E293B]">
                      <div className="text-slate-400 text-[11px]">Configuration</div>
                      <div className="tabular-tech text-slate-200 mt-0.5 truncate">
                        {selectedTool === 'naabu'
                          ? `Ports: ${portPreset === 'custom' ? customPorts || 'custom' : portPreset}`
                          : selectedTool === 'wapiti'
                          ? `Profile: ${wapitiProfile.toUpperCase()}${wapitiModules.trim() ? ` • ${wapitiModules.trim()}` : ''}`
                          : 'Server-approved defaults'}
                      </div>
                    </div>
                  </div>
                )}

                <label className="flex items-center gap-2.5 text-xs font-medium text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={authorized}
                    onChange={(e) => setAuthorized(e.target.checked)}
                    className="accent-[#3B82F6] w-4 h-4 rounded"
                  />
                  <span>
                    {tr(
                      'I confirm that I am authorized to scan this target',
                      'أقرّ بأنني أملك تصريحًا رسميًا لفحص هذا الهدف'
                    )}
                  </span>
                </label>

                {nucleiBlockHint && (
                  <div className="p-2.5 rounded-lg bg-[#EAB308]/10 border border-[#EAB308]/35 text-[#FDE68A] text-xs flex items-center gap-2">
                    <AlertTriangle className="w-3.5 h-3.5 text-[#EAB308] shrink-0" />
                    <span>{nucleiBlockHint}</span>
                  </div>
                )}

                <div className="flex justify-end gap-2.5 pt-1 border-t border-[#1E293B]">
                  <button
                    type="button"
                    onClick={onBack}
                    className="px-4 py-2 text-xs font-semibold text-slate-300 bg-[#0D1321] border border-[#1E293B] rounded-lg hover:bg-[#162033] hover:text-white"
                  >
                    {tr('Back / Change Tool', 'رجوع / تغيير الأداة')}
                  </button>
                  <button
                    type="button"
                    disabled={submitting || nucleiGateBlocked}
                    onClick={() => void handleSubmitIndependent()}
                    className="px-4 py-2 text-xs font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 disabled:cursor-not-allowed rounded-lg flex items-center gap-1.5 shadow-[0_0_18px_rgba(59,130,246,0.3)] transition-all"
                  >
                    {submitting ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Play className="w-3.5 h-3.5" />
                    )}
                    <span>
                      {submitting
                        ? tr('Submitting...', 'جاري الإطلاق...')
                        : tr('Start Independent Scan', 'بدء الفحص المستقل')}
                    </span>
                  </button>
                </div>
              </div>
            );
          })()}
        </div>
      )}
    </div>
  );
};
