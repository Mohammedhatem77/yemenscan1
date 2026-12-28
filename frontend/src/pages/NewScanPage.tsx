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
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { ScanMode, ToolId } from '../types/yemscan';
import { validateMultiTargetInput, validateTargetInput } from '../utils/security';
import { fetchTargetPolicy, TargetPolicyInfo } from '../services/yemscanApi';
import { NucleiTemplateSelection } from '../components/modals/NucleiTemplateSelection';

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
  inputPlaceholder: string;
  icon: React.ReactNode;
}> = [
  {
    id: 'origin',
    name: 'Origin Recon',
    purpose: 'Origin Server IP & WAF/CDN Bypass Audit',
    inputLabel: 'Root Domain',
    inputPlaceholder: 'example.ye',
    icon: <Shield className="w-4 h-4 text-[#0F1E36]" />,
  },
  {
    id: 'subfinder',
    name: 'Subfinder',
    purpose: 'Passive Subdomain Enumeration & DNS Triage',
    inputLabel: 'Root Domain',
    inputPlaceholder: 'example.ye',
    icon: <Globe className="w-4 h-4 text-[#2563EB]" />,
  },
  {
    id: 'naabu',
    name: 'Naabu',
    purpose: 'Open Port & Exposure Risk Discovery',
    inputLabel: 'Domain / Host / IP',
    inputPlaceholder: 'api.example.ye',
    icon: <Network className="w-4 h-4 text-[#2563EB]" />,
  },
  {
    id: 'httpx',
    name: 'HTTPX',
    purpose: 'Live Web Probing, Tech, OWASP Headers & TLS',
    inputLabel: 'Targets (Single or Multiple — One Per Line)',
    inputPlaceholder: 'https://example.ye\nhttps://api.example.ye',
    icon: <Server className="w-4 h-4 text-[#2563EB]" />,
  },
  {
    id: 'kiterunner',
    name: 'Kiterunner',
    purpose: 'API Route, Swagger & Sensitive Endpoint Discovery',
    inputLabel: 'Target Web URL',
    inputPlaceholder: 'https://api.example.ye',
    icon: <Radar className="w-4 h-4 text-[#2563EB]" />,
  },
  {
    id: 'wapiti',
    name: 'Wapiti',
    purpose: 'Profile-Driven DAST Assessment (Safe / Light / Deep)',
    inputLabel: 'Target URL',
    inputPlaceholder: 'https://example.ye',
    icon: <Cpu className="w-4 h-4 text-[#EA580C]" />,
  },
  {
    id: 'nuclei',
    name: 'Nuclei',
    purpose: 'Catalog-Driven Vulnerability Template Scan',
    inputLabel: 'Target Domain / URL',
    inputPlaceholder: 'https://example.ye',
    icon: <ShieldAlert className="w-4 h-4 text-[#DC2626]" />,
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
  const [mode, setMode] = useState<ScanMode>(initialMode || 'sequential');
  const [targetInput, setTargetInput] = useState(initialTarget || '');
  const [authorized, setAuthorized] = useState(false);
  const [selectedTool, setSelectedTool] = useState<ToolId>(initialTool || 'origin');
  const [showAdvanced, setShowAdvanced] = useState(true);
  const [selectedTemplates, setSelectedTemplates] = useState<string[]>([]);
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

  const handleModeSwitch = (nextMode: ScanMode) => {
    if (nextMode === mode) return;
    setMode(nextMode);
    setErrorMsg(null);
    if (targetInput.trim() && !validation.valid) {
      setTargetInput('');
      setModeNotice('Incompatible target input was cleared when switching scan mode.');
    } else {
      setModeNotice('Incompatible mode-specific settings were reset.');
    }
  };

  const handleSubmitSequential = async () => {
    if (!validation.valid || !validation.normalizedHost) {
      setErrorMsg(
        validation.errorCode === 'SSRF_BLOCKED'
          ? targetPolicy.local_lab_enabled
            ? 'Scope Rejected: Loopback, link-local, and unregistered internal targets are blocked.'
            : 'Scope Rejected: Loopback, link-local, and internal reserved ranges are blocked.'
          : targetPolicy.local_lab_enabled && targetPolicy.registered_lab_targets.length > 0
          ? 'Invalid Target: Enter a valid public external domain (e.g., example.ye) or a registered local lab target.'
          : 'Invalid Target: Please enter a valid public external domain (e.g., example.ye).'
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
      setErrorMsg(err instanceof Error ? err.message : 'Scheduling Failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmitIndependent = async () => {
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

    if (selectedTool === 'nuclei' && selectedTemplates.length === 0) {
      showErrorTop('Validation Failed: Complete Step 1 and select at least one Nuclei template.');
      return;
    }
    if (
      selectedTool === 'nuclei' &&
      (!nucleiReadiness.checked ||
        nucleiReadiness.readyCount <= 0 ||
        nucleiReadiness.evaluatedTarget !== targetInput.trim())
    ) {
      showErrorTop(
        'Readiness Required: Complete Step 3 (Preview & Readiness) and verify at least 1 Ready template for this target before starting.'
      );
      return;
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
      showErrorTop(err instanceof Error ? err.message : 'Scheduling Failed');
    } finally {
      setSubmitting(false);
    }
  };

  const currentToolMeta = INDEPENDENT_TOOLS.find((t) => t.id === selectedTool) || INDEPENDENT_TOOLS[0];

  return (
    <div ref={topBannerRef} className="space-y-4">
      {/* Mode Switch Tabs */}
      <div className="enterprise-card p-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => handleModeSwitch('sequential')}
            className={`px-4 py-2 text-xs font-semibold rounded-[4px] ${
              mode === 'sequential'
                ? 'bg-[#2563EB] text-white'
                : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
            }`}
          >
            Sequential Scanning
          </button>
          <button
            type="button"
            onClick={() => handleModeSwitch('independent')}
            className={`px-4 py-2 text-xs font-semibold rounded-[4px] ${
              mode === 'independent'
                ? 'bg-[#2563EB] text-white'
                : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
            }`}
          >
            Independent Scanning
          </button>
        </div>
        <button
          type="button"
          onClick={onBack}
          className="px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50 flex items-center gap-1"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back</span>
        </button>
      </div>

      {modeNotice && (
        <div className="p-2.5 rounded-[6px] bg-blue-50 border border-blue-200 text-xs text-[#0F1E36] flex items-center justify-between">
          <span>{modeNotice}</span>
          <button type="button" onClick={() => setModeNotice(null)} className="text-slate-500">
            ×
          </button>
        </div>
      )}

      {errorMsg && (
        <div className="p-3 rounded-[6px] bg-red-50 border border-red-200 text-[#DC2626] text-xs font-medium flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span dir="auto">{errorMsg}</span>
        </div>
      )}

      {/* SEQUENTIAL MODE */}
      {mode === 'sequential' && (
        <div className="space-y-4">
          <div className="enterprise-card p-4 space-y-3">
            <h3 className="text-sm font-bold text-[#0F1E36]">Target Configuration</h3>
            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1">
                Target Domain
              </label>
              <input
                type="text"
                value={targetInput}
                onChange={(e) => {
                  setTargetInput(e.target.value);
                  setErrorMsg(null);
                }}
                placeholder={
                  targetPolicy.local_lab_enabled && targetPolicy.registered_lab_targets.length > 0
                    ? `example.ye (or ${targetPolicy.registered_lab_targets[0].display_target})`
                    : 'example.ye (or https://example.ye)'
                }
                className="tabular-tech w-full px-3 py-2 text-xs border border-[#E2E8F0] rounded-[4px] focus:outline-none focus:border-[#2563EB]"
              />
              {targetPolicy.local_lab_enabled && targetPolicy.registered_lab_targets.length > 0 && (
                <div className="mt-2 p-2.5 rounded-[4px] bg-blue-50/70 border border-blue-200 text-xs flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-[#0F1E36]">Local Lab Mode:</span>
                  {targetPolicy.registered_lab_targets.map((lt) => (
                    <button
                      key={lt.id}
                      type="button"
                      onClick={() => {
                        setTargetInput(lt.display_target);
                        setErrorMsg(null);
                      }}
                      className="tabular-tech px-2 py-0.5 rounded-[4px] bg-white border border-blue-300 text-[#2563EB] hover:bg-blue-100 font-medium"
                      title={lt.description || lt.id}
                    >
                      {lt.display_target}
                    </button>
                  ))}
                </div>
              )}
              {targetInput.trim() && validation.valid && validation.normalizedHost && (
                <div className="mt-2 p-2.5 rounded-[4px] bg-slate-50 border border-[#E2E8F0] text-xs flex flex-wrap items-center justify-between gap-2">
                  {validation.isLabTarget && validation.normalizedTarget ? (
                    <>
                      <span>
                        Authorized Local Lab Target:{' '}
                        <strong className="tabular-tech text-[#2563EB]">{validation.normalizedTarget}</strong>
                      </span>
                      <span className="text-slate-600">
                        Isolated Docker lab scope ({validation.matchedLabId}) — infrastructure remains strictly blocked
                      </span>
                    </>
                  ) : (
                    <>
                      <span>
                        Normalized Domain:{' '}
                        <strong className="tabular-tech text-[#2563EB]">{validation.normalizedHost}</strong>
                      </span>
                      <span className="text-slate-600">
                        Scope Summary: Root domain + authorized subdomains only (third-party assets excluded)
                      </span>
                    </>
                  )}
                </div>
              )}
            </div>
          </div>

          <div className="enterprise-card p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-bold text-[#0F1E36]">Workflow Preview</h3>
              <span className="text-[11px] font-medium text-slate-500">
                Dynamic server-managed selection (no manual port/template overrides)
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-semibold">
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
                  <span className="px-2.5 py-1.5 rounded-[4px] bg-slate-100 border border-[#E2E8F0] text-[#0F1E36]">
                    {step}
                  </span>
                  <span className="text-slate-400">→</span>
                </React.Fragment>
              ))}
              <span className="px-2.5 py-1.5 rounded-[4px] bg-blue-50 border border-blue-200 text-[#0F1E36]">
                Nuclei
              </span>
              <span className="text-slate-400">→</span>
              <span className="px-2.5 py-1.5 rounded-[4px] bg-green-50 border border-green-200 text-[#16A34A]">
                Result Processing
              </span>
            </div>

            <div className="p-2.5 rounded-[4px] bg-amber-50 border border-amber-200 text-amber-800 text-xs flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>
                Tool flags and eligible templates are dynamically chosen by the backend; stages may be skipped or blocked based on scope, safety, or readiness.
              </span>
            </div>
          </div>

          <div className="enterprise-card p-4 space-y-3">
            <label className="flex items-center gap-2 text-xs font-semibold text-[#0F1E36] cursor-pointer">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
                className="accent-[#2563EB] w-4 h-4"
              />
              <span>I confirm that I am authorized to scan this target</span>
            </label>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={onBack}
                className="px-4 py-2 text-xs font-semibold border border-[#E2E8F0] rounded-[4px]"
              >
                Back
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={handleSubmitSequential}
                className="px-4 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 rounded-[4px] flex items-center gap-1.5"
              >
                {submitting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                <span>Start Sequential Scan</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* INDEPENDENT MODE */}
      {mode === 'independent' && (
        <div className="space-y-4">
          {/* 7 Tool Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {INDEPENDENT_TOOLS.map((tool) => (
              <button
                key={tool.id}
                type="button"
                onClick={() => {
                  setSelectedTool(tool.id);
                  setErrorMsg(null);
                }}
                className={`enterprise-card p-3.5 text-left transition-colors ${
                  selectedTool === tool.id
                    ? 'border-[#2563EB] bg-blue-50/40'
                    : 'hover:bg-slate-50'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-bold text-[#0F1E36] flex items-center gap-2">
                    {tool.icon}
                    <span>{tool.name}</span>
                  </span>
                  {selectedTool === tool.id && <CheckCircle2 className="w-4 h-4 text-[#2563EB]" />}
                </div>
                <div className="text-xs text-slate-600 mt-1">{tool.purpose}</div>
                <div className="text-[11px] text-slate-400 mt-1">Input: {tool.inputLabel}</div>
              </button>
            ))}
          </div>

          {/* Tool-Specific Input + Basic/Advanced Configuration */}
          <div className="enterprise-card p-4 space-y-4">
            <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-2">
              <h3 className="text-sm font-bold text-[#0F1E36]">
                {currentToolMeta.name} — Configuration
              </h3>
              {(selectedTool === 'naabu' || selectedTool === 'wapiti') && (
                <button
                  type="button"
                  onClick={() => setShowAdvanced((s) => !s)}
                  className="text-xs font-semibold text-[#2563EB] hover:underline"
                >
                  {showAdvanced ? 'Hide Tool Options' : 'Show Tool Options'}
                </button>
              )}
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="block text-xs font-semibold text-slate-700">
                  {currentToolMeta.inputLabel}
                </label>
                {selectedTool === 'httpx' && targetInput.trim() && (
                  <span
                    className={`tabular-tech text-[11px] px-2 py-0.5 rounded-[4px] border font-semibold ${
                      multiValidation.valid
                        ? 'bg-green-50 text-[#16A34A] border-green-200'
                        : 'bg-red-50 text-[#DC2626] border-red-200'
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
                  className="tabular-tech w-full px-3 py-2 text-xs border border-[#E2E8F0] rounded-[4px] focus:outline-none focus:border-[#2563EB]"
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
                  className="tabular-tech w-full px-3 py-2 text-xs border border-[#E2E8F0] rounded-[4px] focus:outline-none focus:border-[#2563EB]"
                />
              )}
            </div>

            {showAdvanced && selectedTool === 'naabu' && (
              <div className="space-y-2.5">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    Authorized Port Preset{' '}
                    <span className="font-normal text-slate-500">(Select preset or Custom)</span>
                  </label>
                  <select
                    value={portPreset}
                    onChange={(e) => setPortPreset(e.target.value)}
                    className="w-full sm:w-auto px-3 py-2 text-xs font-medium border border-[#E2E8F0] rounded-[4px] bg-white"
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
                    <label className="block text-xs font-semibold text-slate-700 mb-1">
                      Custom Ports / Ranges
                    </label>
                    <input
                      type="text"
                      value={customPorts}
                      onChange={(e) => setCustomPorts(e.target.value)}
                      placeholder="e.g., 80,443,8080,8443 or 1-1000"
                      className="tabular-tech w-full px-3 py-2 text-xs border border-[#E2E8F0] rounded-[4px]"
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
                <div className="space-y-3">
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                      Wapiti Scan Profile
                    </label>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                      {WAPITI_PROFILES.map((prof) => (
                        <button
                          key={prof.value}
                          type="button"
                          onClick={() => setWapitiProfile(prof.value)}
                          className={`p-2.5 text-left rounded-[6px] border text-xs transition-colors ${
                            wapitiProfile === prof.value
                              ? 'border-[#2563EB] bg-blue-50/50'
                              : 'border-[#E2E8F0] bg-white hover:bg-slate-50'
                          }`}
                        >
                          <div className="font-bold text-[#0F1E36]">{prof.label}</div>
                          <div className="text-[11px] text-slate-500 mt-0.5">{prof.desc}</div>
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="space-y-2">
                    <div>
                      <label className="block text-xs font-semibold text-slate-700 mb-1">
                        Wapiti 3.3.2 Module Preset{' '}
                        <span className="font-normal text-slate-500">(7 official suites or Custom)</span>
                      </label>
                      <select
                        value={presetSelectValue}
                        onChange={(e) => handleWapitiPresetChange(e.target.value)}
                        className="w-full sm:w-auto px-3 py-2 text-xs font-medium border border-[#E2E8F0] rounded-[4px] bg-white"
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
                      <label className="block text-xs font-semibold text-slate-700 mb-1">
                        Wapiti 3.3.2 Official Modules (Optional Manual Override)
                      </label>
                      <input
                        type="text"
                        value={wapitiModules}
                        onChange={(e) => setWapitiModules(e.target.value)}
                        placeholder="Leave empty for Profile Default (or enter any of the 38 official Wapiti 3.3.2 modules, e.g., sql,timesql)"
                        className="tabular-tech w-full px-3 py-2 text-xs border border-[#E2E8F0] rounded-[4px]"
                      />
                    </div>
                  </div>
                </div>
              );
            })()}
          </div>

          {/* Nuclei Rate Limit & Concurrency + Guided 3-Step Template Selection (only when Nuclei is selected) */}
          {selectedTool === 'nuclei' && (
            <>
              <div className="enterprise-card p-4 space-y-2.5">
                <div className="text-xs font-bold text-[#0F1E36]">
                  Nuclei Execution Speed Controls
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">
                      Rate Limit (Requests / Second)
                    </label>
                    <select
                      value={nucleiRateLimit}
                      onChange={(e) => setNucleiRateLimit(e.target.value)}
                      className="w-full px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] rounded-[4px] bg-white"
                    >
                      <option value="50">50 req/s — Gentle (Low Server Load)</option>
                      <option value="100">100 req/s — Moderate</option>
                      <option value="150">150 req/s — Balanced (Default)</option>
                      <option value="250">250 req/s — Fast</option>
                      <option value="300">300 req/s — Maximum Allowed</option>
                    </select>
                    <div className="text-[11px] text-slate-500 mt-1">
                      Maximum HTTP requests sent per second to the target (1–300).
                    </div>
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">
                      Parallel Templates (Concurrency)
                    </label>
                    <select
                      value={nucleiConcurrency}
                      onChange={(e) => setNucleiConcurrency(e.target.value)}
                      className="w-full px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] rounded-[4px] bg-white"
                    >
                      <option value="5">5 parallel templates — Very Gentle</option>
                      <option value="10">10 parallel templates — Gentle</option>
                      <option value="25">25 parallel templates — Balanced (Default)</option>
                      <option value="40">40 parallel templates — Fast</option>
                      <option value="50">50 parallel templates — Maximum Allowed</option>
                    </select>
                    <div className="text-[11px] text-slate-500 mt-1">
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
                onReadinessChange={setNucleiReadiness}
              />
            </>
          )}

          {/* Review & Authorization */}
          {(() => {
            const isNuclei = selectedTool === 'nuclei';
            const nucleiTargetReady = isNuclei && validation.valid && Boolean(targetInput.trim());
            const nucleiTemplatesReady = isNuclei && selectedTemplates.length > 0;
            const nucleiPreviewVerified =
              isNuclei &&
              nucleiReadiness.checked &&
              nucleiReadiness.readyCount > 0 &&
              nucleiReadiness.evaluatedTarget === targetInput.trim();
            const nucleiGateBlocked =
              isNuclei && (!nucleiTargetReady || !nucleiTemplatesReady || !nucleiPreviewVerified || !authorized);

            let nucleiBlockHint = '';
            if (isNuclei) {
              if (!nucleiTargetReady) {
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
              <div className="enterprise-card p-4 space-y-3">
                <div className="flex items-center gap-2 text-xs font-bold text-[#0F1E36]">
                  <ShieldCheck className="w-4 h-4 text-[#16A34A]" />
                  <span>Review &amp; Authorization ({currentToolMeta.name} Only — No Chained Tools)</span>
                </div>

                {isNuclei && (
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
                        className={`px-2.5 py-1.5 rounded-[4px] border flex items-center gap-1.5 font-semibold ${
                          chk.ok
                            ? 'bg-green-50 border-green-200 text-[#16A34A]'
                            : 'bg-slate-50 border-[#E2E8F0] text-slate-500'
                        }`}
                      >
                        <CheckCircle2 className={`w-3.5 h-3.5 shrink-0 ${chk.ok ? 'text-[#16A34A]' : 'text-slate-400'}`} />
                        <span>{chk.label}</span>
                      </div>
                    ))}
                  </div>
                )}

                <label className="flex items-center gap-2 text-xs font-semibold text-[#0F1E36] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={authorized}
                    onChange={(e) => setAuthorized(e.target.checked)}
                    className="accent-[#2563EB] w-4 h-4"
                  />
                  <span>I confirm that I am authorized to scan this target</span>
                </label>

                {nucleiBlockHint && (
                  <div className="p-2 rounded-[4px] bg-amber-50 border border-amber-200 text-amber-800 text-xs flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>{nucleiBlockHint}</span>
                  </div>
                )}

                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={onBack}
                    className="px-4 py-2 text-xs font-semibold border border-[#E2E8F0] rounded-[4px]"
                  >
                    Back / Change Tool
                  </button>
                  <button
                    type="button"
                    disabled={submitting || nucleiGateBlocked}
                    onClick={handleSubmitIndependent}
                    className="px-4 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 disabled:cursor-not-allowed rounded-[4px] flex items-center gap-1.5"
                  >
                    {submitting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                    <span>Start Independent Scan</span>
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
