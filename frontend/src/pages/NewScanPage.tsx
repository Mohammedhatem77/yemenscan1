import React, { useEffect, useState } from 'react';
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
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { ScanMode, ToolId } from '../types/yemscan';
import { validateTargetInput } from '../utils/security';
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
    id: 'subfinder',
    name: 'Subfinder',
    purpose: 'Passive Subdomain Enumeration',
    inputLabel: 'Root Domain',
    expectedFormat: 'Authorized external root domain (e.g., example.ye)',
    inputPlaceholder: 'example.ye',
    icon: <Globe className="w-4 h-4 text-[#06B6D4]" />,
  },
  {
    id: 'naabu',
    name: 'Naabu',
    purpose: 'Open Port Discovery',
    inputLabel: 'Host / Domain',
    expectedFormat: 'Single authorized external host or domain (no wide CIDR / internal LAN)',
    inputPlaceholder: 'api.example.ye',
    icon: <Network className="w-4 h-4 text-[#3B82F6]" />,
  },
  {
    id: 'httpx',
    name: 'HTTPX',
    purpose: 'Web Service & Tech Probing',
    inputLabel: 'Host / Domain or URL',
    expectedFormat: 'External hostname or HTTP/HTTPS URL',
    inputPlaceholder: 'https://example.ye',
    icon: <Server className="w-4 h-4 text-[#10B981]" />,
  },
  {
    id: 'kiterunner',
    name: 'Kiterunner',
    purpose: 'API Route Discovery',
    inputLabel: 'Target URL',
    expectedFormat: 'Valid HTTP/HTTPS web service URL',
    inputPlaceholder: 'https://api.example.ye',
    icon: <Radar className="w-4 h-4 text-[#A855F7]" />,
  },
  {
    id: 'nuclei',
    name: 'Nuclei',
    purpose: 'Template-Based Vulnerability Scan',
    inputLabel: 'Target Domain / URL',
    expectedFormat: 'External domain or URL matching selected template protocols',
    inputPlaceholder: 'https://example.ye',
    icon: <ShieldAlert className="w-4 h-4 text-[#EF4444]" />,
  },
  {
    id: 'wapiti',
    name: 'Wapiti',
    purpose: 'Web Application DAST Assessment',
    inputLabel: 'Target URL',
    expectedFormat: 'Authorized external HTTP/HTTPS web application URL (no WAF bypass)',
    inputPlaceholder: 'https://example.ye',
    icon: <Cpu className="w-4 h-4 text-[#F97316]" />,
  },
];

export const NewScanPage: React.FC<NewScanPageProps> = ({
  onBack,
  onStartSequential,
  onStartIndependent,
}) => {
  const { tr } = useLanguage();
  const [mode, setMode] = useState<ScanMode>('sequential');
  const [targetInput, setTargetInput] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [selectedTool, setSelectedTool] = useState<ToolId>('subfinder');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [selectedTemplates, setSelectedTemplates] = useState<string[]>([]);
  const [nucleiRepoStatus, setNucleiRepoStatus] = useState<'Active' | 'Staging'>('Active');
  const [portPreset, setPortPreset] = useState('top-100');
  const [wapitiModules, setWapitiModules] = useState('http_headers,csp,cookieflags');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [modeNotice, setModeNotice] = useState<string | null>(null);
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

  const validation = validateTargetInput(targetInput, undefined, undefined, {
    localLabEnabled: targetPolicy.local_lab_enabled,
    registeredLabTargets: targetPolicy.registered_lab_targets,
  });

  // Spec p.7: Retain target only if valid for new mode; reset incompatible settings with notice
  const handleModeSwitch = (nextMode: ScanMode) => {
    if (nextMode === mode) return;
    setMode(nextMode);
    setErrorMsg(null);
    setShowAdvanced(false);
    setSelectedTemplates([]);
    setPortPreset('top-100');
    setWapitiModules('http_headers,csp,cookieflags');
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
    setShowAdvanced(false);
    setErrorMsg(null);
    if (nextTool !== 'nuclei' && selectedTemplates.length > 0) {
      setSelectedTemplates([]);
      setModeNotice('Nuclei template selection was cleared when switching independent tool.');
    }
  };

  const handleResetToolSettings = () => {
    setPortPreset('top-100');
    setWapitiModules('http_headers,csp,cookieflags');
    setShowAdvanced(false);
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
    if (!validation.valid || !validation.normalizedHost) {
      setErrorMsg(
        validation.errorCode === 'SSRF_BLOCKED'
          ? 'Scope Rejected: Internal or loopback addresses are not permitted.'
          : 'Invalid Input: Target must match the selected tool input format.'
      );
      return;
    }
    if (selectedTool === 'nuclei') {
      if (nucleiRepoStatus === 'Staging') {
        setErrorMsg(
          'Staging Only: The active Nuclei repository version is in Staging preview and cannot be executed.'
        );
        return;
      }
      if (selectedTemplates.length === 0) {
        setErrorMsg('Validation Failed: Select at least one eligible Nuclei template.');
        return;
      }
    }
    if (!authorized) {
      setErrorMsg('Authorization confirmation is mandatory before starting an independent scan.');
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      let normalizedValue: string;
      if (validation.isLabTarget && validation.normalizedTarget) {
        if (selectedTool === 'naabu') {
          normalizedValue = validation.normalizedTarget.replace(/^https?:\/\//i, '').split('/')[0];
        } else {
          normalizedValue = validation.normalizedTarget;
        }
      } else {
        normalizedValue =
          selectedTool === 'httpx' || selectedTool === 'kiterunner' || selectedTool === 'wapiti'
            ? targetInput.trim().startsWith('http')
              ? targetInput.trim()
              : `https://${validation.normalizedHost}`
            : validation.normalizedHost || targetInput.trim();
      }
      await onStartIndependent(selectedTool, normalizedValue, selectedTemplates, {
        portPreset,
        wapitiModules,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Scheduling Failed';
      setErrorMsg(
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
    <div className="space-y-4">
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
          <span>{errorMsg}</span>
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
          {/* Select Tool: 6 Official Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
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

          {/* Tool-Specific Target & Basic/Advanced Settings (Spec pp.8–10: No free CLI commands or arbitrary YAML) */}
          <div className="bento-card p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E293B] pb-2.5">
              <div>
                <h3 className="text-sm font-bold text-white">
                  {currentToolMeta.name} — Target &amp; Basic Settings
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
                    {showAdvanced ? 'Basic Settings Only' : 'Advanced Settings'}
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
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                {currentToolMeta.inputLabel}
              </label>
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
            </div>

            {showAdvanced && selectedTool === 'naabu' && (
              <div>
                <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                  Authorized Port Preset (Server-Enforced Safe Bounds)
                </label>
                <select
                  value={portPreset}
                  onChange={(e) => setPortPreset(e.target.value)}
                  className="px-3 py-2 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
                >
                  <option value="top-100">Top 100 Ports (Default)</option>
                  <option value="top-1000">Top 1000 Ports</option>
                </select>
              </div>
            )}

            {showAdvanced && selectedTool === 'wapiti' && (
              <div>
                <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                  Approved DAST Assessment Modules (No Active Exploitation / No WAF Bypass)
                </label>
                <select
                  value={wapitiModules}
                  onChange={(e) => setWapitiModules(e.target.value)}
                  className="tabular-tech px-3 py-2 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
                >
                  <option value="http_headers,csp,cookieflags">
                    http_headers,csp,cookieflags (Passive Web Posture)
                  </option>
                  <option value="http_headers,csp,cookieflags,xss,sql">
                    http_headers,csp,cookieflags,xss,sql (Standard DAST Allowlist)
                  </option>
                </select>
              </div>
            )}
          </div>

          {/* Nuclei Template Selection Sub-Screen (Spec p.11) */}
          {selectedTool === 'nuclei' && (
            <NucleiTemplateSelection
              selectedIds={selectedTemplates}
              onChangeSelected={setSelectedTemplates}
              onRepoStatusResolved={setNucleiRepoStatus}
            />
          )}

          {/* Review & Authorization (Spec p.8 & p.10: Single tool only, no automatic chaining) */}
          <div className="bento-card p-4 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-[#1E293B]">
              <div className="flex items-center gap-2 text-xs font-bold text-white">
                <ShieldCheck className="w-4 h-4 text-[#10B981]" />
                <span>Review &amp; Authorization</span>
              </div>
              <span className="text-[11px] font-mono text-slate-400">
                Single-tool isolated execution • No automatic chaining
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
              <div className="p-2.5 rounded-lg bg-[#0D1321] border border-[#1E293B]">
                <div className="text-slate-400 text-[11px]">Selected Tool</div>
                <div className="font-semibold text-white mt-0.5">{currentToolMeta.name}</div>
              </div>
              <div className="p-2.5 rounded-lg bg-[#0D1321] border border-[#1E293B]">
                <div className="text-slate-400 text-[11px]">Normalized Target</div>
                <div className="tabular-tech font-semibold text-[#38BDF8] mt-0.5 truncate">
                  {validation.valid && validation.normalizedHost ? validation.normalizedHost : 'Pending valid input'}
                </div>
              </div>
              <div className="p-2.5 rounded-lg bg-[#0D1321] border border-[#1E293B]">
                <div className="text-slate-400 text-[11px]">Configuration</div>
                <div className="tabular-tech text-slate-200 mt-0.5 truncate">
                  {selectedTool === 'nuclei'
                    ? `${selectedTemplates.length} template(s) • Repo ${nucleiRepoStatus}`
                    : selectedTool === 'naabu'
                    ? `Ports: ${portPreset}`
                    : selectedTool === 'wapiti'
                    ? `Modules: ${wapitiModules}`
                    : 'Server-approved defaults'}
                </div>
              </div>
            </div>

            <label className="flex items-center gap-2.5 text-xs font-medium text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
                className="accent-[#3B82F6] w-4 h-4 rounded"
              />
              <span>I confirm that I am authorized to scan this target</span>
            </label>

            <div className="flex justify-end gap-2.5 pt-1 border-t border-[#1E293B]">
              <button
                type="button"
                onClick={onBack}
                className="px-4 py-2 text-xs font-semibold text-slate-300 bg-[#0D1321] border border-[#1E293B] rounded-lg hover:bg-[#162033] hover:text-white"
              >
                Back / Change Tool
              </button>
              <button
                type="button"
                disabled={submitting || (selectedTool === 'nuclei' && nucleiRepoStatus === 'Staging')}
                title={
                  selectedTool === 'nuclei' && nucleiRepoStatus === 'Staging'
                    ? 'Execution disabled while repository is in Staging Only state'
                    : undefined
                }
                onClick={() => void handleSubmitIndependent()}
                className="px-4 py-2 text-xs font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 rounded-lg flex items-center gap-1.5 shadow-[0_0_18px_rgba(59,130,246,0.3)] transition-all"
              >
                {submitting ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Play className="w-3.5 h-3.5" />
                )}
                <span>{submitting ? 'Submitting...' : 'Start Independent Scan'}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
