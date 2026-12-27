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
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { ScanMode, ToolId } from '../types/yemscan';
import { validateTargetInput } from '../utils/security';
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
    id: 'subfinder',
    name: 'Subfinder',
    purpose: 'Passive Subdomain Enumeration',
    inputLabel: 'Root Domain',
    inputPlaceholder: 'example.ye',
    icon: <Globe className="w-4 h-4 text-[#2563EB]" />,
  },
  {
    id: 'naabu',
    name: 'Naabu',
    purpose: 'Open Port Discovery',
    inputLabel: 'Domain / Host',
    inputPlaceholder: 'api.example.ye',
    icon: <Network className="w-4 h-4 text-[#2563EB]" />,
  },
  {
    id: 'httpx',
    name: 'HTTPX',
    purpose: 'Live Web Service & Tech Probing',
    inputLabel: 'Domain / Host or Web URL',
    inputPlaceholder: 'https://example.ye',
    icon: <Server className="w-4 h-4 text-[#2563EB]" />,
  },
  {
    id: 'kiterunner',
    name: 'Kiterunner',
    purpose: 'API Route & Endpoint Discovery',
    inputLabel: 'Target Web URL',
    inputPlaceholder: 'https://api.example.ye',
    icon: <Radar className="w-4 h-4 text-[#2563EB]" />,
  },
  {
    id: 'nuclei',
    name: 'Nuclei',
    purpose: 'Template-Based Vulnerability Scan',
    inputLabel: 'Target Domain / URL',
    inputPlaceholder: 'https://example.ye',
    icon: <ShieldAlert className="w-4 h-4 text-[#DC2626]" />,
  },
  {
    id: 'wapiti',
    name: 'Wapiti',
    purpose: 'Safe Read-Only DAST Assessment',
    inputLabel: 'Target URL',
    inputPlaceholder: 'https://example.ye',
    icon: <Cpu className="w-4 h-4 text-[#EA580C]" />,
  },
];

export const NewScanPage: React.FC<NewScanPageProps> = ({
  onBack,
  onStartSequential,
  onStartIndependent,
}) => {
  const [mode, setMode] = useState<ScanMode>('sequential');
  const [targetInput, setTargetInput] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [selectedTool, setSelectedTool] = useState<ToolId>('subfinder');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [selectedTemplates, setSelectedTemplates] = useState<string[]>([]);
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
    if (!validation.valid) {
      setErrorMsg(
        validation.errorCode === 'SSRF_BLOCKED'
          ? 'Scope Rejected: Internal or loopback addresses are not permitted.'
          : 'Invalid Input: Target must match the selected tool input format.'
      );
      return;
    }
    if (selectedTool === 'nuclei' && selectedTemplates.length === 0) {
      setErrorMsg('Validation Failed: Please select at least one Nuclei template.');
      return;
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
      setErrorMsg(err instanceof Error ? err.message : 'Scheduling Failed');
    } finally {
      setSubmitting(false);
    }
  };

  const currentToolMeta = INDEPENDENT_TOOLS.find((t) => t.id === selectedTool) || INDEPENDENT_TOOLS[0];

  return (
    <div className="space-y-4">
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
          <span>{errorMsg}</span>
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
          {/* 6 Tool Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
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
                {currentToolMeta.name} — Basic Settings
              </h3>
              {(selectedTool === 'naabu' || selectedTool === 'wapiti') && (
                <button
                  type="button"
                  onClick={() => setShowAdvanced((s) => !s)}
                  className="text-xs font-semibold text-[#2563EB] hover:underline"
                >
                  {showAdvanced ? 'Hide Advanced Settings' : 'Show Advanced Settings'}
                </button>
              )}
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1">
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
                className="tabular-tech w-full px-3 py-2 text-xs border border-[#E2E8F0] rounded-[4px]"
              />
            </div>

            {showAdvanced && selectedTool === 'naabu' && (
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Authorized Port Preset
                </label>
                <select
                  value={portPreset}
                  onChange={(e) => setPortPreset(e.target.value)}
                  className="px-3 py-2 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
                >
                  <option value="top-100">Top 100 Ports (Safe Default)</option>
                  <option value="top-1000">Top 1000 Ports</option>
                </select>
              </div>
            )}

            {showAdvanced && selectedTool === 'wapiti' && (
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Approved Safe DAST Modules
                </label>
                <input
                  type="text"
                  value={wapitiModules}
                  onChange={(e) => setWapitiModules(e.target.value)}
                  className="tabular-tech w-full px-3 py-2 text-xs border border-[#E2E8F0] rounded-[4px]"
                />
              </div>
            )}
          </div>

          {/* Nuclei Template Selection (only when Nuclei is selected) */}
          {selectedTool === 'nuclei' && (
            <NucleiTemplateSelection
              selectedIds={selectedTemplates}
              onChangeSelected={setSelectedTemplates}
            />
          )}

          {/* Review & Authorization */}
          <div className="enterprise-card p-4 space-y-3">
            <div className="flex items-center gap-2 text-xs font-bold text-[#0F1E36]">
              <ShieldCheck className="w-4 h-4 text-[#16A34A]" />
              <span>Review &amp; Authorization ({currentToolMeta.name} Only — No Chained Tools)</span>
            </div>
            <label className="flex items-center gap-2 text-xs font-semibold text-[#0F1E36] cursor-pointer">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
                className="accent-[#2563EB] w-4 h-4"
              />
              <span>I confirm that I am authorized to scan this target</span>
            </label>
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
                disabled={submitting}
                onClick={handleSubmitIndependent}
                className="px-4 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 rounded-[4px] flex items-center gap-1.5"
              >
                {submitting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                <span>Start Independent Scan</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
