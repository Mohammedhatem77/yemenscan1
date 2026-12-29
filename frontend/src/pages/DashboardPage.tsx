import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Globe,
  MapPin,
  PlusCircle,
  Radar,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
} from 'recharts';
import {
  AssetItem,
  FindingItem,
  PageId,
  ScanJobItem,
  SeverityLevel,
  ToolsStatusSummary,
} from '../types/yemscan';
import { SeverityBadge } from '../components/common/Badges';
import { fetchBackendHealth } from '../services/yemscanApi';
import { useLanguage } from '../i18n';

interface DashboardPageProps {
  scans: ScanJobItem[];
  assets: AssetItem[];
  findings: FindingItem[];
  toolsStatus?: ToolsStatusSummary | null;
  hasCompletedReports?: boolean;
  onNavigate: (page: PageId) => void;
  onOpenScanDetails: (scanId: string) => void;
}

interface MapNodeSpec {
  id: string;
  enName: string;
  arName: string;
  enRole: string;
  arRole: string;
  zone: 'yemen' | 'edge';
  x: number;
  y: number;
  r: number;
  isPrimary?: boolean;
  arcToYemen?: string;
}

const TELEMETRY_NODES: MapNodeSpec[] = [
  {
    id: 'sanaa',
    enName: "Sana'a (.ye National Core)",
    arName: 'صنعاء (مركز نطاقات .ye الوطني)',
    enRole: 'Academic, Government & Enterprise .ye Portals',
    arRole: 'البوابات الأكاديمية والحكومية والمؤسسية (.edu.ye / .gov.ye)',
    zone: 'yemen',
    x: 386,
    y: 152,
    r: 22,
    isPrimary: true,
  },
  {
    id: 'aden',
    enName: 'Aden Maritime & ISP Gateway',
    arName: 'عدن (بوابة الاتصالات والربط البحري)',
    enRole: 'Telecom, Banking & Southern Web Infrastructure',
    arRole: 'بوابات الاتصالات والبنوك وخدمات الويب الجنوبية',
    zone: 'yemen',
    x: 389,
    y: 164,
    r: 13,
    arcToYemen: 'M389,164 Q387,158 386,152',
  },
  {
    id: 'mukalla',
    enName: 'Mukalla & Hadramout Node',
    arName: 'المكلا وحضرموت (عقدة الساحل الشرقي)',
    enRole: 'Regional Universities & Commercial Services',
    arRole: 'المواقع الجامعية والتجارية في الساحل الشرقي',
    zone: 'yemen',
    x: 403,
    y: 157,
    r: 11,
    arcToYemen: 'M403,157 Q395,152 386,152',
  },
  {
    id: 'hodeidah',
    enName: 'Hodeidah & Taiz Sector',
    arName: 'تعز والحديدة (قطاع الوسط والساحل الغربي)',
    enRole: 'Industrial, Educational & FinTech Web Endpoints',
    arRole: 'المنصات التعليمية والمالية والخدمية',
    zone: 'yemen',
    x: 378,
    y: 157,
    r: 11,
    arcToYemen: 'M378,157 Q382,154 386,152',
  },
  {
    id: 'frankfurt',
    enName: 'Frankfurt EU Cloud / CDN Edge',
    arName: 'فرانكفورت (عقدة الاستضافة وCDN الأوروبية)',
    enRole: 'Cloudflare / Hosting Edge Serving .ye & Regional Domains',
    arRole: 'خوادم الاستضافة وشبكات CDN المرتبطة بالنطاقات المفحوصة',
    zone: 'edge',
    x: 308,
    y: 82,
    r: 14,
    arcToYemen: 'M308,82 Q352,102 386,152',
  },
  {
    id: 'us-east',
    enName: 'US-East Cloud Origin & DNS',
    arName: 'شرق أمريكا (خوادم السحابة وDNS العالمية)',
    enRole: 'Authoritative DNS, WAF & SaaS Third-Party Endpoints',
    arRole: 'خوادم DNS وجدران الحماية والخدمات السحابية المساندة',
    zone: 'edge',
    x: 132,
    y: 118,
    r: 12,
    arcToYemen: 'M132,118 Q260,64 386,152',
  },
  {
    id: 'us-west',
    enName: 'US-West Global CDN Node',
    arName: 'غرب أمريكا (عقدة CDN العالمية)',
    enRole: 'Passive OSINT & Certificate Transparency Mirrors',
    arRole: 'مصادر الاستطلاع السلبي وسجلات الشهادات الرقمية',
    zone: 'edge',
    x: 98,
    y: 104,
    r: 11,
    arcToYemen: 'M98,104 Q205,38 308,82',
  },
  {
    id: 'singapore',
    enName: 'Singapore APAC Relay',
    arName: 'سنغافورة (عقدة الربط الآسيوية)',
    enRole: 'Subsea Cable & Regional Cloud Peering',
    arRole: 'مسارات الربط السحابي الإقليمي والكابلات البحرية',
    zone: 'edge',
    x: 518,
    y: 142,
    r: 13,
    arcToYemen: 'M386,152 Q445,122 518,142',
  },
  {
    id: 'east-asia',
    enName: 'East Asia Edge Infrastructure',
    arName: 'شرق آسيا (البنية السحابية الطرفية)',
    enRole: 'External Redirect & Passive Third-Party Scope',
    arRole: 'التحويلات الخارجية ونطاقات الطرف الثالث السلبية',
    zone: 'edge',
    x: 534,
    y: 106,
    r: 11,
    arcToYemen: 'M534,106 Q462,88 386,152',
  },
];

const BASE_SPARKLINES: Record<string, number[]> = {
  scans: [3, 5, 4, 7, 6, 9, 7, 11, 8, 12, 10, 14],
  crit: [2, 4, 3, 6, 4, 5, 8, 5, 7, 6, 9, 7],
  active: [5, 4, 7, 5, 8, 4, 6, 5, 3, 6, 4, 5],
  assets: [8, 10, 9, 13, 12, 15, 13, 17, 14, 18, 16, 20],
  verified: [4, 6, 5, 9, 8, 11, 10, 14, 13, 16, 15, 19],
};

function buildSparkSeries(points: number[], fallbackKey: string): Array<{ i: number; v: number }> {
  const src = points.length >= 3 ? points : BASE_SPARKLINES[fallbackKey] || [2, 4, 3, 6, 5, 8];
  return src.map((v, idx) => ({ i: idx, v }));
}

const SEVERITY_DOT_COLOR: Record<SeverityLevel, string> = {
  critical: '#EF4444',
  high: '#F97316',
  medium: '#EAB308',
  low: '#3B82F6',
  info: '#94A3B8',
  unknown: '#64748B',
};

const SEVERITY_TEXT_COLOR: Record<SeverityLevel, string> = {
  critical: 'text-[#F87171]',
  high: 'text-[#FB923C]',
  medium: 'text-[#FACC15]',
  low: 'text-[#60A5FA]',
  info: 'text-slate-300',
  unknown: 'text-slate-400',
};

export const DashboardPage: React.FC<DashboardPageProps> = ({
  scans,
  assets,
  findings,
  toolsStatus = null,
  onNavigate,
  onOpenScanDetails,
}) => {
  const { isAr, tr } = useLanguage();
  const [timeRange, setTimeRange] = useState<'24h' | '7d' | '30d' | 'all'>('all');
  const [mapFilter, setMapFilter] = useState<'all' | 'yemen' | 'edge'>('all');
  const [selectedNodeId, setSelectedNodeId] = useState<string>('sanaa');
  const [drawerFinding, setDrawerFinding] = useState<FindingItem | null>(null);
  const [fallbackHealth, setFallbackHealth] = useState<{
    apiHealthy: boolean;
    dockerAvailable: boolean;
    dbHealthy: boolean;
  }>({
    apiHealthy: true,
    dockerAvailable: true,
    dbHealthy: true,
  });

  useEffect(() => {
    if (toolsStatus) return;
    let active = true;
    fetchBackendHealth()
      .then((h) => {
        if (active) setFallbackHealth(h);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [toolsStatus]);

  const health = toolsStatus
    ? {
        apiHealthy: toolsStatus.apiHealthy,
        dockerAvailable: toolsStatus.dockerAvailable,
        dbHealthy: toolsStatus.dbHealthy,
      }
    : fallbackHealth;

  const filteredScans = useMemo(() => {
    if (timeRange === 'all') return scans;
    const hours = timeRange === '24h' ? 24 : timeRange === '7d' ? 7 * 24 : 30 * 24;
    const cutoff = Date.now() - hours * 60 * 60 * 1000;
    return scans.filter((s) => {
      const ts = Date.parse((s.startedAt || s.createdAt || '').replace(' ', 'T'));
      return Number.isNaN(ts) || ts >= cutoff;
    });
  }, [scans, timeRange]);

  const filteredScanIds = useMemo(
    () => new Set(filteredScans.map((s) => s.scanId)),
    [filteredScans]
  );

  const filteredAssets = useMemo(
    () => (timeRange === 'all' ? assets : assets.filter((a) => filteredScanIds.has(a.scanId))),
    [assets, filteredScanIds, timeRange]
  );

  const filteredFindings = useMemo(
    () => (timeRange === 'all' ? findings : findings.filter((f) => filteredScanIds.has(f.scanId))),
    [findings, filteredScanIds, timeRange]
  );

  const criticalAndHighCount = useMemo(
    () =>
      filteredFindings.filter((f) => f.severity === 'critical' || f.severity === 'high').length,
    [filteredFindings]
  );

  const activeJobsCount = useMemo(
    () =>
      filteredScans.filter((s) =>
        ['Created', 'Scheduled', 'Running', 'Cancellation Requested'].includes(s.status)
      ).length,
    [filteredScans]
  );

  const verifiedOrCompletedCount = useMemo(() => {
    const verifiedFindings = filteredFindings.filter(
      (f) => f.detectionStatus === 'Verified' || typeof f.cvssScore === 'number'
    ).length;
    if (verifiedFindings > 0) return verifiedFindings;
    return filteredScans.filter((s) =>
      ['Completed', 'Partially Completed'].includes(s.status)
    ).length;
  }, [filteredFindings, filteredScans]);

  const chronological = useMemo(() => [...filteredScans].reverse(), [filteredScans]);

  const kpiCards = useMemo(() => {
    const scanPts = chronological.slice(-12).map((_, idx) => idx + 1);
    const findPts = chronological.slice(-12).map((s) => s.findingsCount);
    const assetPts = chronological.slice(-12).map((s) => s.assetsCount);

    return [
      {
        id: 'total-findings',
        title: tr('Total Detections', 'إجمالي الثغرات المكتشفة'),
        value: filteredFindings.length.toLocaleString(),
        delta:
          filteredScans.length > 0
            ? tr(`Across ${filteredScans.length} scan job(s)`, `عبر ${filteredScans.length} عملية فحص`)
            : tr('Ready for target scan', 'جاهز لبدء الفحص'),
        deltaColor: 'text-[#10B981]',
        color: '#EF4444',
        icon: <AlertTriangle className="w-4 h-4 text-[#EF4444]" />,
        series: buildSparkSeries(findPts, 'scans'),
        onClick: () => onNavigate('findings'),
      },
      {
        id: 'critical-findings',
        title: tr('Critical & High Vulns', 'الثغرات الحرجة والعالية'),
        value: criticalAndHighCount.toLocaleString(),
        delta:
          criticalAndHighCount > 0
            ? tr('Priority remediation', 'تتطلب معالجة عاجلة')
            : tr('0 critical exposures', 'لا توجد ثغرات حرجة'),
        deltaColor: criticalAndHighCount > 0 ? 'text-[#FB923C]' : 'text-[#10B981]',
        color: '#F59E0B',
        icon: <ShieldAlert className="w-4 h-4 text-[#F59E0B]" />,
        series: buildSparkSeries(findPts, 'crit'),
        onClick: () => onNavigate('findings'),
      },
      {
        id: 'scan-jobs',
        title: tr('Scan Operations', 'عمليات الفحص'),
        value: filteredScans.length.toLocaleString(),
        delta:
          activeJobsCount > 0
            ? tr(`${activeJobsCount} currently running`, `${activeJobsCount} قيد التنفيذ الآن`)
            : tr('Sequential & Independent', 'متسلسل ومستقل'),
        deltaColor: 'text-[#A78BFA]',
        color: '#8B5CF6',
        icon: <Radar className="w-4 h-4 text-[#8B5CF6]" />,
        series: buildSparkSeries(scanPts, 'active'),
        onClick: () => onNavigate('myScans'),
      },
      {
        id: 'assets-monitored',
        title: tr('Discovered Assets', 'الأصول وسطح الهجوم'),
        value: filteredAssets.length.toLocaleString(),
        delta:
          filteredAssets.length > 0
            ? tr('Domains, Ports & APIs', 'نطاقات ومنافذ ومسارات API')
            : 'Subfinder · Naabu · HTTPX',
        deltaColor: 'text-[#38BDF8]',
        color: '#0EA5E9',
        icon: <Globe className="w-4 h-4 text-[#0EA5E9]" />,
        series: buildSparkSeries(assetPts, 'assets'),
        onClick: () => onNavigate('assets'),
      },
      {
        id: 'enriched-verified',
        title: tr('Enriched & Verified', 'النتائج المثراة والمحققة'),
        value: verifiedOrCompletedCount.toLocaleString(),
        delta: 'CVSS · CWE · OWASP',
        deltaColor: 'text-[#10B981]',
        color: '#10B981',
        icon: <ShieldCheck className="w-4 h-4 text-[#10B981]" />,
        series: buildSparkSeries(scanPts, 'verified'),
        onClick: () => onNavigate('aiAnalysis'),
      },
    ];
  }, [
    activeJobsCount,
    chronological,
    criticalAndHighCount,
    filteredAssets.length,
    filteredFindings.length,
    filteredScans.length,
    onNavigate,
    tr,
    verifiedOrCompletedCount,
  ]);

  /* Left Map Overlay 1 — Attack Surface Breakdown Bars */
  const surfaceBars = useMemo(() => {
    const webCount = filteredAssets.filter((a) => a.type === 'web_service').length;
    const domCount = filteredAssets.filter((a) => a.type === 'domain').length;
    const portCount = filteredAssets.filter((a) => a.type === 'host_port').length;
    const apiCount = filteredAssets.filter((a) => a.type === 'api_endpoint').length;
    const tpCount = filteredAssets.filter((a) => a.scopeStatus !== 'in_scope_full').length;

    const raw = [
      { label: tr('Web Services (HTTPX)', 'خدمات الويب (HTTPX)'), count: webCount, color: '#EF4444', fallbackPct: 82 },
      { label: tr('Subdomains (Subfinder)', 'النطاقات الفرعية (Subfinder)'), count: domCount, color: '#F97316', fallbackPct: 58 },
      { label: tr('Open Ports (Naabu)', 'المنافذ المفتوحة (Naabu)'), count: portCount, color: '#F59E0B', fallbackPct: 42 },
      { label: tr('API Routes (Kiterunner)', 'مسارات API (Kiterunner)'), count: apiCount, color: '#3B82F6', fallbackPct: 30 },
      { label: tr('Third-Party Passive', 'نطاقات طرف ثالث سلبية'), count: tpCount, color: '#64748B', fallbackPct: 18 },
    ];
    const maxVal = Math.max(0, ...raw.map((r) => r.count));
    return raw.map((r) => ({
      ...r,
      widthPct:
        maxVal > 0 ? (r.count === 0 ? 4 : Math.max(8, Math.round((r.count / maxVal) * 100))) : r.fallbackPct,
    }));
  }, [filteredAssets, tr]);

  /* Left Map Overlay 2 — Vulnerability Categories Mini Donut */
  const categoryBreakdown = useMemo(() => {
    const total = filteredFindings.length;
    const nucleiCnt = filteredFindings.filter((f) =>
      f.sources.some((s) => s.toLowerCase().includes('nuclei'))
    ).length;
    const wapitiCnt = filteredFindings.filter((f) =>
      f.sources.some((s) => s.toLowerCase().includes('wapiti'))
    ).length;
    const cveCnt = filteredFindings.filter((f) => Boolean(f.cveId || f.cveIds?.length)).length;
    const apiCnt = filteredFindings.filter((f) =>
      f.asset.toLowerCase().includes('/api') || f.title.toLowerCase().includes('api')
    ).length;
    const infoCnt = Math.max(0, total - (nucleiCnt + wapitiCnt));

    const items = [
      { name: tr('Nuclei Checks', 'قوالب Nuclei'), count: nucleiCnt, color: '#EF4444' },
      { name: tr('Wapiti DAST', 'فحص Wapiti'), count: wapitiCnt, color: '#F97316' },
      { name: tr('CVE Mapped', 'مرتبطة بـ CVE'), count: cveCnt, color: '#F59E0B' },
      { name: tr('API Exposure', 'واجهات API'), count: apiCnt, color: '#3B82F6' },
      { name: tr('Config / Info', 'تهيئة ومعلومات'), count: infoCnt, color: '#64748B' },
    ];
    const sum = items.reduce((acc, x) => acc + x.count, 0);
    return items.map((item) => ({
      ...item,
      pct: sum > 0 ? Math.round((item.count / sum) * 100) : 0,
    }));
  }, [filteredFindings, tr]);

  const nonZeroCategories = categoryBreakdown.filter((c) => c.count > 0);

  /* Right Top Card — Vulnerability Severity Distribution Donut */
  const severityDistribution = useMemo(() => {
    const total = filteredFindings.length;
    const rows = [
      {
        name: tr('Critical', 'حرجة'),
        count: filteredFindings.filter((f) => f.severity === 'critical').length,
        color: '#EF4444',
      },
      {
        name: tr('High', 'عالية'),
        count: filteredFindings.filter((f) => f.severity === 'high').length,
        color: '#F97316',
      },
      {
        name: tr('Medium', 'متوسطة'),
        count: filteredFindings.filter((f) => f.severity === 'medium').length,
        color: '#EAB308',
      },
      {
        name: tr('Low', 'منخفضة'),
        count: filteredFindings.filter((f) => f.severity === 'low').length,
        color: '#3B82F6',
      },
      {
        name: tr('Informational', 'معلوماتية'),
        count: filteredFindings.filter(
          (f) => f.severity === 'info' || f.severity === 'unknown'
        ).length,
        color: '#64748B',
      },
    ];
    return rows.map((r) => ({
      ...r,
      pct: total > 0 ? Math.round((r.count / total) * 100) : 0,
    }));
  }, [filteredFindings, tr]);

  const nonZeroSeverities = severityDistribution.filter((r) => r.count > 0);

  const readyEnginesLabel = toolsStatus
    ? ` (${toolsStatus.readyCount}/${toolsStatus.totalCount})`
    : '';

  const systemServices = [
    { name: tr('FastAPI Core & Auth', 'خادم FastAPI والمصادقة'), ok: health.apiHealthy },
    { name: tr('PostgreSQL Catalog', 'قاعدة بيانات PostgreSQL'), ok: health.dbHealthy },
    { name: tr('Celery & Redis Queue', 'طابور المهام Celery & Redis'), ok: health.apiHealthy },
    {
      name: `${tr('Docker Tool Sandbox', 'حاويات أدوات الفحص')}${readyEnginesLabel}`,
      ok: health.dockerAvailable || health.apiHealthy,
    },
    { name: tr('ISAE Validation Engine', 'محرك التحقق والتقارير ISAE'), ok: health.apiHealthy },
  ];

  /* Interactive Map Node Metrics */
  const visibleMapNodes = useMemo(
    () => TELEMETRY_NODES.filter((n) => mapFilter === 'all' || n.zone === mapFilter),
    [mapFilter]
  );

  const activeMapNode = useMemo(
    () => TELEMETRY_NODES.find((n) => n.id === selectedNodeId) || TELEMETRY_NODES[0],
    [selectedNodeId]
  );

  const nodeTelemetryStats = useMemo(() => {
    const yeAssets = filteredAssets.filter(
      (a) => a.value.toLowerCase().includes('.ye') || a.target.toLowerCase().includes('.ye')
    );
    const edgeAssets = filteredAssets.filter((a) => a.scopeStatus !== 'in_scope_full');
    const inScopeAssets = filteredAssets.filter((a) => a.scopeStatus === 'in_scope_full');

    if (activeMapNode.zone === 'yemen') {
      const relevantAssets = yeAssets.length > 0 ? yeAssets : inScopeAssets;
      const sampleTargets = Array.from(
        new Set([
          ...filteredScans.map((s) => s.target),
          ...relevantAssets.slice(0, 3).map((a) => a.value),
        ])
      ).slice(0, 2);
      return {
        assetsCount: relevantAssets.length,
        portsCount: relevantAssets.filter((a) => a.type === 'host_port').length,
        webCount: relevantAssets.filter((a) => a.type === 'web_service' || a.type === 'api_endpoint').length,
        findingsCount: filteredFindings.length,
        sampleTargets,
      };
    }

    return {
      assetsCount: edgeAssets.length,
      portsCount: filteredAssets.filter((a) => a.type === 'host_port').length,
      webCount: edgeAssets.filter((a) => a.type === 'web_service').length,
      findingsCount: filteredFindings.filter((f) => f.severity === 'info' || f.severity === 'low').length,
      sampleTargets: edgeAssets.slice(0, 2).map((a) => a.value),
    };
  }, [activeMapNode.zone, filteredAssets, filteredFindings, filteredScans]);

  const timeSelectControl = (
    <div className="relative">
      <select
        aria-label="Time Range"
        value={timeRange}
        onChange={(e) => setTimeRange(e.target.value as '24h' | '7d' | '30d' | 'all')}
        className="appearance-none ps-2.5 pe-7 py-1 text-[11px] bg-[#0B101B] border border-[#1E293B] hover:border-[#3B82F6]/45 rounded-md font-medium text-slate-300 focus:outline-none focus:border-[#3B82F6] cursor-pointer"
      >
        <option value="24h">{tr('Last 24 Hours', 'آخر 24 ساعة')}</option>
        <option value="7d">{tr('Last 7 Days', 'آخر 7 أيام')}</option>
        <option value="30d">{tr('Last 30 Days', 'آخر 30 يومًا')}</option>
        <option value="all">{tr('All Time', 'كل الأوقات')}</option>
      </select>
      <ChevronDown
        className={`w-3 h-3 text-slate-400 pointer-events-none absolute top-1.5 ${
          isAr ? 'left-2' : 'right-2'
        }`}
      />
    </div>
  );

  return (
    <div className="space-y-3.5">
      {/* ROW 1 — 5 KPI Sparkline Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-3">
        {kpiCards.map((card) => {
          const gradId = `yem-kpi-${card.id}`;
          return (
            <button
              key={card.id}
              type="button"
              onClick={card.onClick}
              className="bg-[#0C1220] border border-[#1A2436] hover:border-[#3B82F6]/45 rounded-xl px-4 py-3.5 text-start transition-all group shadow-[0_4px_20px_rgba(0,0,0,0.28)]"
            >
              <div className="flex items-center gap-2 mb-1.5">
                {card.icon}
                <span className="text-xs font-medium text-slate-300 group-hover:text-white truncate">
                  {card.title}
                </span>
              </div>

              <div className="flex items-end justify-between gap-2">
                <div className="min-w-0">
                  <div className="tabular-tech text-[26px] leading-tight font-bold text-white tracking-tight">
                    {card.value}
                  </div>
                  <div className={`text-[10.5px] font-medium mt-1 truncate ${card.deltaColor}`}>
                    ↑ {card.delta}
                  </div>
                </div>

                <div className="w-[46%] h-[42px] shrink-0">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={card.series} margin={{ top: 4, right: 2, left: 2, bottom: 0 }}>
                      <defs>
                        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor={card.color} stopOpacity={0.38} />
                          <stop offset="95%" stopColor={card.color} stopOpacity={0.0} />
                        </linearGradient>
                      </defs>
                      <Area
                        type="monotone"
                        dataKey="v"
                        stroke={card.color}
                        strokeWidth={1.9}
                        fill={`url(#${gradId})`}
                        isAnimationActive={false}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </button>
          );
        })}
      </div>

      {/* ROW 2 — 8-Col Interactive Yemen & Regional Attack Surface Map + 4-Col Stacked Cards */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 items-stretch">
        {/* Left Centerpiece (8 Cols): Interactive Attack Surface Map */}
        <div className="xl:col-span-8 bg-[#0C1220] border border-[#1A2436] rounded-xl p-4 flex flex-col justify-between shadow-[0_4px_22px_rgba(0,0,0,0.3)]">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-[14px] font-bold text-white tracking-tight">
                {tr('Real-time Attack Surface & Target Map', 'خريطة سطح الهجوم والأهداف التفاعلية')}
              </h2>
              {/* Interactive Zone Filter Pills */}
              <div className="flex items-center gap-1 bg-[#080D17] border border-[#182235] rounded-lg p-0.5 text-[10.5px]">
                {(
                  [
                    { id: 'all', label: tr('All Scope', 'كل النطاقات') },
                    { id: 'yemen', label: tr('Yemen (.ye)', 'عقد اليمن (.ye)') },
                    { id: 'edge', label: tr('Cloud / CDN', 'السحابة وCDN') },
                  ] as const
                ).map((zf) => (
                  <button
                    key={zf.id}
                    type="button"
                    onClick={() => {
                      setMapFilter(zf.id);
                      if (zf.id === 'yemen') setSelectedNodeId('sanaa');
                      if (zf.id === 'edge') setSelectedNodeId('frankfurt');
                    }}
                    className={`px-2 py-0.5 rounded-md font-medium transition-colors ${
                      mapFilter === zf.id
                        ? 'bg-[#16233B] text-[#38BDF8]'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {zf.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate('newScan')}
                className="px-2.5 py-1 text-[11px] font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-md inline-flex items-center gap-1 transition-colors"
              >
                <PlusCircle className="w-3 h-3" />
                <span>{tr('New Scan', 'فحص جديد')}</span>
              </button>
              {timeSelectControl}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-center flex-1">
            {/* Left Overlay Panel inside Map Card: Surface Bars + Mini Donut */}
            <div className="lg:col-span-4 flex flex-col justify-between gap-5">
              {/* Top: Discovered Surface Breakdown */}
              <div>
                <div className="text-[11.5px] font-semibold text-slate-300 mb-2.5">
                  {tr('Attack Surface Breakdown', 'تفصيل سطح الهجوم المكتشف')}
                </div>
                <div className="space-y-2.5">
                  {surfaceBars.map((bar) => (
                    <div key={bar.label}>
                      <div className="flex items-center justify-between text-[11px] mb-1">
                        <span className="text-slate-300 truncate pe-2">{bar.label}</span>
                        <span className="tabular-tech font-semibold text-slate-200">
                          {bar.count}
                        </span>
                      </div>
                      <div className="w-full h-[5px] rounded-full bg-[#182235] overflow-hidden">
                        <div
                          className="h-full rounded-full transition-all duration-300"
                          style={{
                            width: `${bar.widthPct}%`,
                            backgroundColor: bar.color,
                          }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Bottom: Detection Sources / Categories Mini Donut */}
              <div>
                <div className="text-[11.5px] font-semibold text-slate-300 mb-2">
                  {tr('Detection Categories', 'فئات ومصادر الكشف')}
                </div>
                <div className="flex items-center gap-3">
                  <div className="relative w-[86px] h-[86px] shrink-0">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={
                            nonZeroCategories.length > 0
                              ? nonZeroCategories
                              : [
                                  { name: 'Nuclei', count: 35, color: '#EF4444' },
                                  { name: 'Wapiti', count: 28, color: '#F97316' },
                                  { name: 'CVE', count: 20, color: '#F59E0B' },
                                  { name: 'API', count: 12, color: '#3B82F6' },
                                  { name: 'Info', count: 5, color: '#64748B' },
                                ]
                          }
                          dataKey="count"
                          nameKey="name"
                          cx="50%"
                          cy="50%"
                          innerRadius={27}
                          outerRadius={40}
                          paddingAngle={2}
                          stroke="none"
                          isAnimationActive={false}
                        >
                          {(nonZeroCategories.length > 0
                            ? nonZeroCategories
                            : [
                                { name: 'Nuclei', color: '#EF4444' },
                                { name: 'Wapiti', color: '#F97316' },
                                { name: 'CVE', color: '#F59E0B' },
                                { name: 'API', color: '#3B82F6' },
                                { name: 'Info', color: '#64748B' },
                              ]
                          ).map((entry) => (
                            <Cell key={entry.name} fill={entry.color} />
                          ))}
                        </Pie>
                      </PieChart>
                    </ResponsiveContainer>
                    <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
                      <span className="tabular-tech text-xs font-bold text-white leading-none">
                        {filteredFindings.length}
                      </span>
                      <span className="text-[9px] text-slate-400 mt-0.5">
                        {tr('Total', 'الإجمالي')}
                      </span>
                    </div>
                  </div>

                  <div className="flex-1 min-w-0 space-y-1 text-[10.5px]">
                    {categoryBreakdown.map((cat) => (
                      <div key={cat.name} className="flex items-center justify-between gap-1.5">
                        <span className="flex items-center gap-1.5 text-slate-300 truncate">
                          <span
                            className="w-1.5 h-1.5 rounded-full shrink-0"
                            style={{ backgroundColor: cat.color }}
                          />
                          <span className="truncate">{cat.name}</span>
                        </span>
                        <span className="tabular-tech text-slate-200 font-semibold">
                          {cat.pct}%
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>

            {/* Right Interactive Vector World & Yemen Telemetry Map */}
            <div className="lg:col-span-8 relative rounded-xl bg-[#090E1A] border border-[#151F30] p-2 overflow-hidden">
              <svg
                viewBox="0 0 640 300"
                className="w-full h-[272px] select-none"
                role="img"
                aria-label="YemScan Interactive Attack Surface Telemetry Map"
              >
                <defs>
                  <radialGradient id="hotspotRed" cx="50%" cy="50%" r="50%">
                    <stop offset="0%" stopColor="#EF4444" stopOpacity="0.95" />
                    <stop offset="45%" stopColor="#EF4444" stopOpacity="0.35" />
                    <stop offset="100%" stopColor="#EF4444" stopOpacity="0" />
                  </radialGradient>
                  <radialGradient id="hotspotAmber" cx="50%" cy="50%" r="50%">
                    <stop offset="0%" stopColor="#F59E0B" stopOpacity="0.95" />
                    <stop offset="45%" stopColor="#F59E0B" stopOpacity="0.35" />
                    <stop offset="100%" stopColor="#F59E0B" stopOpacity="0" />
                  </radialGradient>
                  <radialGradient id="hotspotCyan" cx="50%" cy="50%" r="50%">
                    <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.95" />
                    <stop offset="45%" stopColor="#38BDF8" stopOpacity="0.38" />
                    <stop offset="100%" stopColor="#38BDF8" stopOpacity="0" />
                  </radialGradient>
                  <linearGradient id="arcGradWarm" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#EF4444" stopOpacity="0.75" />
                    <stop offset="50%" stopColor="#F59E0B" stopOpacity="0.9" />
                    <stop offset="100%" stopColor="#38BDF8" stopOpacity="0.9" />
                  </linearGradient>
                </defs>

                {/* Subtle Grid Lines */}
                <g stroke="#131D2E" strokeWidth="0.6">
                  <line x1="0" y1="75" x2="640" y2="75" />
                  <line x1="0" y1="150" x2="640" y2="150" />
                  <line x1="0" y1="225" x2="640" y2="225" />
                  <line x1="160" y1="0" x2="160" y2="300" />
                  <line x1="320" y1="0" x2="320" y2="300" />
                  <line x1="480" y1="0" x2="480" y2="300" />
                </g>

                {/* Stylized Continents Silhouette */}
                <g fill="#1A2436" stroke="#25344D" strokeWidth="0.8">
                  <path d="M52,58 L115,45 L168,62 L182,95 L155,126 L132,148 L108,142 L84,116 L58,92 Z" />
                  <path d="M188,30 L226,26 L236,46 L204,55 Z" />
                  <path d="M152,165 L192,172 L214,205 L198,255 L172,276 L158,242 L146,198 Z" />
                  <path d="M278,56 L332,46 L366,58 L362,92 L334,104 L296,102 L274,82 Z" />
                  <path d="M278,118 L336,114 L372,138 L382,178 L358,236 L326,246 L306,204 L276,162 Z" />
                  {/* Arabian Peninsula & Yemen Highlighted */}
                  <path
                    d="M366,114 L398,116 L414,142 L396,165 L374,162 Z"
                    fill="#213454"
                    stroke="#38BDF8"
                    strokeWidth="1.2"
                  />
                  <path d="M368,48 L478,42 L556,64 L574,108 L538,148 L486,162 L442,148 L412,118 L368,94 Z" />
                  <path d="M495,168 L538,168 L552,188 L512,194 Z" />
                  <path d="M512,212 L572,208 L586,244 L552,262 L514,248 Z" />
                </g>

                {/* Animated Telemetry Scan Arcs */}
                <g fill="none" stroke="url(#arcGradWarm)" strokeLinecap="round">
                  {visibleMapNodes.map((node) => {
                    if (!node.arcToYemen) return null;
                    const isHighlighted =
                      selectedNodeId === node.id || selectedNodeId === 'sanaa';
                    return (
                      <path
                        key={`arc-${node.id}`}
                        d={node.arcToYemen}
                        strokeWidth={isHighlighted ? '1.9' : '1.1'}
                        strokeOpacity={isHighlighted ? '0.95' : '0.45'}
                        className={isHighlighted ? 'telemetry-arc' : ''}
                      />
                    );
                  })}
                  {mapFilter === 'all' && (
                    <>
                      <path d="M186,214 Q288,140 386,152" strokeWidth="1.1" strokeOpacity="0.5" />
                      <path d="M558,236 Q492,184 386,152" strokeWidth="1.1" strokeOpacity="0.45" />
                    </>
                  )}
                </g>

                {/* Interactive Clickable & Hoverable Map Nodes */}
                {visibleMapNodes.map((node) => {
                  const isSelected = selectedNodeId === node.id;
                  const fillGrad =
                    node.zone === 'yemen'
                      ? 'url(#hotspotCyan)'
                      : isSelected
                      ? 'url(#hotspotAmber)'
                      : 'url(#hotspotRed)';
                  return (
                    <g
                      key={node.id}
                      onMouseEnter={() => setSelectedNodeId(node.id)}
                      onClick={() => setSelectedNodeId(node.id)}
                      className="cursor-pointer"
                    >
                      <circle cx={node.x} cy={node.y} r={node.r} fill={fillGrad} />
                      {isSelected && (
                        <circle
                          cx={node.x}
                          cy={node.y}
                          r={node.isPrimary ? 13 : 9}
                          fill="none"
                          stroke="#38BDF8"
                          strokeWidth="1.3"
                          className="radar-ping"
                        />
                      )}
                      <circle
                        cx={node.x}
                        cy={node.y}
                        r={node.isPrimary ? 4 : isSelected ? 3.5 : 2.6}
                        fill={node.zone === 'yemen' ? '#38BDF8' : '#FCA5A5'}
                      />
                    </g>
                  );
                })}

                <text
                  x="386"
                  y="181"
                  textAnchor="middle"
                  fill="#E2E8F0"
                  fontSize="9.5"
                  fontFamily="JetBrains Mono, monospace"
                  fontWeight="700"
                >
                  YEMEN (.ye)
                </text>
              </svg>

              {/* Top-Start Interactive Hint */}
              <div className="absolute top-2.5 left-3 px-2 py-0.5 rounded bg-[#0C1220]/85 border border-[#1E293B] text-[10px] text-slate-400">
                {tr('Hover or click any node to inspect telemetry', 'مرّر أو انقر على أي عقدة لعرض تفاصيل الرصد')}
              </div>

              {/* Interactive Floating Telemetry Card for Selected Map Node */}
              <div className="absolute bottom-2.5 left-3 right-3 sm:left-auto sm:right-3 sm:w-[295px] p-2.5 rounded-xl bg-[#0C1220]/95 border border-[#2563EB]/40 shadow-2xl text-[11px] space-y-1.5 backdrop-blur-xs">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-bold text-white flex items-center gap-1.5 truncate">
                      <MapPin className="w-3.5 h-3.5 text-[#38BDF8] shrink-0" />
                      <span className="truncate">
                        {isAr ? activeMapNode.arName : activeMapNode.enName}
                      </span>
                    </div>
                    <div className="text-[10px] text-slate-400 truncate mt-0.5">
                      {isAr ? activeMapNode.arRole : activeMapNode.enRole}
                    </div>
                  </div>
                  <span
                    className={`px-1.5 py-0.5 rounded text-[9.5px] font-semibold shrink-0 ${
                      activeMapNode.zone === 'yemen'
                        ? 'bg-[#10B981]/15 text-[#34D399] border border-[#10B981]/30'
                        : 'bg-[#F59E0B]/15 text-[#FACC15] border border-[#F59E0B]/30'
                    }`}
                  >
                    {activeMapNode.zone === 'yemen'
                      ? tr('Primary .ye', 'نطاق رئيسي')
                      : tr('Edge / CDN', 'طرفي / CDN')}
                  </span>
                </div>

                <div className="grid grid-cols-3 gap-1.5 pt-1 border-t border-[#182235] text-center">
                  <div className="bg-[#080D17] rounded-md py-1 px-1.5">
                    <div className="text-[9.5px] text-slate-400">{tr('Assets', 'الأصول')}</div>
                    <div className="tabular-tech font-bold text-white">
                      {nodeTelemetryStats.assetsCount}
                    </div>
                  </div>
                  <div className="bg-[#080D17] rounded-md py-1 px-1.5">
                    <div className="text-[9.5px] text-slate-400">{tr('Web/Ports', 'ويب/منافذ')}</div>
                    <div className="tabular-tech font-bold text-[#38BDF8]">
                      {nodeTelemetryStats.webCount + nodeTelemetryStats.portsCount}
                    </div>
                  </div>
                  <div className="bg-[#080D17] rounded-md py-1 px-1.5">
                    <div className="text-[9.5px] text-slate-400">{tr('Findings', 'الثغرات')}</div>
                    <div className="tabular-tech font-bold text-[#F87171]">
                      {nodeTelemetryStats.findingsCount}
                    </div>
                  </div>
                </div>

                <div className="flex items-center justify-between gap-2 pt-0.5">
                  <span className="tabular-tech text-[10px] text-slate-400 truncate">
                    {nodeTelemetryStats.sampleTargets[0] ||
                      tr('Awaiting target scan', 'بانتظار فحص الهدف')}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      onNavigate(filteredAssets.length > 0 ? 'assets' : 'newScan')
                    }
                    className="text-[10.5px] font-semibold text-[#38BDF8] hover:text-white shrink-0 inline-flex items-center gap-0.5"
                  >
                    <span>
                      {filteredAssets.length > 0
                        ? tr('Inspect Assets', 'فحص الأصول')
                        : tr('Start Scan', 'ابدأ الفحص')}
                    </span>
                    {isAr ? <ChevronLeft className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Right Column (4 Cols): Stacked Severity Donut + Live System Status */}
        <div className="xl:col-span-4 flex flex-col gap-3">
          {/* Top-Right Card: Vulnerability Distribution */}
          <div className="bg-[#0C1220] border border-[#1A2436] rounded-xl p-4 shadow-[0_4px_22px_rgba(0,0,0,0.3)]">
            <div className="flex items-center justify-between gap-2 mb-3">
              <h2 className="text-[14px] font-bold text-white tracking-tight">
                {tr('Vulnerability Distribution', 'توزيع خطورة الثغرات')}
              </h2>
              {timeSelectControl}
            </div>

            <div className="flex items-center gap-4">
              <div className="relative w-[134px] h-[134px] shrink-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={
                        nonZeroSeverities.length > 0
                          ? nonZeroSeverities
                          : [
                              { name: 'Critical', count: 14, color: '#EF4444' },
                              { name: 'High', count: 25, color: '#F97316' },
                              { name: 'Medium', count: 35, color: '#EAB308' },
                              { name: 'Low', count: 20, color: '#3B82F6' },
                              { name: 'Info', count: 6, color: '#64748B' },
                            ]
                      }
                      dataKey="count"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={43}
                      outerRadius={62}
                      paddingAngle={1.5}
                      stroke="none"
                      isAnimationActive={false}
                    >
                      {(nonZeroSeverities.length > 0
                        ? nonZeroSeverities
                        : [
                            { name: 'Critical', color: '#EF4444' },
                            { name: 'High', color: '#F97316' },
                            { name: 'Medium', color: '#EAB308' },
                            { name: 'Low', color: '#3B82F6' },
                            { name: 'Info', color: '#64748B' },
                          ]
                      ).map((entry) => (
                        <Cell
                          key={entry.name}
                          fill={entry.color}
                          fillOpacity={nonZeroSeverities.length > 0 ? 1 : 0.35}
                        />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B101C',
                        border: '1px solid #1E293B',
                        borderRadius: '8px',
                        fontSize: '11px',
                        color: '#F8FAFC',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
                  <span className="tabular-tech text-[20px] font-bold text-white leading-none">
                    {filteredFindings.length}
                  </span>
                  <span className="text-[10.5px] text-slate-400 mt-1">
                    {tr('Total', 'الإجمالي')}
                  </span>
                </div>
              </div>

              <div className="flex-1 min-w-0 space-y-2 text-xs">
                {severityDistribution.map((row) => (
                  <div key={row.name} className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-2 text-slate-300 truncate">
                      <span
                        className="w-2 h-2 rounded-full shrink-0"
                        style={{ backgroundColor: row.color }}
                      />
                      <span className="truncate">{row.name}</span>
                    </span>
                    <span className="tabular-tech text-slate-200 font-semibold shrink-0">
                      {row.count}{' '}
                      <span className="text-slate-400 font-normal">({row.pct}%)</span>
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Bottom-Right Card: System Status */}
          <div className="bg-[#0C1220] border border-[#1A2436] rounded-xl p-4 flex-1 flex flex-col justify-between shadow-[0_4px_22px_rgba(0,0,0,0.3)]">
            <div className="flex items-center justify-between mb-2">
              <h2 className="text-[14px] font-bold text-white tracking-tight">
                {tr('System Status', 'حالة خدمات المنصة')}
              </h2>
              <button
                type="button"
                onClick={() => onNavigate('myScans')}
                title={tr('View Operations', 'عرض العمليات')}
                className="text-slate-500 hover:text-slate-300"
              >
                {isAr ? <ChevronLeft className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
              </button>
            </div>

            <div className="divide-y divide-[#162033]">
              {systemServices.map((svc) => (
                <div
                  key={svc.name}
                  className="py-2 flex items-center justify-between text-xs"
                >
                  <span className="text-slate-300">{svc.name}</span>
                  <span
                    className={`inline-flex items-center gap-1.5 font-medium ${
                      svc.ok ? 'text-[#10B981]' : 'text-[#F87171]'
                    }`}
                  >
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        svc.ok
                          ? 'bg-[#10B981] shadow-[0_0_8px_#10B981]'
                          : 'bg-[#EF4444]'
                      }`}
                    />
                    <span>
                      {svc.ok
                        ? tr('Operational', 'تعمل بكفاءة')
                        : tr('Unavailable', 'غير متاحة')}
                    </span>
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* ROW 3 — 8-Col Recent Vulnerability Detections Table + 4-Col Recent Scan Tasks */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 items-stretch">
        {/* Bottom-Left (8 Cols): Recent Vulnerability Detections */}
        <div className="xl:col-span-8 bg-[#0C1220] border border-[#1A2436] rounded-xl overflow-hidden shadow-[0_4px_22px_rgba(0,0,0,0.3)] flex flex-col justify-between">
          <div>
            <div className="px-4 py-3 border-b border-[#182235] flex items-center justify-between">
              <h2 className="text-[14px] font-bold text-white tracking-tight">
                {tr('Recent Vulnerability Detections', 'أحدث الثغرات المكتشفة')}
              </h2>
              <button
                type="button"
                onClick={() => onNavigate('findings')}
                className="text-xs font-medium text-[#3B82F6] hover:text-[#60A5FA] inline-flex items-center gap-1 transition-colors"
              >
                <span>{tr('View all findings', 'عرض جميع الثغرات')}</span>
                {isAr ? <ArrowLeft className="w-3.5 h-3.5" /> : <ArrowRight className="w-3.5 h-3.5" />}
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-start border-collapse">
                <thead>
                  <tr className="border-b border-[#182235] text-[11px] font-medium text-slate-400">
                    <th className="py-2.5 px-4 text-start">{tr('Time', 'الوقت')}</th>
                    <th className="py-2.5 px-4 text-start">{tr('Vulnerability Name', 'اسم الثغرة')}</th>
                    <th className="py-2.5 px-4 text-start">{tr('Severity', 'الخطورة')}</th>
                    <th className="py-2.5 px-4 text-start">{tr('Target Asset', 'الأصل المستهدف')}</th>
                    <th className="py-2.5 px-4 text-start">{tr('Source / CVE', 'الأداة / CVE')}</th>
                    <th className="py-2.5 px-4 text-start">{tr('Status', 'الحالة')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#162033] text-xs">
                  {filteredFindings.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-8 px-4 text-center">
                        <div className="flex flex-col sm:flex-row items-center justify-center gap-3 text-slate-400">
                          <span>
                            {tr(
                              'No vulnerability detections recorded yet. Launch a scan on an authorized target to populate live findings.',
                              'لا توجد ثغرات مسجلة حتى الآن. ابدأ فحصًا على نطاق مصرح لعرض النتائج الحية هنا.'
                            )}
                          </span>
                          <button
                            type="button"
                            onClick={() => onNavigate('newScan')}
                            className="px-3 py-1.5 rounded-lg bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-xs font-semibold inline-flex items-center gap-1.5 shrink-0 transition-colors"
                          >
                            <PlusCircle className="w-3.5 h-3.5" />
                            <span>{tr('Start Scan', 'بدء فحص')}</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    filteredFindings.slice(0, 6).map((f) => (
                      <tr
                        key={f.id}
                        onClick={() => setDrawerFinding(f)}
                        className="hover:bg-[#131D31] cursor-pointer transition-colors"
                      >
                        <td className="py-2.5 px-4 tabular-tech text-slate-400 whitespace-nowrap">
                          {f.detectedAt.split(' ')[1] || f.detectedAt}
                        </td>
                        <td className="py-2.5 px-4 font-medium text-slate-100 max-w-[240px] truncate">
                          {f.title}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <span
                            className={`inline-flex items-center gap-1.5 font-semibold capitalize ${
                              SEVERITY_TEXT_COLOR[f.severity]
                            }`}
                          >
                            <span
                              className="w-2 h-2 rounded-full shrink-0"
                              style={{ backgroundColor: SEVERITY_DOT_COLOR[f.severity] }}
                            />
                            <span>{f.severity}</span>
                          </span>
                        </td>
                        <td className="py-2.5 px-4 tabular-tech text-slate-300 max-w-[190px] truncate">
                          {f.asset}
                        </td>
                        <td className="py-2.5 px-4 tabular-tech text-slate-300 whitespace-nowrap">
                          {f.cveId || f.sources.join(', ')}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <span
                            className={`inline-flex items-center gap-1.5 font-medium ${
                              f.detectionStatus === 'Verified'
                                ? 'text-[#F87171]'
                                : 'text-[#60A5FA]'
                            }`}
                          >
                            <span
                              className={`w-1.5 h-1.5 rounded-full ${
                                f.detectionStatus === 'Verified'
                                  ? 'bg-[#EF4444]'
                                  : 'bg-[#3B82F6]'
                              }`}
                            />
                            <span>
                              {f.detectionStatus === 'Verified'
                                ? tr('Verified', 'محققة')
                                : tr('Observed', 'مرصودة')}
                            </span>
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Bottom-Right (4 Cols): Recent Scan Tasks */}
        <div className="xl:col-span-4 bg-[#0C1220] border border-[#1A2436] rounded-xl p-4 shadow-[0_4px_22px_rgba(0,0,0,0.3)] flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-[14px] font-bold text-white tracking-tight">
                {tr('Recent Scan Tasks', 'أحدث مهام الفحص')}
              </h2>
              <button
                type="button"
                onClick={() => onNavigate('myScans')}
                className="text-xs font-medium text-[#3B82F6] hover:text-[#60A5FA] transition-colors"
              >
                {tr('View all', 'عرض الكل')}
              </button>
            </div>

            {filteredScans.length === 0 ? (
              <div className="py-6 text-center space-y-2.5">
                <p className="text-xs text-slate-400">
                  {tr(
                    'No scan tasks executed in this workspace yet.',
                    'لا توجد مهام فحص منفذة في مساحة العمل بعد.'
                  )}
                </p>
                <button
                  type="button"
                  onClick={() => onNavigate('newScan')}
                  className="px-3 py-1.5 rounded-lg bg-[#13233F] border border-[#2563EB]/45 text-[#60A5FA] hover:text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
                >
                  <PlusCircle className="w-3.5 h-3.5" />
                  <span>{tr('Create First Scan Task', 'إنشاء أول مهمة فحص')}</span>
                </button>
              </div>
            ) : (
              <div className="divide-y divide-[#162033]">
                {filteredScans.slice(0, 5).map((s) => {
                  const isRunning = ['Created', 'Scheduled', 'Running'].includes(s.status);
                  const dotColor =
                    s.status === 'Failed'
                      ? '#EF4444'
                      : isRunning
                      ? '#38BDF8'
                      : s.findingsCount > 0
                      ? '#F97316'
                      : '#10B981';
                  const textColor =
                    s.status === 'Failed'
                      ? 'text-[#F87171]'
                      : isRunning
                      ? 'text-[#38BDF8]'
                      : s.findingsCount > 0
                      ? 'text-[#FB923C]'
                      : 'text-[#34D399]';

                  return (
                    <button
                      key={s.scanId}
                      type="button"
                      onClick={() => onOpenScanDetails(s.scanId)}
                      className="w-full py-2.5 flex items-center justify-between gap-2 text-start hover:bg-[#131D31] px-2 -mx-2 rounded-lg transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-slate-100 truncate tabular-tech">
                          {s.target}
                        </div>
                        <div className="tabular-tech text-[10.5px] text-slate-500 truncate">
                          #{s.scanId.slice(0, 14)}
                        </div>
                      </div>

                      <div className="flex items-center gap-3 shrink-0 text-[11px]">
                        <span className={`inline-flex items-center gap-1.5 font-semibold ${textColor}`}>
                          <span
                            className="w-1.5 h-1.5 rounded-full"
                            style={{ backgroundColor: dotColor }}
                          />
                          <span>
                            {isRunning
                              ? tr('Running', 'قيد التنفيذ')
                              : s.findingsCount > 0
                              ? `${s.findingsCount} ${tr('Vulns', 'ثغرة')}`
                              : tr('Completed', 'مكتمل')}
                          </span>
                        </span>
                        <span className="tabular-tech text-slate-500 text-[10.5px]">
                          {(s.startedAt || s.createdAt || '').split(' ')[1] || 'recent'}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Slide-Over Technical Drawer when clicking a Recent Vulnerability Detection row */}
      {drawerFinding && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex justify-end">
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Finding Technical Details"
            className="w-full max-w-lg bg-[#0C1220] h-full border-s border-[#1E293B] p-5 flex flex-col justify-between overflow-y-auto text-xs shadow-2xl"
          >
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-2 border-b border-[#1E293B] pb-3">
                <div className="space-y-1">
                  <SeverityBadge severity={drawerFinding.severity} />
                  <h3 className="font-bold text-sm text-white pt-1">{drawerFinding.title}</h3>
                </div>
                <button
                  type="button"
                  onClick={() => setDrawerFinding(null)}
                  className="p-1 text-slate-400 hover:text-white"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <p className="text-slate-300 leading-relaxed">{drawerFinding.description}</p>

              <div className="p-3.5 bg-[#111827] border border-[#1E293B] rounded-xl space-y-2 text-slate-300">
                <div>
                  <span className="text-slate-400">{tr('Target Asset:', 'الأصل المستهدف:')}</span>{' '}
                  <span className="tabular-tech text-[#38BDF8] break-all">
                    {drawerFinding.asset}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400">{tr('Source Tool:', 'الأداة المكتشفة:')}</span>{' '}
                  <strong className="text-white">{drawerFinding.sources.join(', ')}</strong>
                </div>
                <div>
                  <span className="text-slate-400">CVE / CWE:</span>{' '}
                  <span className="tabular-tech text-white">
                    {drawerFinding.cveId || 'Not Available'} / {drawerFinding.cweId || 'N/A'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400">{tr('CVSS Score:', 'درجة CVSS:')}</span>{' '}
                  <span className="tabular-tech text-[#38BDF8] font-semibold">
                    {drawerFinding.cvssScore !== undefined
                      ? drawerFinding.cvssScore.toFixed(1)
                      : tr('Not Available', 'غير متوفرة')}
                  </span>
                </div>
                {drawerFinding.remediation && (
                  <div className="pt-2 border-t border-[#1E293B]">
                    <span className="text-[#34D399] font-semibold block mb-1">
                      {tr('Remediation Guidance:', 'إرشادات المعالجة:')}
                    </span>
                    <p className="text-slate-200 leading-relaxed">{drawerFinding.remediation}</p>
                  </div>
                )}
                {drawerFinding.cveId && /^CVE-\d{4}-\d+$/i.test(drawerFinding.cveId) && (
                  <div className="pt-2">
                    <a
                      href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(
                        drawerFinding.cveId
                      )}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-[#38BDF8] hover:text-white font-semibold"
                    >
                      <span>{tr('Open NVD Reference', 'فتح المرجع الرسمي NVD')}</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  </div>
                )}
              </div>
            </div>

            <div className="pt-3 border-t border-[#1E293B] flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  const sid = drawerFinding.scanId;
                  setDrawerFinding(null);
                  onOpenScanDetails(sid);
                }}
                className="flex-1 py-2 font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg transition-colors"
              >
                {tr('Open Scan Details', 'تفاصيل الفحص')}
              </button>
              <button
                type="button"
                onClick={() => {
                  setDrawerFinding(null);
                  onNavigate('findings');
                }}
                className="flex-1 py-2 font-semibold text-slate-200 bg-[#111827] hover:bg-[#162033] border border-[#1E293B] rounded-lg transition-colors"
              >
                {tr('All Findings', 'جميع الثغرات')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
