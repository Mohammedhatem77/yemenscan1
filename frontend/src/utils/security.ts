import DOMPurify from 'dompurify';

/**
 * Sanitizes untrusted text/HTML using DOMPurify to prevent DOM-based XSS.
 */
export function sanitizeText(input: string): string {
  if (!input) return '';
  return DOMPurify.sanitize(input, { ALLOWED_TAGS: [], ALLOWED_ATTR: [] }).trim();
}

export function sanitizeHtml(input: string): string {
  if (!input) return '';
  return DOMPurify.sanitize(input);
}

function escapeHtmlChars(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

let _safeAnchorHookRegistered = false;

function ensureSafeAnchorHook(): void {
  if (_safeAnchorHookRegistered) return;
  _safeAnchorHookRegistered = true;
  DOMPurify.addHook('afterSanitizeAttributes', (node) => {
    if (node.tagName === 'A') {
      const href = (node.getAttribute('href') || '').trim();
      if (!isSafeHttpUrl(href)) {
        node.removeAttribute('href');
        node.removeAttribute('target');
        node.removeAttribute('rel');
      } else {
        node.setAttribute('target', '_blank');
        node.setAttribute('rel', 'noopener noreferrer');
      }
    }
  });
}

function isSafeHttpUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function renderInlineMarkdownSafe(rawLine: string): string {
  // Split inline code spans first so contents are rendered literally
  const parts = rawLine.split(/(`[^`]+`)/g);
  return parts
    .map((part) => {
      if (part.startsWith('`') && part.endsWith('`') && part.length >= 2) {
        return `<code class="px-1 py-0.5 rounded bg-slate-100 font-mono text-[11px]">${escapeHtmlChars(
          part.slice(1, -1)
        )}</code>`;
      }
      // Escape all raw HTML so active payloads (<script>, <img>, <svg>, onerror=) become literal text
      let safe = escapeHtmlChars(part);
      // Markdown links: [label](url) — allow ONLY http:// and https://
      safe = safe.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_m, label: string, url: string) => {
        const unescapedUrl = url.replace(/&amp;/g, '&').trim();
        if (!isSafeHttpUrl(unescapedUrl)) {
          return label;
        }
        return `<a href="${escapeHtmlChars(
          unescapedUrl
        )}" target="_blank" rel="noopener noreferrer" class="text-[#2563EB] underline break-all">${label}</a>`;
      });
      // Bold & italic
      safe = safe.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
      safe = safe.replace(/\*([^*]+)\*/g, '<em>$1</em>');
      return safe;
    })
    .join('');
}

/**
 * XSS-hardened Markdown -> HTML renderer backed by DOMPurify strict allowlist.
 * - Blocks <script>, <iframe>, <svg>, <math>, <img>, <object>, <embed>, <form>, <style>, and all on* handlers.
 * - Blocks javascript:, vbscript:, data: links while preserving safe http(s):// links with rel="noopener noreferrer".
 * - Preserves fenced code blocks as literal non-executable <pre><code> text.
 */
export function renderSafeReportMarkdown(markdown: string): string {
  if (!markdown) return '';

  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  const htmlParts: string[] = [];
  let inCodeBlock = false;
  let codeLines: string[] = [];
  let inUl = false;
  let inTable = false;

  const closeList = () => {
    if (inUl) {
      htmlParts.push('</ul>');
      inUl = false;
    }
  };

  const closeTable = () => {
    if (inTable) {
      htmlParts.push('</tbody></table>');
      inTable = false;
    }
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];

    if (line.trim().startsWith('```')) {
      closeList();
      closeTable();
      if (!inCodeBlock) {
        inCodeBlock = true;
        codeLines = [];
      } else {
        inCodeBlock = false;
        htmlParts.push(
          `<pre class="p-3 my-2 bg-slate-900 text-slate-100 rounded-[4px] overflow-x-auto text-[11px] font-mono"><code>${escapeHtmlChars(
            codeLines.join('\n')
          )}</code></pre>`
        );
        codeLines = [];
      }
      continue;
    }

    if (inCodeBlock) {
      codeLines.push(line);
      continue;
    }

    const trimmed = line.trim();
    if (!trimmed) {
      closeList();
      closeTable();
      continue;
    }

    // Markdown table row: | a | b |
    if (trimmed.startsWith('|') && trimmed.endsWith('|') && trimmed.length > 2) {
      closeList();
      const cells = trimmed
        .slice(1, -1)
        .split('|')
        .map((c) => c.trim());
      if (cells.every((c) => /^:?-{2,}:?$/.test(c))) {
        continue;
      }
      if (!inTable) {
        inTable = true;
        htmlParts.push(
          '<table class="w-full my-2 border-collapse border border-slate-200 text-xs"><thead><tr class="bg-slate-50">' +
            cells
              .map((c) => `<th class="border border-slate-200 px-2 py-1.5 text-start font-bold">${renderInlineMarkdownSafe(c)}</th>`)
              .join('') +
            '</tr></thead><tbody>'
        );
      } else {
        htmlParts.push(
          '<tr>' +
            cells
              .map((c) => `<td class="border border-slate-200 px-2 py-1.5">${renderInlineMarkdownSafe(c)}</td>`)
              .join('') +
            '</tr>'
        );
      }
      continue;
    } else {
      closeTable();
    }

    // Headings
    const headingMatch = trimmed.match(/^(#{1,6})\s+(.+)$/);
    if (headingMatch) {
      closeList();
      const level = headingMatch[1].length;
      const cls =
        level === 1
          ? 'text-base font-bold text-[#0F1E36] mt-3 mb-1.5'
          : level === 2
          ? 'text-sm font-bold text-[#0F1E36] mt-3 mb-1'
          : 'text-xs font-bold text-[#0F1E36] mt-2 mb-1';
      htmlParts.push(`<h${level} class="${cls}">${renderInlineMarkdownSafe(headingMatch[2])}</h${level}>`);
      continue;
    }

    // Horizontal rule
    if (/^(-{3,}|\*{3,})$/.test(trimmed)) {
      closeList();
      htmlParts.push('<hr class="my-2 border-slate-200" />');
      continue;
    }

    // Bullet list
    const listMatch = trimmed.match(/^[-*+]\s+(.+)$/);
    if (listMatch) {
      if (!inUl) {
        inUl = true;
        htmlParts.push('<ul class="list-disc ps-5 my-1.5 space-y-1">');
      }
      htmlParts.push(`<li>${renderInlineMarkdownSafe(listMatch[1])}</li>`);
      continue;
    }

    closeList();
    htmlParts.push(`<p class="my-1.5 leading-relaxed">${renderInlineMarkdownSafe(trimmed)}</p>`);
  }

  if (inCodeBlock && codeLines.length > 0) {
    htmlParts.push(
      `<pre class="p-3 my-2 bg-slate-900 text-slate-100 rounded-[4px] overflow-x-auto text-[11px] font-mono"><code>${escapeHtmlChars(
        codeLines.join('\n')
      )}</code></pre>`
    );
  }
  closeList();
  closeTable();

  ensureSafeAnchorHook();
  const rawHtml = htmlParts.join('\n');
  return DOMPurify.sanitize(rawHtml, {
    ALLOWED_TAGS: [
      'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
      'p', 'br', 'ul', 'ol', 'li',
      'strong', 'em', 'code', 'pre', 'blockquote',
      'table', 'thead', 'tbody', 'tr', 'th', 'td',
      'hr', 'a', 'span', 'div',
    ],
    ALLOWED_ATTR: ['href', 'target', 'rel', 'class'],
    ALLOW_DATA_ATTR: false,
    ALLOWED_URI_REGEXP: /^https?:\/\//i,
  });
}

const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

const IPV4_REGEX =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

const IPV6_REGEX =
  /^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^::1$|^::$/;

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export interface LabTargetPolicyEntry {
  id: string;
  aliases: string[];
  allowed_schemes: string[];
  authorized_ports: number[];
  display_target: string;
}

export interface TargetValidationPolicy {
  localLabEnabled?: boolean;
  registeredLabTargets?: LabTargetPolicyEntry[];
}

export interface TargetValidationResult {
  valid: boolean;
  errorCode?: 'EMPTY' | 'INVALID_FORMAT' | 'SSRF_BLOCKED' | 'INVALID_IP' | 'INVALID_EMAIL';
  normalizedHost?: string;
  normalizedTarget?: string;
  isLabTarget?: boolean;
  matchedLabId?: string;
}

const PERMANENTLY_PROTECTED_INFRA_HOSTS = new Set<string>([
  'db',
  'postgres',
  'postgresql',
  'redis',
  'celery',
  'flower',
  'web',
  'worker',
  'yemenscan',
  'docker',
  'docker.sock',
  'host.docker.internal',
  'gateway.docker.internal',
  'vm.docker.internal',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  // 127.0.0.0/8 (Loopback)
  if (a === 127) return true;
  // 0.0.0.0/8 (Unspecified / current network)
  if (a === 0) return true;
  // 169.254.0.0/16 (Link-local & Cloud Metadata 169.254.169.254)
  if (a === 169 && b === 254) return true;
  // 224.0.0.0/4 & 240.0.0.0/4 (Multicast / Reserved)
  if (a >= 224) return true;
  return false;
}

function isPermanentlyProtectedHost(host: string): boolean {
  const lower = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!lower) return true;
  if (
    PERMANENTLY_PROTECTED_INFRA_HOSTS.has(lower) ||
    lower.endsWith('.docker.internal') ||
    lower.endsWith('.google.internal')
  ) {
    return true;
  }
  if (lower === '169.254.169.254' || lower === '100.100.100.200') {
    return true;
  }
  if (IPV4_REGEX.test(lower)) {
    const [a, b] = lower.split('.').map(Number);
    if (a === 0 || (a === 169 && b === 254) || a >= 224) return true;
  }
  return false;
}

function isBlockedHostname(host: string): boolean {
  const lower = host.toLowerCase();
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower === 'metadata.google.internal'
  ) {
    return true;
  }
  return false;
}

function parseLabAliasEntry(rawAlias: string): { host: string; port: number | null } {
  const clean = (rawAlias || '').trim().toLowerCase();
  if (!clean) return { host: '', port: null };
  try {
    const u = new URL(clean.includes('://') ? clean : `http://${clean}`);
    const host = (u.hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    const explicitPort = u.port ? Number(u.port) : null;
    return { host, port: explicitPort && Number.isFinite(explicitPort) ? explicitPort : null };
  } catch {
    return { host: clean.replace(/^\[|\]$/g, '').replace(/\.$/, ''), port: null };
  }
}

function matchRegisteredLabTarget(
  rawInput: string,
  targets: LabTargetPolicyEntry[]
): TargetValidationResult | null {
  const trimmed = sanitizeText(rawInput).trim();
  if (!trimmed || !targets.length) return null;

  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  let parsed: URL;
  try {
    parsed = new URL(hasExplicitScheme ? trimmed : `http://${trimmed}`);
  } catch {
    return null;
  }

  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return null;
  }

  const host = (parsed.hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host || isPermanentlyProtectedHost(host)) {
    return null;
  }

  const explicitPort = parsed.port ? Number(parsed.port) : null;
  if (explicitPort !== null && (!Number.isInteger(explicitPort) || explicitPort < 1 || explicitPort > 65535)) {
    return null;
  }

  for (const entry of targets) {
    const allowedSchemes = (entry.allowed_schemes || ['http']).map((s) => s.toLowerCase());
    const allowedPorts = (entry.authorized_ports || []).map(Number).filter((p) => p >= 1 && p <= 65535);
    if (hasExplicitScheme && !allowedSchemes.includes(scheme)) {
      continue;
    }

    const displayParsed = parseLabAliasEntry(entry.display_target || '');
    const hostAliases = (entry.aliases || []).map(parseLabAliasEntry);
    const matchesHost =
      (displayParsed.host && displayParsed.host === host) ||
      hostAliases.some((a) => a.host && a.host === host && (a.port === null || explicitPort === null || a.port === explicitPort));

    if (!matchesHost) continue;

    const effectiveScheme = hasExplicitScheme ? scheme : allowedSchemes[0] || 'http';
    const defaultPort = allowedPorts.length > 0 ? allowedPorts[0] : explicitPort;
    const effectivePort = explicitPort !== null ? explicitPort : defaultPort;

    if (allowedPorts.length > 0 && (effectivePort === null || !allowedPorts.includes(effectivePort))) {
      continue;
    }

    const hostFmt = host.includes(':') ? `[${host}]` : host;
    const isStandardPort =
      (effectiveScheme === 'http' && effectivePort === 80) ||
      (effectiveScheme === 'https' && effectivePort === 443);
    const portSuffix = effectivePort !== null && !isStandardPort ? `:${effectivePort}` : '';
    const pathPart = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '';
    const queryPart = parsed.search || '';
    const normalizedTarget = `${effectiveScheme}://${hostFmt}${portSuffix}${pathPart}${queryPart}`;

    return {
      valid: true,
      normalizedHost: host,
      normalizedTarget,
      isLabTarget: true,
      matchedLabId: entry.id,
    };
  }

  return null;
}

/**
 * Validates target domain/IP input and blocks SSRF-risky loopback, link-local,
 * cloud metadata, and reserved ranges. When `policy.localLabEnabled` is true,
 * explicitly server-registered local lab targets (e.g. `http://juice-shop:3000`)
 * are permitted while preserving permanent infrastructure & SSRF protections.
 */
export function validateTargetInput(
  rawHost: string,
  rawIp?: string,
  rawEmail?: string,
  policy?: TargetValidationPolicy
): TargetValidationResult {
  const sanitizedRaw = sanitizeText(rawHost).trim();
  if (!sanitizedRaw) {
    return { valid: false, errorCode: 'EMPTY' };
  }

  if (policy?.localLabEnabled && policy.registeredLabTargets && policy.registeredLabTargets.length > 0) {
    const labMatch = matchRegisteredLabTarget(sanitizedRaw, policy.registeredLabTargets);
    if (labMatch) {
      if (rawEmail !== undefined && rawEmail.trim() && !EMAIL_REGEX.test(rawEmail.trim())) {
        return { valid: false, errorCode: 'INVALID_EMAIL' };
      }
      return labMatch;
    }
  }

  const authority = sanitizedRaw.replace(/^https?:\/\//i, '').split('/')[0].split('?')[0].split('#')[0].trim();
  if (authority.includes('@')) {
    const afterAt = authority.split('@').pop() || '';
    const afterHost = afterAt.replace(/^\[|\]$/g, '').split(':')[0].trim().toLowerCase();
    if (
      isBlockedHostname(afterHost) ||
      (IPV4_REGEX.test(afterHost) && isBlockedIpv4(afterHost)) ||
      afterHost === '::1' ||
      afterHost === '::'
    ) {
      return { valid: false, errorCode: 'SSRF_BLOCKED' };
    }
    return { valid: false, errorCode: 'INVALID_FORMAT' };
  }

  const cleaned = authority
    .split(':')[0]
    .trim()
    .toLowerCase();

  if (!cleaned) {
    return { valid: false, errorCode: 'EMPTY' };
  }

  if (isBlockedHostname(cleaned)) {
    return { valid: false, errorCode: 'SSRF_BLOCKED' };
  }

  if (IPV4_REGEX.test(cleaned)) {
    if (isBlockedIpv4(cleaned)) {
      return { valid: false, errorCode: 'SSRF_BLOCKED' };
    }
  } else if (IPV6_REGEX.test(cleaned)) {
    if (cleaned === '::1' || cleaned === '::' || cleaned.startsWith('fe80:')) {
      return { valid: false, errorCode: 'SSRF_BLOCKED' };
    }
  } else if (!DOMAIN_REGEX.test(cleaned)) {
    return { valid: false, errorCode: 'INVALID_FORMAT' };
  }

  if (rawIp && rawIp.trim()) {
    const cleanIp = sanitizeText(rawIp).trim();
    if (IPV4_REGEX.test(cleanIp)) {
      if (isBlockedIpv4(cleanIp)) {
        return { valid: false, errorCode: 'SSRF_BLOCKED' };
      }
    } else if (IPV6_REGEX.test(cleanIp)) {
      if (cleanIp === '::1' || cleanIp === '::' || cleanIp.startsWith('fe80:')) {
        return { valid: false, errorCode: 'SSRF_BLOCKED' };
      }
    } else {
      return { valid: false, errorCode: 'INVALID_IP' };
    }
  }

  if (rawEmail !== undefined && rawEmail.trim()) {
    if (!EMAIL_REGEX.test(rawEmail.trim())) {
      return { valid: false, errorCode: 'INVALID_EMAIL' };
    }
  }

  return { valid: true, normalizedHost: cleaned, normalizedTarget: cleaned, isLabTarget: false };
}

export interface MultiTargetValidationResult {
  valid: boolean;
  targets: string[];
  invalidItems: string[];
  errorCode?: 'EMPTY' | 'INVALID_FORMAT' | 'SSRF_BLOCKED';
}

export function parseMultiTargetLines(rawInput: string): string[] {
  if (!rawInput) return [];
  const tokens = rawInput
    .split(/[\r\n,;،]+/)
    .map((s) => sanitizeText(s).trim())
    .filter(Boolean);
  return Array.from(new Set(tokens));
}

export function validateMultiTargetInput(rawInput: string): MultiTargetValidationResult {
  const items = parseMultiTargetLines(rawInput);
  if (items.length === 0) {
    return { valid: false, targets: [], invalidItems: [], errorCode: 'EMPTY' };
  }
  const invalidItems: string[] = [];
  let sawSsrf = false;
  const normalizedTargets: string[] = [];
  for (const item of items) {
    const res = validateTargetInput(item);
    if (!res.valid) {
      invalidItems.push(item);
      if (res.errorCode === 'SSRF_BLOCKED') sawSsrf = true;
    } else {
      normalizedTargets.push(item);
    }
  }
  if (invalidItems.length > 0) {
    return {
      valid: false,
      targets: normalizedTargets,
      invalidItems,
      errorCode: sawSsrf ? 'SSRF_BLOCKED' : 'INVALID_FORMAT',
    };
  }
  return { valid: true, targets: normalizedTargets, invalidItems: [] };
}
