/**
 * YemScan ISAE v2 API Client
 * Calls ONLY `/api/v2/isae/*` routes authenticated via HttpOnly Redis session cookies
 * (`credentials: 'include'`) and `X-CSRF-Token` headers (no JWT / Bearer tokens).
 */

import { getAuthHeaders } from './yemscanApi';
import {
  CreateISAEReportPayload,
  ISAEAnalysisListResponse,
  ISAEAnalysisReceipt,
  ISAEAnalysisResultResponse,
  ISAEAnalysisStatusDetail,
  ISAECancelResponse,
  ISAEReportListResponse,
  ISAEReportMetadata,
} from '../types/isae';

const ISAE_BASE = '/api/v2/isae';

export class ISAEApiError extends Error {
  readonly status: number;
  readonly errorCode: string;
  readonly activeAnalysisId?: string;
  readonly blockingReasons?: string[];

  constructor(params: {
    status: number;
    errorCode: string;
    message: string;
    activeAnalysisId?: string;
    blockingReasons?: string[];
  }) {
    super(params.message);
    this.name = 'ISAEApiError';
    this.status = params.status;
    this.errorCode = params.errorCode;
    this.activeAnalysisId = params.activeAnalysisId;
    this.blockingReasons = params.blockingReasons;
  }
}

function parseErrorPayload(status: number, body: unknown): ISAEApiError {
  let errorCode = `HTTP_${status}`;
  let message = `Request failed (${status}).`;
  let activeAnalysisId: string | undefined;
  let blockingReasons: string[] | undefined;

  if (body && typeof body === 'object' && 'detail' in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === 'string') {
      message = detail;
    } else if (detail && typeof detail === 'object') {
      const d = detail as Record<string, unknown>;
      if (typeof d.error_code === 'string') errorCode = d.error_code;
      if (typeof d.message === 'string') message = d.message;
      if (typeof d.active_analysis_id === 'string') activeAnalysisId = d.active_analysis_id;
      if (Array.isArray(d.reason_codes) && d.reason_codes.length > 0) {
        blockingReasons = d.reason_codes.map((r) => String(r));
        message = `${message} (${blockingReasons.join(', ')})`;
      } else if (Array.isArray(d.blocking_reasons) && d.blocking_reasons.length > 0) {
        blockingReasons = d.blocking_reasons.map((r) => String(r));
        if (!d.message) {
          message = blockingReasons.join(', ');
        }
      }
    } else if (Array.isArray(detail)) {
      errorCode = 'CONTRACT_VALIDATION_ERROR';
      message = detail
        .map((item) =>
          item && typeof item === 'object' && 'msg' in item
            ? String((item as { msg: unknown }).msg)
            : String(item)
        )
        .join(' | ');
    }
  }

  return new ISAEApiError({
    status,
    errorCode,
    message,
    activeAnalysisId,
    blockingReasons,
  });
}

async function isaeFetch(
  path: string,
  init: RequestInit = {}
): Promise<Response> {
  const headers = getAuthHeaders(
    init.headers ? (init.headers as Record<string, string>) : {}
  );
  const res = await fetch(`${ISAE_BASE}${path}`, {
    ...init,
    credentials: 'include',
    headers,
  });

  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw parseErrorPayload(res.status, body);
  }
  return res;
}

// =========================================================================
// Security Analysis Endpoints (Automatic Backend Configuration)
// =========================================================================

export async function listIsaeScanAnalyses(scanId: string): Promise<ISAEAnalysisListResponse> {
  const res = await isaeFetch(`/scans/${encodeURIComponent(scanId)}/analyses`, {
    method: 'GET',
  });
  return (await res.json()) as ISAEAnalysisListResponse;
}

export async function createIsaeAnalysis(scanId: string): Promise<ISAEAnalysisReceipt> {
  const res = await isaeFetch(`/scans/${encodeURIComponent(scanId)}/analyses`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  return (await res.json()) as ISAEAnalysisReceipt;
}

export async function getIsaeAnalysisStatus(
  scanId: string,
  analysisId: string
): Promise<ISAEAnalysisStatusDetail> {
  const res = await isaeFetch(
    `/scans/${encodeURIComponent(scanId)}/analyses/${encodeURIComponent(analysisId)}`,
    { method: 'GET' }
  );
  return (await res.json()) as ISAEAnalysisStatusDetail;
}

export async function cancelIsaeAnalysis(
  scanId: string,
  analysisId: string
): Promise<ISAECancelResponse> {
  const res = await isaeFetch(
    `/scans/${encodeURIComponent(scanId)}/analyses/${encodeURIComponent(analysisId)}/cancel`,
    { method: 'POST' }
  );
  return (await res.json()) as ISAECancelResponse;
}

export async function getIsaeAnalysisResult(
  scanId: string,
  analysisId: string
): Promise<ISAEAnalysisResultResponse> {
  const res = await isaeFetch(
    `/scans/${encodeURIComponent(scanId)}/analyses/${encodeURIComponent(analysisId)}/result`,
    { method: 'GET' }
  );
  return (await res.json()) as ISAEAnalysisResultResponse;
}

// =========================================================================
// Reporting Endpoints (Automatic Validated Analysis Binding)
// =========================================================================

export async function listIsaeScanReports(scanId: string): Promise<ISAEReportListResponse> {
  const res = await isaeFetch(`/scans/${encodeURIComponent(scanId)}/reports`, {
    method: 'GET',
  });
  return (await res.json()) as ISAEReportListResponse;
}

export async function createIsaeReport(
  scanId: string,
  payload: CreateISAEReportPayload
): Promise<ISAEReportMetadata> {
  if (payload.language === 'ar' && payload.report_format !== 'html') {
    throw new ISAEApiError({
      status: 422,
      errorCode: 'LANGUAGE_FORMAT_UNSUPPORTED',
      message: 'Arabic language is supported only for HTML reports.',
    });
  }
  const res = await isaeFetch(`/scans/${encodeURIComponent(scanId)}/reports`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      report_origin: 'ai_assisted_validated',
      audience: payload.audience,
      language: payload.language,
      report_format: payload.report_format,
    }),
  });
  return (await res.json()) as ISAEReportMetadata;
}

export async function getIsaeReportMetadata(
  scanId: string,
  reportId: string
): Promise<ISAEReportMetadata> {
  const res = await isaeFetch(
    `/scans/${encodeURIComponent(scanId)}/reports/${encodeURIComponent(reportId)}`,
    { method: 'GET' }
  );
  return (await res.json()) as ISAEReportMetadata;
}

export interface DownloadedISAEReport {
  blob: Blob;
  filename: string;
  mediaType: string;
  contentHashHeader: string | null;
  reportOriginHeader: string | null;
}

export async function fetchIsaeReportDownload(
  scanId: string,
  reportId: string,
  fallbackFilename?: string
): Promise<DownloadedISAEReport> {
  const res = await isaeFetch(
    `/scans/${encodeURIComponent(scanId)}/reports/${encodeURIComponent(reportId)}/download`,
    { method: 'GET' }
  );
  const blob = await res.blob();
  const contentDisp = res.headers.get('Content-Disposition') || '';
  const match = contentDisp.match(/filename="?([^"]+)"?/i);
  const filename = match?.[1] || fallbackFilename || `yemenscan_report_${reportId.slice(0, 12)}.bin`;
  return {
    blob,
    filename,
    mediaType: res.headers.get('Content-Type') || blob.type || 'application/octet-stream',
    contentHashHeader: res.headers.get('X-YemScan-Report-Hash'),
    reportOriginHeader: res.headers.get('X-YemScan-Report-Origin'),
  };
}

export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1500);
}
