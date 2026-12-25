import { getBackendConfig } from './config';

export type AnalysisStatus =
  | 'Safe'
  | 'Low Risk'
  | 'Suspicious'
  | 'High Risk'
  | 'Critical'
  | 'UNVERIFIED'
  | 'Unverified'
  | 'UNKNOWN';

export interface AnalysisResponse {
  analysis_id: string;
  timestamp: string;
  url: string;
  status: AnalysisStatus;
  threat_score: number;
  website_identity: string;
  attack_type: string;
  reason: string;
  information_at_risk: string[];
  why_blocked: string[];
  recommended_action: string;
  category?: string;
  sub_category?: string;
  confidence?: number;
  confidence_level?: string;
  overall_status?: string;
  connection_security?: string;
  transport_protocol?: string;
  tls_status?: string;
  security_reason?: string;
  risk_reasoning_summary?: string;
  score_breakdown?: any[];
  structured_evidence?: any;
  ioc?: any;
  analysis_trace?: any[];
  ai_explanation?: any;
  threat_timeline?: any[];
}

const TIMEOUT_MS = 12000; // 12-second timeout to accommodate Render cold starts & DNS/TLS checks

const VALID_STATUS_MAP: Record<string, AnalysisStatus> = {
  safe: 'Safe',
  'low risk': 'Low Risk',
  suspicious: 'Suspicious',
  'high risk': 'High Risk',
  critical: 'Critical',
  unverified: 'UNVERIFIED'
};

/**
 * Normalizes backend status strings strictly.
 * NEVER converts unknown, malformed, or unverified statuses into "Safe".
 */
export function normalizeAnalysisStatus(rawStatus: unknown): AnalysisStatus {
  if (typeof rawStatus !== 'string') return 'UNKNOWN';
  const normalized = rawStatus.trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(VALID_STATUS_MAP, normalized)) {
    return VALID_STATUS_MAP[normalized];
  }
  return 'UNKNOWN';
}

export function validateAndNormalizeResponse(data: any, targetUrl: string): AnalysisResponse | null {
  if (
    !data ||
    typeof data !== 'object' ||
    typeof data.status !== 'string' ||
    typeof data.threat_score !== 'number' ||
    !Number.isFinite(data.threat_score)
  ) {
    return null;
  }

  const status = normalizeAnalysisStatus(data.status);
  const clampedScore = Math.min(Math.max(Math.round(data.threat_score), 0), 100);

  return {
    analysis_id: typeof data.analysis_id === 'string' && data.analysis_id ? data.analysis_id : 'local-id',
    timestamp: typeof data.timestamp === 'string' && data.timestamp ? data.timestamp : new Date().toISOString(),
    url: typeof data.url === 'string' && data.url ? data.url : targetUrl,
    status,
    threat_score: clampedScore,
    website_identity: typeof data.website_identity === 'string' && data.website_identity ? data.website_identity : targetUrl,
    attack_type: typeof data.attack_type === 'string' && data.attack_type ? data.attack_type : 'Unknown',
    reason: typeof data.reason === 'string' && data.reason ? data.reason : 'Analysis complete',
    information_at_risk: Array.isArray(data.information_at_risk) ? data.information_at_risk : [],
    why_blocked: Array.isArray(data.why_blocked) ? data.why_blocked : [],
    recommended_action: typeof data.recommended_action === 'string' && data.recommended_action ? data.recommended_action : 'Proceed with caution.',
    category: data.category,
    sub_category: data.sub_category,
    confidence:
      typeof data.confidence === 'number' &&
      Number.isFinite(data.confidence) &&
      data.confidence >= 0 &&
      data.confidence <= 100
        ? data.confidence
        : undefined,
    confidence_level:
      typeof data.confidence_level === 'string' && data.confidence_level.trim().length > 0
        ? data.confidence_level.trim()
        : undefined,
    overall_status: typeof data.overall_status === 'string' ? data.overall_status : undefined,
    connection_security: data.connection_security,
    transport_protocol: data.transport_protocol,
    tls_status: data.tls_status,
    security_reason: data.security_reason,
    risk_reasoning_summary: data.risk_reasoning_summary,
    score_breakdown: Array.isArray(data.score_breakdown) ? data.score_breakdown : undefined,
    structured_evidence: data.structured_evidence,
    ioc: data.ioc,
    analysis_trace: Array.isArray(data.analysis_trace) ? data.analysis_trace : undefined,
    ai_explanation: data.ai_explanation,
    threat_timeline: Array.isArray(data.threat_timeline) ? data.threat_timeline : undefined
  };
}

export async function fetchUrlAnalysis(
  targetUrl: string,
  domTitle?: string,
  domText?: string
): Promise<AnalysisResponse | null> {
  const backendConfig = getBackendConfig();
  if (!backendConfig.configured || !backendConfig.url) {
    console.warn(`[Vigilo] Backend analysis unavailable: ${backendConfig.reason || 'UNCONFIGURED'}`);
    return null;
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const response = await fetch(backendConfig.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        url: targetUrl,
        dom_title: domTitle,
        dom_text: domText
      }),
      signal: controller.signal
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      console.warn(`[Vigilo] API returned status ${response.status} for ${targetUrl}`);
      return null;
    }

    const data: any = await response.json();
    const normalized = validateAndNormalizeResponse(data, targetUrl);
    if (!normalized) {
      console.warn('[Vigilo] Malformed backend response structure:', data);
      return null;
    }
    return normalized;
  } catch (err: any) {
    clearTimeout(timeoutId);
    if (err?.name === 'AbortError') {
      console.warn(`[Vigilo] API request timed out after ${TIMEOUT_MS}ms for URL: ${targetUrl}`);
    } else {
      console.warn('[Vigilo] Network or backend error:', err?.message || err);
    }
    return null;
  }
}
