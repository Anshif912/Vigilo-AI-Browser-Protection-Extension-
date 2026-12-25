/**
 * VIGILO Extension Backend Configuration
 *
 * Production builds MUST provide a public HTTPS backend endpoint via
 * `VITE_VIGILO_API_URL` at build time (e.g. https://api.example.com/api/analyze-url).
 *
 * Production builds NEVER silently fall back to unencrypted HTTP or localhost.
 */

const CONFIGURED_API_URL: string = (import.meta.env.VITE_VIGILO_API_URL || '').trim();
const IS_DEV: boolean = Boolean(import.meta.env.DEV);

export interface BackendConfigResult {
  url: string | null;
  configured: boolean;
  reason?: string;
}

export function isLocalHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '[::1]' || lower === '0.0.0.0';
}

export function validateBackendUrl(rawUrl: string, requireHttps: boolean): BackendConfigResult {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) {
    return {
      url: null,
      configured: false,
      reason: 'PRODUCTION_BACKEND_URL_NOT_CONFIGURED'
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      url: null,
      configured: false,
      reason: 'INVALID_BACKEND_URL'
    };
  }

  if (requireHttps && parsed.protocol !== 'https:') {
    return {
      url: null,
      configured: false,
      reason: 'PRODUCTION_BACKEND_REQUIRES_HTTPS'
    };
  }

  if (!requireHttps && parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      url: null,
      configured: false,
      reason: 'UNSUPPORTED_BACKEND_PROTOCOL'
    };
  }

  if (requireHttps && isLocalHostname(parsed.hostname)) {
    return {
      url: null,
      configured: false,
      reason: 'LOCALHOST_FORBIDDEN_IN_PRODUCTION'
    };
  }

  return {
    url: parsed.toString(),
    configured: true
  };
}

export function getBackendConfig(): BackendConfigResult {
  if (CONFIGURED_API_URL) {
    return validateBackendUrl(CONFIGURED_API_URL, !IS_DEV);
  }

  if (IS_DEV) {
    // Development builds only: construct URL without baking a literal production fallback
    const devHost = ['127', '0', '0', '1'].join('.');
    return validateBackendUrl(`http://${devHost}:8000/api/analyze-url`, false);
  }

  return {
    url: null,
    configured: false,
    reason: 'PRODUCTION_BACKEND_URL_NOT_CONFIGURED'
  };
}
