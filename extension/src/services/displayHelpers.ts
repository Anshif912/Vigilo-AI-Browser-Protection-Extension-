import type { AnalysisResponse } from './api';

/**
 * Checks whether a cached analysis actually belongs to the active tab URL.
 * Uses exact origin (scheme + hostname + port) when activeUrl is valid,
 * otherwise exact hostname. Never uses fuzzy substring `.includes()`.
 */
export function doesAnalysisMatchActiveTab(
  analysis: Pick<AnalysisResponse, 'url'> | null | undefined,
  activeUrl: string,
  fallbackHostname: string
): boolean {
  if (!analysis || typeof analysis.url !== 'string' || !analysis.url) {
    return false;
  }

  let analysisParsed: URL;
  try {
    analysisParsed = new URL(analysis.url);
  } catch {
    return false;
  }

  if (activeUrl) {
    try {
      const activeParsed = new URL(activeUrl);
      if (activeParsed.protocol === 'http:' || activeParsed.protocol === 'https:') {
        return (
          analysisParsed.protocol === activeParsed.protocol &&
          analysisParsed.hostname.toLowerCase() === activeParsed.hostname.toLowerCase() &&
          analysisParsed.port === activeParsed.port
        );
      }
      return false;
    } catch {
      return false;
    }
  }

  if (!fallbackHostname) return false;
  return analysisParsed.hostname.toLowerCase() === fallbackHostname.toLowerCase();
}

/**
 * Formats threat score and confidence strictly from the SAME analysis object.
 * NEVER invents or artificially increases confidence (no 85% / 98% / 'High' fallbacks).
 */
export function formatScoreAndConfidence(
  analysis: Pick<AnalysisResponse, 'threat_score' | 'confidence' | 'confidence_level'> | null | undefined
): string {
  if (!analysis || typeof analysis.threat_score !== 'number' || !Number.isFinite(analysis.threat_score)) {
    return 'N/A (Unverified)';
  }

  const scoreText = `${analysis.threat_score}/100`;
  const hasConfidence =
    typeof analysis.confidence === 'number' &&
    Number.isFinite(analysis.confidence) &&
    analysis.confidence >= 0 &&
    analysis.confidence <= 100;

  const hasLevel =
    typeof analysis.confidence_level === 'string' &&
    analysis.confidence_level.trim().length > 0;

  if (hasConfidence && hasLevel) {
    return `${scoreText} (${analysis.confidence}% ${analysis.confidence_level!.trim()})`;
  }
  if (hasConfidence) {
    return `${scoreText} (${analysis.confidence}%)`;
  }
  if (hasLevel) {
    return `${scoreText} (${analysis.confidence_level!.trim()})`;
  }
  return `${scoreText} (Confidence N/A)`;
}
