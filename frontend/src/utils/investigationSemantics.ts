import { InvestigationRiskLevel } from '../types/api';

export interface EffectiveRiskState {
  level: InvestigationRiskLevel | 'unassessed' | 'unassigned';
  score: number | null;
  displayScore: string;
  isUnassessed: boolean;
  isInconclusive: boolean;
  technicalReason?: string | null;
}

/**
 * Resolves the authoritative effective risk level, score, and state for presentation.
 * Ensures that inconclusive or fully timed-out investigations are NEVER presented as LOW.
 * 
 * Rules (Phase 13 semantics):
 * - All required specialists fail / time out: UNASSESSED / INCONCLUSIVE (Score is null / "—")
 * - Partial specialist failure with genuine positive findings: preserve positive risk assessment with degraded indicator
 * - Successful analysis with genuinely low risk: LOW (Score 0.0 - 29.9)
 * - Successful analysis with medium/high/critical risk: MEDIUM / HIGH / CRITICAL
 */
export function resolveEffectiveRisk(
  rawLevel?: string | null,
  rawScore?: number | null,
  status?: string | null,
  outcomeSummary?: string | null,
  findings?: any[],
  riskAssessment?: any
): EffectiveRiskState {
  const normStatus = (status || '').toLowerCase().trim();
  const normLevel = (rawLevel || '').toLowerCase().trim();
  const summary = outcomeSummary || '';

  // Check if contributing factors explicitly indicate risk could not be assessed
  const contributingFactors: string[] = riskAssessment?.contributing_factors || [];
  const factorsIndicateInconclusive = contributingFactors.some(
    (f) =>
      typeof f === 'string' &&
      (f.includes('All specialists produced fallback findings') ||
        f.includes('risk cannot be assessed') ||
        f.includes('timed out'))
  );

  // Check if all recorded specialist findings are fallbacks / timeouts
  const allFindingsFailed =
    Array.isArray(findings) &&
    findings.length > 0 &&
    findings.every(
      (f: any) =>
        f?.details?.fallback_type ||
        (f?.summary && f.summary.toLowerCase().includes('inconclusive')) ||
        (f?.summary && f.summary.toLowerCase().includes('timed out'))
    );

  const isInconclusive =
    normStatus === 'inconclusive' ||
    normLevel === 'unassessed' ||
    summary.toUpperCase().startsWith('INCONCLUSIVE') ||
    factorsIndicateInconclusive ||
    allFindingsFailed;

  if (isInconclusive) {
    return {
      level: 'unassessed',
      score: null,
      displayScore: '—',
      isUnassessed: true,
      isInconclusive: true,
      technicalReason: summary || 'Specialist LLM analysis timed out or failed to complete.'
    };
  }

  // Determine valid level and score for assessed investigations
  let validLevel: InvestigationRiskLevel | 'unassigned' = 'unassigned';
  if (normLevel === 'critical' || normLevel === 'high' || normLevel === 'medium' || normLevel === 'low') {
    validLevel = normLevel as InvestigationRiskLevel;
  } else if (normLevel === 'unassessed') {
    validLevel = 'unassessed';
  } else if (typeof riskAssessment?.risk_level === 'string') {
    const raLevel = riskAssessment.risk_level.toLowerCase().trim();
    if (raLevel === 'critical' || raLevel === 'high' || raLevel === 'medium' || raLevel === 'low') {
      validLevel = raLevel as InvestigationRiskLevel;
    }
  }

  const numScore =
    typeof rawScore === 'number'
      ? rawScore
      : typeof riskAssessment?.risk_score === 'number'
      ? riskAssessment.risk_score
      : null;

  return {
    level: validLevel,
    score: numScore,
    displayScore: numScore !== null ? numScore.toFixed(1) : '—',
    isUnassessed: validLevel === 'unassessed' || validLevel === 'unassigned',
    isInconclusive: false,
    technicalReason: summary
  };
}
