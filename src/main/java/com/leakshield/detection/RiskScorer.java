package com.leakshield.detection;

import com.leakshield.detection.model.EntropyResult;
import com.leakshield.detection.model.PatternMatch;
import com.leakshield.detection.model.PiiMatch;
import com.leakshield.detection.model.RiskScore;
import com.leakshield.domain.DetectionRule.Severity;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Weighted ensemble risk scorer.
 *
 * Formula (per INSTRUCTIONS.md):
 *   pattern_score  = max(severity.score) * 0.5
 *   entropy_score  = max(mapped efficiency score) * 0.3
 *   pii_score      = max(pii.score) * 0.2
 *   raw            = max(pattern_score, entropy_score, pii_score)
 *   final          = min(100, raw * severity_multiplier * context_multiplier)
 *
 * Thresholds:
 *   >= 80 → BLOCK
 *   >= 50 → REDACT
 *   >= 20 → WARN
 *   <  20 → PASS
 */
@Component
public class RiskScorer {

    public record ResponseContext(boolean isErrorResponse, boolean isJsonResponse) {}

    public RiskScore calculate(
            List<PatternMatch> patterns,
            List<EntropyResult> entropyResults,
            List<PiiMatch> piiMatches,
            ResponseContext context
    ) {
        double patternScore = patterns.stream()
                .mapToDouble(p -> p.severity().getScore())
                .max().orElse(0) * 0.5;

        double entropyScore = entropyResults.stream()
                .filter(EntropyResult::suspicious)
                .mapToDouble(e -> mapEfficiencyToScore(e.tokenEfficiency()))
                .max().orElse(0) * 0.3;

        double piiScore = piiMatches.stream()
                .mapToDouble(p -> p.type().getScore())
                .max().orElse(0) * 0.2;

        double raw = Math.max(Math.max(patternScore, entropyScore), piiScore);

        double severityMultiplier = getHighestSeverityMultiplier(patterns);
        double contextMultiplier = context.isErrorResponse() ? 1.5
                : context.isJsonResponse() ? 1.0
                : 0.8;

        int finalScore = (int) Math.min(100, raw * severityMultiplier * contextMultiplier);

        // PII findings should never silently fall below WARN due to weighting alone.
        if (!piiMatches.isEmpty() && finalScore > 0) {
            finalScore = Math.max(finalScore, 20);
        }

        return RiskScore.of(finalScore);
    }

    /**
     * Map BPE token efficiency to a 0-100 risk score.
     * Efficiency < 1.0 → 100 (almost certainly a secret).
     * Efficiency > 3.2 → 0   (below threshold, not suspicious).
     */
    private double mapEfficiencyToScore(double efficiency) {
        if (efficiency <= 1.0) return 100.0;
        if (efficiency >= EntropyResult.DEFAULT_THRESHOLD) return 0.0;
        // Linear interpolation between 1.0 and 3.2
        return 100.0 * (EntropyResult.DEFAULT_THRESHOLD - efficiency) / (EntropyResult.DEFAULT_THRESHOLD - 1.0);
    }

    private double getHighestSeverityMultiplier(List<PatternMatch> patterns) {
        return patterns.stream()
                .map(PatternMatch::severity)
                .mapToDouble(Severity::getMultiplier)
                .max()
                .orElse(1.0);
    }
}
