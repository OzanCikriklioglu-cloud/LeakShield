package com.leakshield.detection.model;

import com.leakshield.domain.Incident;

import java.util.List;

public record DetectionResult(
        List<PatternMatch> patternMatches,
        List<EntropyResult> entropyResults,
        List<PiiMatch> piiMatches,
        int riskScore,
        Incident.Action action
) {
    public boolean hasFindings() {
        return !patternMatches.isEmpty() || hasHighEntropyResults() || !piiMatches.isEmpty();
    }

    public boolean hasHighEntropyResults() {
        return entropyResults.stream().anyMatch(EntropyResult::suspicious);
    }

    public String primarySecretType() {
        if (!patternMatches.isEmpty()) {
            return patternMatches.getFirst().category();
        }
        if (hasHighEntropyResults()) {
            return "entropy-anomaly";
        }
        if (!piiMatches.isEmpty()) {
            return piiMatches.getFirst().type().name().toLowerCase();
        }
        return "unknown";
    }
}
