package com.leakshield.triage;

import com.leakshield.domain.Incident;

import java.util.List;
import java.util.UUID;

/**
 * AI-generated triage report for a high-risk incident.
 */
public record TriageReport(
        UUID incidentId,
        String secretClassification,
        String blastRadius,
        List<String> immediateActions,
        List<String> longTermActions,
        String severity,
        String summary
) {
    public static TriageReport fallback(Incident incident) {
        return new TriageReport(
                incident.id(),
                incident.secretType(),
                "Unable to assess — AI triage failed",
                List.of("Rotate the exposed credential immediately", "Review access logs"),
                List.of("Implement secret scanning in CI/CD pipeline"),
                "HIGH",
                "Secret of type '" + incident.secretType() + "' detected in HTTP response"
        );
    }
}
