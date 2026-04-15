package com.leakshield.domain;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

import java.util.UUID;

@Table("incident_details")
public record IncidentDetail(
        @Id UUID id,
        UUID incidentId,
        String fieldPath,
        String redactedValue,
        Double entropyScore,
        String detectionMethod,
        String contextMetadata
) {
    public enum DetectionMethod {
        PATTERN, ENTROPY, PII
    }
}
