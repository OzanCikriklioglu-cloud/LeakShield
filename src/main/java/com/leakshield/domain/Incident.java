package com.leakshield.domain;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

import java.time.OffsetDateTime;
import java.util.UUID;

@Table("incidents")
public record Incident(
        @Id UUID id,
        UUID endpointId,
        String ruleId,
        String correlationId,
        String secretType,
        String matchedFragmentHash,
        int riskScore,
        String actionTaken,
        String sourceIp,
        String requestMethod,
        String requestPath,
        int responseStatus,
        boolean acknowledged,
        String acknowledgedBy,
        OffsetDateTime acknowledgedAt,
        OffsetDateTime detectedAt
) {
    public enum Action {
        BLOCK, REDACT, WARN, PASS, BLOCKED_ON_FAILURE
    }
}
