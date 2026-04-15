package com.leakshield.domain;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

import java.time.OffsetDateTime;
import java.util.UUID;

@Table("audit_log")
public record AuditLog(
        @Id UUID id,
        UUID incidentId,
        String eventType,
        String actor,
        String action,
        String details,
        String ipAddress,
        OffsetDateTime createdAt
) {
    public enum EventType {
        LEAK_DETECTED, RESPONSE_REDACTED, RESPONSE_BLOCKED, ALERT_FIRED,
        RULE_CREATED, RULE_UPDATED, RULE_DELETED,
        ENDPOINT_REGISTERED, ENDPOINT_UPDATED, ENDPOINT_DEACTIVATED,
        INCIDENT_ACKNOWLEDGED, RATE_LIMITED, INSPECTION_FAILED
    }
}
