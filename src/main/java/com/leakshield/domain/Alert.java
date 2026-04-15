package com.leakshield.domain;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

import java.time.OffsetDateTime;
import java.util.UUID;

@Table("alerts")
public record Alert(
        @Id UUID id,
        UUID incidentId,
        String channel,
        String destination,
        String status,
        int retryCount,
        String lastError,
        OffsetDateTime sentAt,
        OffsetDateTime nextRetryAt,
        OffsetDateTime createdAt
) {
    public enum Status {
        PENDING, DELIVERED, FAILED, DEAD
    }

    public enum Channel {
        WEBHOOK
    }
}
