package com.leakshield.incident;

import com.leakshield.domain.AuditLog;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.time.OffsetDateTime;
import java.util.UUID;

/**
 * Writes immutable audit log entries.
 *
 * The audit_log table enforces immutability at the database level via
 * a PostgreSQL trigger. This class is the only writer.
 *
 * All entries include:
 *   - event type (what happened)
 *   - actor (IP address or authenticated user)
 *   - action (human-readable description)
 *   - correlation ID (for tracing)
 *   - optional incident reference
 */
@Component
public class AuditLogger {

    private static final Logger log = LoggerFactory.getLogger(AuditLogger.class);

    private final DatabaseClient databaseClient;

    public AuditLogger(DatabaseClient databaseClient) {
        this.databaseClient = databaseClient;
    }

    public Mono<AuditLog> log(
            AuditLog.EventType eventType,
            String actor,
            String action,
            UUID incidentId,
            String ipAddress,
            String correlationId
    ) {
        String details = correlationId != null
                ? "{\"correlationId\":\"" + correlationId + "\"}"
                : null;

        AuditLog entry = new AuditLog(
                null,
                incidentId,
                eventType.name(),
                actor != null ? actor : "system",
                action,
                details,
                ipAddress,
                OffsetDateTime.now()
        );

        DatabaseClient.GenericExecuteSpec statement = databaseClient.sql("""
                INSERT INTO audit_log (incident_id, event_type, actor, action, details, ip_address, created_at)
                VALUES (:incidentId, :eventType, :actor, :action, CAST(:details AS JSONB), CAST(:ipAddress AS INET), :createdAt)
                RETURNING id,
                          incident_id,
                          event_type,
                          actor,
                          action,
                          details::text AS details,
                          host(ip_address) AS ip_address,
                          created_at
                """)
                .bind("eventType", entry.eventType())
                .bind("actor", entry.actor())
                .bind("action", entry.action())
                .bind("createdAt", entry.createdAt());

        statement = bindUuid(statement, "incidentId", entry.incidentId());
        statement = bindNullableString(statement, "details", entry.details());
        statement = bindNullableString(statement, "ipAddress", entry.ipAddress());

        return statement
                .map((row, metadata) -> new AuditLog(
                        row.get("id", UUID.class),
                        row.get("incident_id", UUID.class),
                        row.get("event_type", String.class),
                        row.get("actor", String.class),
                        row.get("action", String.class),
                        row.get("details", String.class),
                        row.get("ip_address", String.class),
                        row.get("created_at", OffsetDateTime.class)
                ))
                .one()
                .doOnSuccess(saved -> log.debug("Audit: [{}] {} - {}", eventType, actor, action))
                .doOnError(e -> log.error("Failed to write audit log entry: {}", e.getMessage()));
    }

    private DatabaseClient.GenericExecuteSpec bindUuid(
            DatabaseClient.GenericExecuteSpec statement,
            String name,
            UUID value
    ) {
        return value != null ? statement.bind(name, value) : statement.bindNull(name, UUID.class);
    }

    private DatabaseClient.GenericExecuteSpec bindNullableString(
            DatabaseClient.GenericExecuteSpec statement,
            String name,
            String value
    ) {
        return value != null ? statement.bind(name, value) : statement.bindNull(name, String.class);
    }
}
