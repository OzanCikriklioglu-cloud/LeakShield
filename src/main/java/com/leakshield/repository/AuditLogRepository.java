package com.leakshield.repository;

import com.leakshield.domain.AuditLog;
import org.springframework.data.domain.Pageable;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;

import java.util.UUID;

public interface AuditLogRepository extends ReactiveCrudRepository<AuditLog, UUID> {

    Flux<AuditLog> findByEventTypeOrderByCreatedAtDesc(String eventType, Pageable pageable);

    Flux<AuditLog> findByIncidentIdOrderByCreatedAtDesc(UUID incidentId);

    Flux<AuditLog> findAllByOrderByCreatedAtDesc(Pageable pageable);
}
