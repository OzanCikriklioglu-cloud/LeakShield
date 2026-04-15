package com.leakshield.repository;

import com.leakshield.domain.Alert;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;

import java.time.OffsetDateTime;
import java.util.UUID;

public interface AlertRepository extends ReactiveCrudRepository<Alert, UUID> {

    Flux<Alert> findByIncidentId(UUID incidentId);

    @Query("SELECT * FROM alerts WHERE status = 'PENDING' AND (next_retry_at IS NULL OR next_retry_at <= :now)")
    Flux<Alert> findDueForRetry(OffsetDateTime now);
}
