package com.leakshield.repository;

import com.leakshield.domain.Incident;
import org.springframework.data.domain.Pageable;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.OffsetDateTime;
import java.util.UUID;

public interface IncidentRepository extends ReactiveCrudRepository<Incident, UUID> {

    Flux<Incident> findByEndpointIdOrderByDetectedAtDesc(UUID endpointId, Pageable pageable);

    Flux<Incident> findByActionTakenOrderByDetectedAtDesc(String actionTaken, Pageable pageable);

    Flux<Incident> findAllByOrderByDetectedAtDesc(Pageable pageable);

    Mono<Long> countByActionTaken(String actionTaken);

    Mono<Long> countByDetectedAtAfter(OffsetDateTime since);

    @Query("SELECT * FROM incidents WHERE matched_fragment_hash = :hash AND detected_at > :since LIMIT 1")
    Mono<Incident> findRecentByHash(String hash, OffsetDateTime since);
}
