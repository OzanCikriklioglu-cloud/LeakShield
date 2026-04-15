package com.leakshield.repository;

import com.leakshield.domain.IncidentDetail;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;

import java.util.UUID;

public interface IncidentDetailRepository extends ReactiveCrudRepository<IncidentDetail, UUID> {

    Flux<IncidentDetail> findByIncidentId(UUID incidentId);
}
