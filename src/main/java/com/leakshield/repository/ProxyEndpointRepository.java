package com.leakshield.repository;

import com.leakshield.domain.ProxyEndpoint;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.UUID;

public interface ProxyEndpointRepository extends ReactiveCrudRepository<ProxyEndpoint, UUID> {

    Flux<ProxyEndpoint> findByActiveTrue();

    Mono<ProxyEndpoint> findByPathPrefixAndActiveTrue(String pathPrefix);

    Mono<ProxyEndpoint> findByName(String name);
}
