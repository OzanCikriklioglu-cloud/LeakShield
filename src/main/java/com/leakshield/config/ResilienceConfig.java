package com.leakshield.config;

import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class ResilienceConfig {

    public static final String DETECTION_CB = "detectionPipeline";

    /**
     * Exposes the detection pipeline circuit breaker as a bean so other
     * components can subscribe to state-change events (e.g. to fire alerts
     * when the CB opens).
     */
    @Bean
    public CircuitBreaker detectionCircuitBreaker(
            CircuitBreakerRegistry registry,
            MeterRegistry meterRegistry
    ) {
        CircuitBreaker cb = registry.circuitBreaker(DETECTION_CB);

        // Bind state changes to Micrometer gauge
        cb.getEventPublisher().onStateTransition(event ->
                meterRegistry.gauge(
                        "leakshield.circuit_breaker.state",
                        cb.getState().ordinal()
                )
        );

        return cb;
    }
}
