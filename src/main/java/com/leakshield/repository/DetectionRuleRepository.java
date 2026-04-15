package com.leakshield.repository;

import com.leakshield.domain.DetectionRule;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;

public interface DetectionRuleRepository extends ReactiveCrudRepository<DetectionRule, String> {

    Flux<DetectionRule> findByEnabledTrue();

    Flux<DetectionRule> findByCategoryAndEnabledTrue(String category);

    @Query("SELECT * FROM detection_rules WHERE enabled = true ORDER BY severity DESC")
    Flux<DetectionRule> findAllEnabledOrderBySeverityDesc();
}
