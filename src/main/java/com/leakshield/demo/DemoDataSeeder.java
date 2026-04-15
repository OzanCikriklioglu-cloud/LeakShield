package com.leakshield.demo;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.leakshield.detection.PatternEngine;
import com.leakshield.domain.DetectionRule;
import com.leakshield.domain.ProxyEndpoint;
import com.leakshield.proxy.ProxyRouteConfig;
import com.leakshield.repository.DetectionRuleRepository;
import com.leakshield.repository.ProxyEndpointRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.io.InputStream;
import java.time.OffsetDateTime;

@Component
public class DemoDataSeeder implements ApplicationRunner {

    private final DetectionRuleRepository detectionRuleRepository;
    private final ProxyEndpointRepository proxyEndpointRepository;
    private final ProxyRouteConfig proxyRouteConfig;
    private final DatabaseClient databaseClient;
    private final String targetUrl;

    public DemoDataSeeder(
            DetectionRuleRepository detectionRuleRepository,
            ProxyEndpointRepository proxyEndpointRepository,
            ProxyRouteConfig proxyRouteConfig,
            DatabaseClient databaseClient,
            @Value("${leakshield.demo.proxy-target-url:http://leaky-backend:9090}") String targetUrl
    ) {
        this.detectionRuleRepository = detectionRuleRepository;
        this.proxyEndpointRepository = proxyEndpointRepository;
        this.proxyRouteConfig = proxyRouteConfig;
        this.databaseClient = databaseClient;
        this.targetUrl = targetUrl;
    }

    @Override
    public void run(ApplicationArguments args) {
        seedRules()
                .then(seedProxyEndpoint())
                .block();
    }

    private Mono<Void> seedRules() {
        ObjectMapper yaml = new ObjectMapper(new YAMLFactory());
        PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();

        try {
            Resource[] resources = resolver.getResources("classpath:rules/*.yml");
            return Flux.fromArray(resources)
                    .concatMap(resource -> Mono.fromCallable(() -> {
                                try (InputStream inputStream = resource.getInputStream()) {
                                    return yaml.readValue(inputStream, PatternEngine.RuleFile.class);
                                }
                            })
                            .flatMapMany(ruleFile -> Flux.fromIterable(ruleFile.rules() == null ? java.util.List.of() : ruleFile.rules()))
                    )
                    .concatMap(rule -> insertRuleIfMissing(rule).then())
                    .then();
        } catch (Exception e) {
            return Mono.error(new IllegalStateException("Failed to seed detection rules", e));
        }
    }

    private Mono<Long> insertRuleIfMissing(PatternEngine.RuleDefinition rule) {
        OffsetDateTime now = OffsetDateTime.now();
        return databaseClient.sql("""
                        INSERT INTO detection_rules (
                            id, name, category, pattern_regex, entropy_threshold, severity, enabled, version, created_at, updated_at
                        ) VALUES (
                            :id, :name, :category, :patternRegex, :entropyThreshold, :severity, true, 1, :createdAt, :updatedAt
                        )
                        ON CONFLICT (id) DO NOTHING
                        """)
                .bind("id", rule.id())
                .bind("name", rule.name())
                .bind("category", rule.category())
                .bind("patternRegex", rule.pattern())
                .bindNull("entropyThreshold", Double.class)
                .bind("severity", DetectionRule.Severity.fromName(rule.severity()).getDbValue())
                .bind("createdAt", now)
                .bind("updatedAt", now)
                .fetch()
                .rowsUpdated();
    }

    private Mono<Void> seedProxyEndpoint() {
        return databaseClient.sql("""
                        INSERT INTO proxy_endpoints (
                            name, target_url, path_prefix, rate_limit, redaction_enabled, fail_open, active, created_at
                        ) VALUES (
                            :name, :targetUrl, :pathPrefix, :rateLimit, true, false, true, :createdAt
                        )
                        ON CONFLICT (path_prefix) DO UPDATE SET
                            name = EXCLUDED.name,
                            target_url = EXCLUDED.target_url,
                            rate_limit = EXCLUDED.rate_limit,
                            redaction_enabled = true,
                            fail_open = false,
                            active = true
                        """)
                .bind("name", "Leaky Backend Demo")
                .bind("targetUrl", targetUrl)
                .bind("pathPrefix", "/demo-backend")
                .bind("rateLimit", 100)
                .bind("createdAt", OffsetDateTime.now())
                .fetch()
                .rowsUpdated()
                .then(Mono.<Void>fromRunnable(proxyRouteConfig::refreshEndpoints)
                        .subscribeOn(Schedulers.boundedElastic()));
    }
}
