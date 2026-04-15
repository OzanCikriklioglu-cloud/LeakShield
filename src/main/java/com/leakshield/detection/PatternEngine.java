package com.leakshield.detection;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.leakshield.detection.model.DetectionRule;
import com.leakshield.detection.model.PatternMatch;
import com.leakshield.domain.DetectionRule.Severity;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.io.IOException;
import java.io.InputStream;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Regex-based secret detection engine.
 *
 * Loads rules from YAML files at startup, compiles them into {@link Pattern}
 * objects, and scans response bodies in parallel per category.
 * Each regex execution is bounded to 50 ms to prevent ReDoS from affecting latency.
 */
@Component
public class PatternEngine {

    private static final Logger log = LoggerFactory.getLogger(PatternEngine.class);
    private static final long REGEX_TIMEOUT_MS = 50;

    private final MeterRegistry meterRegistry;
    private final List<CompiledRule> compiledRules = new CopyOnWriteArrayList<>();
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

    public PatternEngine(MeterRegistry meterRegistry) {
        this.meterRegistry = meterRegistry;
    }

    @PostConstruct
    public void loadRules() throws IOException {
        ObjectMapper yaml = new ObjectMapper(new YAMLFactory());
        PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
        Resource[] resources = resolver.getResources("classpath:rules/*.yml");

        for (Resource resource : resources) {
            try (InputStream is = resource.getInputStream()) {
                RuleFile ruleFile = yaml.readValue(is, RuleFile.class);
                if (ruleFile.rules() != null) {
                    for (RuleDefinition def : ruleFile.rules()) {
                        try {
                            Pattern compiled = Pattern.compile(def.pattern());
                            Severity severity = Severity.fromName(def.severity());
                            compiledRules.add(new CompiledRule(
                                    def.id(), def.name(), def.category(),
                                    compiled, severity,
                                    Boolean.TRUE.equals(def.entropy_validation()),
                                    Boolean.TRUE.equals(def.luhn_validation())
                            ));
                        } catch (Exception e) {
                            log.warn("Failed to compile rule {}: {}", def.id(), e.getMessage());
                        }
                    }
                }
            }
        }

        log.info("PatternEngine loaded {} rules from {} files", compiledRules.size(), resources.length);
        meterRegistry.gauge("leakshield.rules.loaded", compiledRules.size());
    }

    /**
     * Scan a response body against all loaded rules.
     * Returns all matches; caller decides which to act on based on risk score.
     */
    public Mono<List<PatternMatch>> scan(String body) {
        return Mono.fromCallable(() -> scanSync(body))
                .subscribeOn(Schedulers.boundedElastic());
    }

    @PreDestroy
    public void shutdownExecutor() {
        executor.shutdownNow();
    }

    private List<PatternMatch> scanSync(String body) {
        if (body == null || body.isBlank()) {
            return Collections.emptyList();
        }

        Timer.Sample sample = Timer.start(meterRegistry);
        List<PatternMatch> matches = new ArrayList<>();

        List<Future<List<PatternMatch>>> futures = new ArrayList<>();

        // Submit each rule as an independent bounded task
        for (CompiledRule rule : compiledRules) {
            futures.add(executor.submit(() -> matchRule(rule, body)));
        }

        for (Future<List<PatternMatch>> future : futures) {
            try {
                matches.addAll(future.get(REGEX_TIMEOUT_MS, TimeUnit.MILLISECONDS));
            } catch (TimeoutException e) {
                log.warn("Pattern rule timed out — skipping");
                future.cancel(true);
            } catch (Exception e) {
                log.warn("Pattern rule execution failed: {}", e.getMessage());
            }
        }
        sample.stop(meterRegistry.timer("leakshield.pattern.scan.latency"));
        return matches;
    }

    private List<PatternMatch> matchRule(CompiledRule rule, String body) {
        List<PatternMatch> matches = new ArrayList<>();
        Matcher m = rule.pattern().matcher(body);
        while (m.find()) {
            String fragment = m.group();
            // Trim fragment to 100 chars max — never store full credentials
            String safeFragment = fragment.length() > 100 ? fragment.substring(0, 97) + "..." : fragment;
            matches.add(new PatternMatch(
                    rule.id(), rule.name(), rule.category(),
                    rule.severity(), safeFragment,
                    m.start(), m.end()
            ));
        }
        return matches;
    }

    /** Add a runtime-compiled rule (e.g., from the admin API). */
    public void addRule(DetectionRule rule) {
        Pattern compiled = Pattern.compile(rule.pattern());
        compiledRules.add(new CompiledRule(
                rule.id(), rule.name(), rule.category(),
                compiled, rule.severity(),
                rule.entropyValidation(), rule.luhnValidation()
        ));
    }

    /** Remove a rule by ID (e.g., when disabled via admin API). */
    public void removeRule(String ruleId) {
        compiledRules.removeIf(r -> r.id().equals(ruleId));
    }

    public int getRuleCount() {
        return compiledRules.size();
    }

    // ─── Internal types ──────────────────────────────────────────────────────

    private record CompiledRule(
            String id,
            String name,
            String category,
            Pattern pattern,
            Severity severity,
            boolean entropyValidation,
            boolean luhnValidation
    ) {}

    // YAML binding records
    public record RuleFile(List<RuleDefinition> rules) {}

    public record RuleDefinition(
            String id,
            String name,
            String category,
            String pattern,
            String severity,
            Boolean entropy_validation,
            Boolean luhn_validation
    ) {}
}
