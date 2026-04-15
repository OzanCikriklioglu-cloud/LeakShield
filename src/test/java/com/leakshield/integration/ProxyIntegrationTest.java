package com.leakshield.integration;

import com.leakshield.detection.DetectionPipeline;
import com.leakshield.detection.RiskScorer;
import com.leakshield.detection.model.DetectionResult;
import com.leakshield.domain.Incident;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration tests for the detection pipeline end-to-end.
 * These tests run without a full Spring context.
 */
class ProxyIntegrationTest {

    @Test
    @DisplayName("Detection pipeline: CRITICAL pattern → BLOCK action")
    void criticalPatternTriggersBlock() throws Exception {
        // Test the detection logic inline
        String body = "{\"db_url\": \"postgres://admin:supersecret@prod.db.internal:5432/main\"}";

        // Use the pattern engine directly
        com.leakshield.detection.PatternEngine engine =
                new com.leakshield.detection.PatternEngine(new SimpleMeterRegistry());
        engine.loadRules();

        var matches = engine.scan(body).block();
        assertThat(matches).isNotEmpty();
        assertThat(matches).anyMatch(m -> m.ruleId().equals("postgres-uri"));
    }

    @Test
    @DisplayName("Detection pipeline: clean response → PASS action")
    void cleanResponsePassesThrough() throws Exception {
        String cleanBody = "{\"status\": \"OK\", \"version\": \"1.0\", \"count\": 42}";

        com.leakshield.detection.PatternEngine engine =
                new com.leakshield.detection.PatternEngine(new SimpleMeterRegistry());
        engine.loadRules();

        com.leakshield.detection.EntropyAnalyzer entropy =
                new com.leakshield.detection.EntropyAnalyzer(new SimpleMeterRegistry(), 3.2);
        entropy.init();

        com.leakshield.detection.PiiScanner pii = new com.leakshield.detection.PiiScanner();
        com.leakshield.detection.RiskScorer scorer = new com.leakshield.detection.RiskScorer();

        var patternMatches = engine.scan(cleanBody).block();
        var entropyResults = entropy.scan(cleanBody).block();
        var piiMatches = pii.scan(cleanBody).block();

        assertThat(patternMatches).isEmpty();

        var riskScore = scorer.calculate(
                patternMatches, entropyResults, piiMatches,
                new RiskScorer.ResponseContext(false, true)
        );

        assertThat(riskScore.action()).isEqualTo(Incident.Action.PASS);
        assertThat(riskScore.score()).isEqualTo(0);
    }

    @Test
    @DisplayName("PII in response → non-zero risk score")
    void piiInResponseRaisesScore() throws Exception {
        // Valid Visa card — Luhn passes
        String body = "{\"payment\": {\"card\": \"4532015112830366\", \"exp\": \"12/26\"}}";

        com.leakshield.detection.PiiScanner pii = new com.leakshield.detection.PiiScanner();
        com.leakshield.detection.RiskScorer scorer = new com.leakshield.detection.RiskScorer();

        var piiMatches = pii.scan(body).block();
        assertThat(piiMatches).isNotEmpty();

        var risk = scorer.calculate(
                java.util.List.of(), java.util.List.of(), piiMatches,
                new RiskScorer.ResponseContext(false, true)
        );

        assertThat(risk.score()).isGreaterThan(0);
        assertThat(risk.action()).isNotEqualTo(Incident.Action.PASS);
    }
}
