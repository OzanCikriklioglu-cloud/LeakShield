package com.leakshield.detection;

import com.leakshield.detection.model.EntropyResult;
import com.leakshield.detection.model.PatternMatch;
import com.leakshield.detection.model.PiiMatch;
import com.leakshield.detection.model.RiskScore;
import com.leakshield.domain.DetectionRule.Severity;
import com.leakshield.domain.Incident;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class RiskScorerTest {

    private RiskScorer scorer;
    private static final RiskScorer.ResponseContext JSON_CONTEXT = new RiskScorer.ResponseContext(false, true);
    private static final RiskScorer.ResponseContext ERROR_CONTEXT = new RiskScorer.ResponseContext(true, true);

    @BeforeEach
    void setUp() {
        scorer = new RiskScorer();
    }

    @Test
    @DisplayName("No findings → score 0, action PASS")
    void noFindings() {
        RiskScore score = scorer.calculate(List.of(), List.of(), List.of(), JSON_CONTEXT);

        assertThat(score.score()).isEqualTo(0);
        assertThat(score.action()).isEqualTo(Incident.Action.PASS);
    }

    @Test
    @DisplayName("CRITICAL pattern match → score >= 80, action BLOCK")
    void criticalPatternTriggersBlock() {
        PatternMatch criticalMatch = new PatternMatch(
                "aws-access-key", "AWS Access Key", "cloud-credential",
                Severity.CRITICAL, "AKIAIOSFODNN7EXAMPLE",
                0, 20
        );

        RiskScore score = scorer.calculate(List.of(criticalMatch), List.of(), List.of(), JSON_CONTEXT);

        assertThat(score.score()).isGreaterThanOrEqualTo(80);
        assertThat(score.action()).isEqualTo(Incident.Action.BLOCK);
    }

    @Test
    @DisplayName("HIGH pattern + error response → higher score due to context multiplier")
    void highPatternInErrorResponseScoresHigher() {
        PatternMatch highMatch = new PatternMatch(
                "jwt-token", "JWT", "auth-token",
                Severity.HIGH, "eyJ...", 0, 10
        );

        RiskScore jsonScore = scorer.calculate(List.of(highMatch), List.of(), List.of(), JSON_CONTEXT);
        RiskScore errorScore = scorer.calculate(List.of(highMatch), List.of(), List.of(), ERROR_CONTEXT);

        assertThat(errorScore.score()).isGreaterThan(jsonScore.score());
    }

    @Test
    @DisplayName("PII match (credit card) → score >= 20, action at least WARN")
    void piiMatchProducesWarnOrAbove() {
        PiiMatch piiMatch = new PiiMatch(
                PiiMatch.PiiType.CREDIT_CARD, "****1234", 0, 16
        );

        RiskScore score = scorer.calculate(List.of(), List.of(), List.of(piiMatch), JSON_CONTEXT);

        assertThat(score.score()).isGreaterThanOrEqualTo(20);
        assertThat(score.action()).isNotEqualTo(Incident.Action.PASS);
    }

    @Test
    @DisplayName("Entropy anomaly alone → score >= 20")
    void entropyAnomalyProducesScore() {
        EntropyResult suspicious = new EntropyResult("AKIAIOSFODNN7EXAMPLE1234567890", 1.5, 0, 30, true);

        RiskScore score = scorer.calculate(List.of(), List.of(suspicious), List.of(), JSON_CONTEXT);

        assertThat(score.score()).isGreaterThanOrEqualTo(20);
    }

    @Test
    @DisplayName("Score is capped at 100")
    void scoreIsCappedAt100() {
        PatternMatch critical = new PatternMatch(
                "test", "Test", "test", Severity.CRITICAL, "match", 0, 5
        );
        PiiMatch pii = new PiiMatch(PiiMatch.PiiType.CREDIT_CARD, "****", 0, 4);
        EntropyResult entropy = new EntropyResult("xxxx", 0.5, 0, 4, true);

        RiskScore score = scorer.calculate(List.of(critical), List.of(entropy), List.of(pii), ERROR_CONTEXT);

        assertThat(score.score()).isLessThanOrEqualTo(100);
    }
}
