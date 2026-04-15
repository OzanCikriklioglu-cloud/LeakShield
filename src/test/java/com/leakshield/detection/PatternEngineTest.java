package com.leakshield.detection;

import com.leakshield.detection.model.PatternMatch;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PatternEngineTest {

    private PatternEngine engine;

    @BeforeEach
    void setUp() throws Exception {
        engine = new PatternEngine(new SimpleMeterRegistry());
        engine.loadRules();
    }

    // ─── True positives ──────────────────────────────────────────────────────

    @Test
    @DisplayName("Detects AWS Access Key ID")
    void detectsAwsAccessKey() {
        String body = "Response: {\"access_key\": \"AKIAIOSFODNN7EXAMPLE\"}";
        List<PatternMatch> matches = engine.scan(body).block();

        assertThat(matches).isNotEmpty();
        assertThat(matches).anyMatch(m -> m.ruleId().equals("aws-access-key"));
    }

    @Test
    @DisplayName("Detects GitHub Personal Access Token")
    void detectsGitHubPAT() {
        String body = "token=ghp_abcdefghijklmnopqrstuvwxyzABCDE12345F";
        List<PatternMatch> matches = engine.scan(body).block();

        assertThat(matches).anyMatch(m -> m.ruleId().equals("github-pat"));
    }

    @Test
    @DisplayName("Detects JWT token")
    void detectsJwtToken() {
        String jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" +
                     ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0" +
                     ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        String body = "Authorization token: " + jwt;

        List<PatternMatch> matches = engine.scan(body).block();
        assertThat(matches).anyMatch(m -> m.ruleId().equals("jwt-token"));
    }

    @Test
    @DisplayName("Detects PostgreSQL connection string")
    void detectsPostgresUri() {
        String body = "DB_URL=postgres://admin:secretpassword@db.example.com:5432/production";
        List<PatternMatch> matches = engine.scan(body).block();

        assertThat(matches).anyMatch(m -> m.ruleId().equals("postgres-uri"));
    }

    @Test
    @DisplayName("Detects Stripe secret key")
    void detectsStripeKey() {
        String body = "{\"stripe_key\": \"" + "sk_live_" + "abcdefghijklmnopqrstuvwx\"}";
        List<PatternMatch> matches = engine.scan(body).block();

        assertThat(matches).anyMatch(m -> m.ruleId().equals("stripe-secret"));
    }

    @Test
    @DisplayName("Detects PEM private key header")
    void detectsPemPrivateKey() {
        String body = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...";
        List<PatternMatch> matches = engine.scan(body).block();

        assertThat(matches).anyMatch(m -> m.ruleId().equals("private-key-block"));
    }

    @Test
    @DisplayName("Detects Slack token")
    void detectsSlackToken() {
        String body = "slack_token=xoxb-12345" + "678901-12345678901-abcdefghijklmnopqrstuvwx";
        List<PatternMatch> matches = engine.scan(body).block();

        assertThat(matches).anyMatch(m -> m.ruleId().equals("slack-token"));
    }

    // ─── False positives resistance ──────────────────────────────────────────

    @Test
    @DisplayName("Does not flag normal JSON responses")
    void doesNotFlagNormalJson() {
        String body = "{\"name\": \"John Doe\", \"email\": \"john@example.com\", \"role\": \"user\", \"id\": 12345}";
        List<PatternMatch> matches = engine.scan(body).block();

        assertThat(matches).isEmpty();
    }

    @Test
    @DisplayName("Does not flag short strings that resemble keys")
    void doesNotFlagShortStrings() {
        String body = "{\"status\": \"AKIA\", \"code\": \"ACTIVE\"}"; // partial AWS prefix, not a full key
        List<PatternMatch> matches = engine.scan(body).block();

        boolean hasFalsePositive = matches.stream()
                .anyMatch(m -> m.ruleId().equals("aws-access-key"));
        assertThat(hasFalsePositive).isFalse();
    }

    @Test
    @DisplayName("Empty body returns no matches")
    void emptyBodyReturnsNoMatches() {
        assertThat(engine.scan("").block()).isEmpty();
        assertThat(engine.scan(null).block()).isEmpty();
    }

    // ─── ReDoS resistance ────────────────────────────────────────────────────

    @Test
    @DisplayName("Pattern scan completes within 500ms on large input")
    void completesWithinTimeLimit() {
        String largeBody = "A".repeat(100_000);
        long start = System.currentTimeMillis();
        engine.scan(largeBody).block();
        long elapsed = System.currentTimeMillis() - start;

        assertThat(elapsed).isLessThan(500L);
    }
}
