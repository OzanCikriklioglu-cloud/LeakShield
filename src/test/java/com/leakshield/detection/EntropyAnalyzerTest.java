package com.leakshield.detection;

import com.leakshield.detection.model.EntropyResult;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class EntropyAnalyzerTest {

    private EntropyAnalyzer analyzer;

    @BeforeEach
    void setUp() {
        analyzer = new EntropyAnalyzer(new SimpleMeterRegistry(), 3.2);
        analyzer.init();
    }

    // ─── Known secrets should have LOW token efficiency (< 3.2) ─────────────

    @Test
    @DisplayName("AWS secret key has low token efficiency")
    void awsSecretHasLowEfficiency() {
        String awsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        double efficiency = analyzer.calculateTokenEfficiency(awsSecret);

        assertThat(efficiency).isLessThan(3.2);
    }

    @Test
    @DisplayName("Random hex string has low token efficiency")
    void randomHexHasLowEfficiency() {
        String hexSecret = "a3f4b2c1d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4";
        double efficiency = analyzer.calculateTokenEfficiency(hexSecret);

        assertThat(efficiency).isLessThan(3.2);
    }

    @Test
    @DisplayName("Base64-encoded random bytes have low token efficiency")
    void base64SecretHasLowEfficiency() {
        String b64Secret = "aGVsbG8gd29ybGQhIHRoaXMgaXMgYSBiYXNlNjQgZW5jb2RlZCBzdHJpbmc";
        double efficiency = analyzer.calculateTokenEfficiency(b64Secret);

        assertThat(efficiency).isLessThan(3.5); // may vary slightly
    }

    // ─── Natural text should have HIGH token efficiency (> 5.0) ─────────────

    @Test
    @DisplayName("English sentence has high token efficiency")
    void englishTextHasHighEfficiency() {
        String english = "Thequickbrownfoxjumpsoverthelazydog";
        double efficiency = analyzer.calculateTokenEfficiency(english);

        assertThat(efficiency).isGreaterThan(5.0);
    }

    @Test
    @DisplayName("Common word has high token efficiency")
    void commonWordHasHighEfficiency() {
        String word = "authorization";
        double efficiency = analyzer.calculateTokenEfficiency(word);

        assertThat(efficiency).isGreaterThan(4.0);
    }

    // ─── Scan behavior ───────────────────────────────────────────────────────

    @Test
    @DisplayName("Scans body and flags suspicious candidates")
    void scanFlagsSuspiciousCandidates() {
        String body = "normal text here and then AKIAIOSFODNN7EXAMPLEKEY1234567890ab more normal text";
        List<EntropyResult> results = analyzer.scan(body).block();

        boolean hasSuspicious = results.stream().anyMatch(EntropyResult::suspicious);
        assertThat(hasSuspicious).isTrue();
    }

    @Test
    @DisplayName("Empty body returns no results")
    void emptyBodyReturnsNoResults() {
        assertThat(analyzer.scan("").block()).isEmpty();
        assertThat(analyzer.scan(null).block()).isEmpty();
    }

    @Test
    @DisplayName("Short strings (< 16 chars) are ignored")
    void shortStringsIgnored() {
        String body = "hello world test";
        List<EntropyResult> results = analyzer.scan(body).block();

        assertThat(results).isEmpty(); // no candidate meets the 16-char minimum
    }
}
