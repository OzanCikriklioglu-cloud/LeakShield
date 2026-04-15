package com.leakshield.detection;

import com.leakshield.detection.model.PiiMatch;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PiiScannerTest {

    private PiiScanner scanner;

    @BeforeEach
    void setUp() {
        scanner = new PiiScanner();
    }

    // ─── Credit Card / Luhn ──────────────────────────────────────────────────

    @Test
    @DisplayName("Detects Visa card number with valid Luhn")
    void detectsVisaCard() {
        // Classic test Visa number that passes Luhn
        String body = "Payment processed for card 4532015112830366";
        List<PiiMatch> matches = scanner.scan(body).block();

        assertThat(matches).anyMatch(m -> m.type() == PiiMatch.PiiType.CREDIT_CARD);
    }

    @Test
    @DisplayName("Detects Mastercard number with valid Luhn")
    void detectsMastercard() {
        String body = "card=5425233430109903";
        List<PiiMatch> matches = scanner.scan(body).block();

        assertThat(matches).anyMatch(m -> m.type() == PiiMatch.PiiType.CREDIT_CARD);
    }

    @Test
    @DisplayName("Rejects card number that fails Luhn check")
    void rejectsInvalidLuhn() {
        String body = "card=4532015112830367"; // last digit changed — invalid Luhn
        List<PiiMatch> matches = scanner.scan(body).block();

        boolean hasCard = matches.stream().anyMatch(m -> m.type() == PiiMatch.PiiType.CREDIT_CARD);
        assertThat(hasCard).isFalse();
    }

    @ParameterizedTest
    @DisplayName("Luhn algorithm validation")
    @ValueSource(strings = {
            "4532015112830366",   // Visa — valid
            "5425233430109903",   // Mastercard — valid
            "371449635398431"     // Amex — valid
    })
    void luhnPassesForValidCards(String cardNumber) {
        assertThat(scanner.isValidLuhn(cardNumber)).isTrue();
    }

    @ParameterizedTest
    @DisplayName("Luhn algorithm rejects invalid cards")
    @ValueSource(strings = {
            "4532015112830367",  // Invalid Luhn
            "1234567890123456",  // Random digits
            "0000000000000000"   // All zeros
    })
    void luhnFailsForInvalidCards(String cardNumber) {
        assertThat(scanner.isValidLuhn(cardNumber)).isFalse();
    }

    // ─── SSN ─────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Detects US Social Security Number")
    void detectsSsn() {
        String body = "Customer SSN: 123-45-6789";
        List<PiiMatch> matches = scanner.scan(body).block();

        assertThat(matches).anyMatch(m -> m.type() == PiiMatch.PiiType.SSN);
    }

    @Test
    @DisplayName("Does not flag invalid SSN format (000 prefix)")
    void doesNotFlagInvalidSsnPrefix() {
        String body = "SSN: 000-45-6789";
        List<PiiMatch> matches = scanner.scan(body).block();

        boolean hasSsn = matches.stream().anyMatch(m -> m.type() == PiiMatch.PiiType.SSN);
        assertThat(hasSsn).isFalse();
    }

    // ─── General ─────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Empty body returns no matches")
    void emptyBodyReturnsEmpty() {
        assertThat(scanner.scan("").block()).isEmpty();
        assertThat(scanner.scan(null).block()).isEmpty();
    }

    @Test
    @DisplayName("Clean response body returns no matches")
    void cleanBodyReturnsEmpty() {
        String body = "{\"name\": \"John\", \"status\": \"active\", \"count\": 42}";
        List<PiiMatch> matches = scanner.scan(body).block();

        assertThat(matches).isEmpty();
    }
}
