package com.leakshield.security;

import com.leakshield.detection.RegexSafetyValidator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThatNoException;

/**
 * Security tests: verify that user-submitted regex patterns cannot cause
 * ReDoS (Regular Expression Denial of Service) attacks.
 */
class ReDoSResistanceTest {

    private RegexSafetyValidator validator;

    @BeforeEach
    void setUp() {
        validator = new RegexSafetyValidator();
    }

    @Test
    @DisplayName("Rejects (a+)+ — classic catastrophic backtracking")
    void rejectsClassicReDoS() {
        assertThatThrownBy(() -> validator.validate("(a+)+"))
                .isInstanceOf(RegexSafetyValidator.RegexTooSlowException.class);
    }

    @Test
    @DisplayName("Rejects (a*)*b — polynomial backtracking")
    void rejectsPolynomialBacktracking() {
        assertThatThrownBy(() -> validator.validate("(a*)*b"))
                .isInstanceOf(RegexSafetyValidator.RegexTooSlowException.class);
    }

    @Test
    @DisplayName("Accepts all built-in detection rule patterns within 100ms")
    void builtInPatternsAreSafe() {
        String[] safePatterns = {
            "(?<![A-Z0-9])(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])",
            "ghp_[A-Za-z0-9_]{36}",
            "eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}",
            "sk_live_[0-9a-zA-Z]{24,99}",
            "postgres(ql)?://[^:@\\s]+:[^@\\s]+@[^/\\s]+",
            "-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
        };

        for (String pattern : safePatterns) {
            assertThatNoException()
                    .as("Pattern should be safe: " + pattern)
                    .isThrownBy(() -> validator.validate(pattern));
        }
    }
}
