package com.leakshield.detection;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThatNoException;

class ReDoSResistanceTest {

    private RegexSafetyValidator validator;

    @BeforeEach
    void setUp() {
        validator = new RegexSafetyValidator();
    }

    @Test
    @DisplayName("Rejects catastrophically backtracking pattern (ReDoS)")
    void rejectsReDoSPattern() {
        // Classic ReDoS: (a+)+ on input "aaaa...!" — exponential backtracking
        String evilPattern = "(a+)+";

        assertThatThrownBy(() -> validator.validate(evilPattern))
                .isInstanceOf(RegexSafetyValidator.RegexTooSlowException.class)
                .hasMessageContaining("ReDoS");
    }

    @Test
    @DisplayName("Accepts safe regex patterns")
    void acceptsSafePattern() {
        assertThatNoException().isThrownBy(() -> validator.validate("AKIA[A-Z0-9]{16}"));
        assertThatNoException().isThrownBy(() -> validator.validate("ghp_[A-Za-z0-9_]{36}"));
        assertThatNoException().isThrownBy(() -> validator.validate("[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}"));
    }

    @Test
    @DisplayName("Rejects invalid regex syntax")
    void rejectsInvalidSyntax() {
        assertThatThrownBy(() -> validator.validate("[invalid"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("Rejects another known ReDoS pattern")
    void rejectsPolynomialBacktracking() {
        // (a*)*b — catastrophic on "aaaa..."
        String evilPattern = "(a*)*b";

        assertThatThrownBy(() -> validator.validate(evilPattern))
                .isInstanceOf(RegexSafetyValidator.RegexTooSlowException.class);
    }
}
