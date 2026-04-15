package com.leakshield.redaction;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

class TextRedactorTest {

    private TextRedactor redactor;

    @BeforeEach
    void setUp() {
        redactor = new TextRedactor();
    }

    @Test
    @DisplayName("Replaces matched pattern with labeled redaction marker")
    void replacesMatchWithLabel() {
        String text = "Error: connection to postgres://admin:pass@db:5432 failed";
        List<TextRedactor.LabeledPattern> patterns = List.of(
                new TextRedactor.LabeledPattern(
                        Pattern.compile("postgres://[^@\\s]+:[^@\\s]+@[^/\\s]+"),
                        "postgres-uri"
                )
        );

        String redacted = redactor.redact(text, patterns);

        assertThat(redacted).contains("[REDACTED:postgres-uri]");
        assertThat(redacted).doesNotContain("pass");
        assertThat(redacted).contains("Error: connection to");
        assertThat(redacted).contains("failed");
    }

    @Test
    @DisplayName("Handles multiple secrets on same line")
    void handlesMultipleSecretsOnSameLine() {
        String text = "key=AKIAIOSFODNN7EXAMPLE token=ghp_abcdefghijklmnopqrstuvwxyzABCDE12";
        List<TextRedactor.LabeledPattern> patterns = List.of(
                new TextRedactor.LabeledPattern(
                        Pattern.compile("AKIA[A-Z0-9]{16}"), "aws-key"
                ),
                new TextRedactor.LabeledPattern(
                        Pattern.compile("ghp_[A-Za-z0-9_]{36}"), "github-pat"
                )
        );

        String redacted = redactor.redact(text, patterns);

        assertThat(redacted).contains("[REDACTED:aws-key]");
        assertThat(redacted).contains("[REDACTED:github-pat]");
    }

    @Test
    @DisplayName("Returns original text when no patterns match")
    void returnsOriginalWhenNoMatch() {
        String text = "Everything is fine here. No secrets present.";
        List<TextRedactor.LabeledPattern> patterns = List.of(
                new TextRedactor.LabeledPattern(Pattern.compile("AKIA[A-Z0-9]{16}"), "aws-key")
        );

        assertThat(redactor.redact(text, patterns)).isEqualTo(text);
    }

    @Test
    @DisplayName("Handles null and blank inputs safely")
    void handlesNullAndBlankInputs() {
        assertThat(redactor.redact(null, List.of())).isNull();
        assertThat(redactor.redact("", List.of())).isEqualTo("");
    }
}
