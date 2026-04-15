package com.leakshield.redaction;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

class JsonRedactorTest {

    private JsonRedactor redactor;

    @BeforeEach
    void setUp() {
        redactor = new JsonRedactor();
    }

    @Test
    @DisplayName("Redacts Postgres URI while preserving JSON structure")
    void redactsPostgresUriPreservingStructure() {
        String json = "{\"db\": \"postgres://admin:secret@db:5432/prod\", \"name\": \"John\"}";
        List<Pattern> patterns = List.of(
                Pattern.compile("postgres://[^@\\s]+:[^@\\s]+@[^/\\s]+")
        );

        String redacted = redactor.redact(json, patterns);

        assertThat(redacted).contains("\"name\":\"John\"");     // untouched field
        assertThat(redacted).doesNotContain("secret");           // credential gone
        assertThat(redacted).contains("postgres://");            // scheme preserved
    }

    @Test
    @DisplayName("Redacts sensitive field by key name regardless of pattern")
    void redactsSensitiveKeyByName() {
        String json = "{\"password\": \"super_secret_123\", \"username\": \"admin\"}";

        String redacted = redactor.redact(json, List.of());

        assertThat(redacted).doesNotContain("super_secret_123");
        assertThat(redacted).contains("\"username\":\"admin\"");
    }

    @Test
    @DisplayName("Preserves JSON structure with nested objects")
    void preservesNestedJsonStructure() {
        String json = "{\"user\": {\"name\": \"Alice\", \"password\": \"mypassword\"}, \"active\": true}";

        String redacted = redactor.redact(json, List.of());

        assertThat(redacted).doesNotContain("mypassword");
        assertThat(redacted).contains("\"name\":\"Alice\"");
        assertThat(redacted).contains("\"active\":true");
    }

    @Test
    @DisplayName("Preserves JSON arrays")
    void preservesArrays() {
        String json = "{\"items\": [\"a\", \"b\"], \"api_key\": \"AKIAIOSFODNN7EXAMPLE\"}";
        List<Pattern> patterns = List.of(
                Pattern.compile("AKIA[A-Z0-9]{16}")
        );

        String redacted = redactor.redact(json, patterns);

        assertThat(redacted).contains("\"items\":[\"a\",\"b\"]");
        assertThat(redacted).doesNotContain("AKIAIOSFODNN7EXAMPLE");
    }

    @Test
    @DisplayName("Returns original body unchanged if not JSON")
    void returnsOriginalIfNotJson() {
        String plainText = "Error: connection failed to postgres://admin:pass@db:5432";
        String result = redactor.redact(plainText, List.of());

        assertThat(result).isEqualTo(plainText);
    }

    @Test
    @DisplayName("Numbers and booleans are never modified")
    void numbersAndBooleansUntouched() {
        String json = "{\"count\": 42, \"active\": true, \"score\": 3.14}";

        String redacted = redactor.redact(json, List.of());

        assertThat(redacted).contains("42");
        assertThat(redacted).contains("true");
        assertThat(redacted).contains("3.14");
    }
}
