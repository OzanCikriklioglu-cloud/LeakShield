package com.leakshield.redaction;

import org.springframework.stereotype.Component;

import java.util.List;
import java.util.regex.Pattern;

/**
 * Plain-text redactor for non-JSON response bodies.
 *
 * Replaces matched credential patterns inline while preserving surrounding context.
 * Example:
 *   Input:  "Error: connection to postgres://admin:pass@db:5432 failed"
 *   Output: "Error: connection to [REDACTED:postgres-uri] failed"
 */
@Component
public class TextRedactor {

    /**
     * Replace all pattern matches in the text with a labeled redaction marker.
     *
     * @param text     the response body text
     * @param patterns list of (pattern, label) pairs to match and replace
     * @return redacted text
     */
    public String redact(String text, List<LabeledPattern> patterns) {
        if (text == null || text.isBlank()) {
            return text;
        }
        String result = text;
        for (LabeledPattern lp : patterns) {
            result = lp.pattern().matcher(result)
                    .replaceAll("[REDACTED:" + lp.label() + "]");
        }
        return result;
    }

    public record LabeledPattern(Pattern pattern, String label) {}
}
