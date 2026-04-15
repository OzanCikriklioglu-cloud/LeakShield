package com.leakshield.redaction;

import com.leakshield.detection.model.DetectionResult;
import com.leakshield.detection.model.PatternMatch;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.regex.Pattern;

/**
 * Orchestrates JSON and text redaction based on detection results.
 *
 * Selects the appropriate redactor based on body content type
 * and passes compiled patterns from matched detection rules.
 */
@Component
public class RedactionEngine {

    private final JsonRedactor jsonRedactor;
    private final TextRedactor textRedactor;

    public RedactionEngine(JsonRedactor jsonRedactor, TextRedactor textRedactor) {
        this.jsonRedactor = jsonRedactor;
        this.textRedactor = textRedactor;
    }

    /**
     * Redact all detected secrets from the response body.
     *
     * Attempts JSON redaction first (structure-preserving).
     * Falls back to plain-text inline replacement if the body is not valid JSON.
     */
    public String redact(String body, DetectionResult result) {
        if (body == null || body.isBlank()) {
            return body;
        }

        List<Pattern> compiledPatterns = extractPatterns(result.patternMatches());

        // Try JSON redaction first
        String afterJson = jsonRedactor.redact(body, compiledPatterns);

        // If not JSON (body unchanged and has patterns), apply text redaction
        boolean wasJson = !afterJson.equals(body) || looksLikeJson(body);
        if (!wasJson) {
            List<TextRedactor.LabeledPattern> labeled = result.patternMatches().stream()
                    .map(m -> new TextRedactor.LabeledPattern(
                            Pattern.compile(Pattern.quote(m.matchedFragment())),
                            m.category()
                    ))
                    .distinct()
                    .toList();
            return textRedactor.redact(body, labeled);
        }

        return afterJson;
    }

    private List<Pattern> extractPatterns(List<PatternMatch> matches) {
        return matches.stream()
                .map(m -> Pattern.compile(Pattern.quote(m.matchedFragment())))
                .distinct()
                .toList();
    }

    private boolean looksLikeJson(String body) {
        String trimmed = body.stripLeading();
        return trimmed.startsWith("{") || trimmed.startsWith("[");
    }
}
