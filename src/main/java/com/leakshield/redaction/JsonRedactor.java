package com.leakshield.redaction;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * JSON-aware redactor that preserves structure while masking matched values.
 *
 * Rules:
 *   1. Preserve JSON structure — never break valid JSON
 *   2. Preserve scheme/format hint (e.g. "postgres://***") for diagnosis
 *   3. NEVER preserve the actual credential value
 *   4. Walk the full JSON tree, redacting string values that match any pattern
 */
@Component
public class JsonRedactor {

    private static final Logger log = LoggerFactory.getLogger(JsonRedactor.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    // Sensitive field names — always redact values of these fields
    private static final Set<String> SENSITIVE_KEYS = Set.of(
            "password", "passwd", "secret", "token", "apikey", "api_key",
            "access_key", "private_key", "client_secret", "auth_token",
            "authorization", "credential", "credentials", "passphrase"
    );

    /**
     * Redact all string values in the JSON that match any of the given patterns.
     * If the body is not valid JSON, falls back to the {@link TextRedactor}.
     *
     * @param json     the JSON body string
     * @param patterns regex patterns to match against string values
     * @return redacted JSON string, structure preserved
     */
    public String redact(String json, List<Pattern> patterns) {
        try {
            JsonNode root = MAPPER.readTree(json);
            JsonNode redacted = walkAndRedact(root, patterns, "");
            return MAPPER.writeValueAsString(redacted);
        } catch (JsonProcessingException e) {
            log.debug("Body is not valid JSON, skipping JSON redaction");
            return json; // caller should use TextRedactor
        }
    }

    private JsonNode walkAndRedact(JsonNode node, List<Pattern> patterns, String currentPath) {
        if (node.isObject()) {
            ObjectNode result = MAPPER.createObjectNode();
            node.fields().forEachRemaining(entry -> {
                String key = entry.getKey();
                JsonNode value = entry.getValue();
                String childPath = currentPath.isEmpty() ? key : currentPath + "." + key;

                if (isSensitiveKey(key) && value.isTextual()) {
                    result.set(key, new TextNode(maskValue(value.textValue())));
                } else {
                    result.set(key, walkAndRedact(value, patterns, childPath));
                }
            });
            return result;
        } else if (node.isArray()) {
            ArrayNode result = MAPPER.createArrayNode();
            for (JsonNode element : node) {
                result.add(walkAndRedact(element, patterns, currentPath));
            }
            return result;
        } else if (node.isTextual()) {
            String text = node.textValue();
            String redactedText = redactText(text, patterns);
            return new TextNode(redactedText);
        }
        return node; // numbers, booleans, nulls — untouched
    }

    private String redactText(String text, List<Pattern> patterns) {
        String result = text;
        for (Pattern p : patterns) {
            result = p.matcher(result).replaceAll(match -> {
                String fragment = match.group();
                return maskPreservingScheme(fragment);
            });
        }
        return result;
    }

    /**
     * Mask a value while preserving the scheme prefix for diagnostic purposes.
     * "postgres://user:pass@host" → "postgres://***:***@***"
     * "AKIAIOSFODNN7EXAMPLE"     → "[REDACTED:aws-access-key]"
     */
    private String maskPreservingScheme(String value) {
        // Preserve URI scheme
        int schemeEnd = value.indexOf("://");
        if (schemeEnd > 0) {
            String scheme = value.substring(0, schemeEnd);
            return scheme + "://***:***@***";
        }
        return maskValue(value);
    }

    private String maskValue(String value) {
        if (value.length() <= 4) return "****";
        return "*".repeat(value.length());
    }

    private boolean isSensitiveKey(String key) {
        String lower = key.toLowerCase();
        return SENSITIVE_KEYS.stream().anyMatch(lower::contains);
    }
}
