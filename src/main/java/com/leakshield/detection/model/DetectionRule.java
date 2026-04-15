package com.leakshield.detection.model;

/**
 * A compiled detection rule loaded from YAML rule files.
 * Separate from the domain entity {@link com.leakshield.domain.DetectionRule}
 * which is the database representation.
 */
public record DetectionRule(
        String id,
        String name,
        String category,
        String pattern,
        com.leakshield.domain.DetectionRule.Severity severity,
        boolean entropyValidation,
        boolean luhnValidation
) {}
