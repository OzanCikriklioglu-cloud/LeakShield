package com.leakshield.detection.model;

import com.leakshield.domain.DetectionRule;

public record PatternMatch(
        String ruleId,
        String ruleName,
        String category,
        DetectionRule.Severity severity,
        String matchedFragment,
        int startPosition,
        int endPosition
) {}
