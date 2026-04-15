package com.leakshield.detection.model;

import com.leakshield.domain.Incident;

public record RiskScore(int score, Incident.Action action) {

    public static RiskScore of(int score) {
        Incident.Action action = score >= 80 ? Incident.Action.BLOCK
                : score >= 50 ? Incident.Action.REDACT
                : score >= 20 ? Incident.Action.WARN
                : Incident.Action.PASS;
        return new RiskScore(score, action);
    }
}
