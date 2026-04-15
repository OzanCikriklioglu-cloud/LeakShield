package com.leakshield.domain;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

import java.time.OffsetDateTime;
@Table("detection_rules")
public record DetectionRule(
        @Id String id,
        String name,
        String category,
        String patternRegex,
        Double entropyThreshold,
        int severity,
        boolean enabled,
        int version,
        OffsetDateTime createdAt,
        OffsetDateTime updatedAt
) {
    public Severity severityEnum() {
        return Severity.fromScore(severity);
    }

    public enum Severity {
        LOW(1, 0.5, 25),
        MEDIUM(2, 1.0, 50),
        HIGH(3, 1.5, 75),
        CRITICAL(4, 2.0, 100);

        private final int dbValue;
        private final double multiplier;
        private final int score;

        Severity(int dbValue, double multiplier, int score) {
            this.dbValue = dbValue;
            this.multiplier = multiplier;
            this.score = score;
        }

        public int getDbValue() { return dbValue; }
        public double getMultiplier() { return multiplier; }
        public int getScore() { return score; }

        public static Severity fromScore(int dbValue) {
            for (Severity s : values()) {
                if (s.dbValue == dbValue) return s;
            }
            return LOW;
        }

        public static Severity fromName(String name) {
            return valueOf(name.toUpperCase());
        }
    }
}
