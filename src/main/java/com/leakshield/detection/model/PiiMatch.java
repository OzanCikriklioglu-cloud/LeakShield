package com.leakshield.detection.model;

public record PiiMatch(
        PiiType type,
        String matchedFragment,
        int startPosition,
        int endPosition
) {
    public enum PiiType {
        CREDIT_CARD(90),
        SSN(95),
        IBAN(80),
        PASSPORT(75),
        DRIVERS_LICENSE(70),
        DATE_OF_BIRTH(50),
        NATIONAL_ID(75);

        private final int score;

        PiiType(int score) { this.score = score; }

        public int getScore() { return score; }
    }
}
