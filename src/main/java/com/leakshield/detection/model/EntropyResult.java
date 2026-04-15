package com.leakshield.detection.model;

public record EntropyResult(
        String candidate,
        double tokenEfficiency,
        int startPosition,
        int endPosition,
        boolean suspicious
) {
    /** BPE token efficiency below this threshold is considered a secret. */
    public static final double DEFAULT_THRESHOLD = 3.2;
}
