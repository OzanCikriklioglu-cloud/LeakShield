package com.leakshield.incident;

import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.OffsetDateTime;

/**
 * Hash-based incident deduplication.
 *
 * Computes a SHA-256 hash of the matched fragment so we can:
 *   1. Detect duplicate incidents within a time window (avoid spam)
 *   2. Store a fingerprint without ever storing the plaintext credential
 */
@Component
public class IncidentDeduplicator {

    private static final int DEDUP_WINDOW_MINUTES = 15;

    /**
     * Compute a SHA-256 hash of the matched fragment.
     * This is the only representation of the secret we store.
     */
    public String computeHash(String matchedFragment) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(matchedFragment.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    /**
     * The dedup window start time — incidents with the same hash detected
     * after this time are considered duplicates.
     */
    public OffsetDateTime dedupWindowStart() {
        return OffsetDateTime.now().minusMinutes(DEDUP_WINDOW_MINUTES);
    }
}
