package com.leakshield.detection;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.concurrent.*;
import java.util.regex.Pattern;

/**
 * Validates user-submitted regex patterns for ReDoS safety.
 *
 * Executes the pattern against a 10,000-character input string in a separate
 * thread with a 100 ms deadline. If it does not complete in time, the pattern
 * is rejected as potentially catastrophic.
 */
@Component
public class RegexSafetyValidator {

    private static final Logger log = LoggerFactory.getLogger(RegexSafetyValidator.class);
    private static final String EVIL_INPUT = "A".repeat(10_000);
    private static final long TIMEOUT_MS = 100;

    /**
     * @throws RegexTooSlowException if the pattern takes > 100 ms on the probe input
     * @throws IllegalArgumentException if the pattern is syntactically invalid
     */
    public void validate(String rawPattern) {
        Pattern compiled;
        try {
            compiled = Pattern.compile(rawPattern);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid regex syntax: " + e.getMessage(), e);
        }

        ExecutorService executor = Executors.newSingleThreadExecutor();
        Future<?> future = executor.submit(() -> compiled.matcher(EVIL_INPUT).find());

        try {
            future.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            log.debug("Regex safety check passed for pattern: {}", rawPattern);
        } catch (TimeoutException e) {
            future.cancel(true);
            throw new RegexTooSlowException(
                    "Pattern rejected: possible ReDoS — did not complete within %d ms: %s"
                    .formatted(TIMEOUT_MS, rawPattern)
            );
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RegexTooSlowException("Regex validation interrupted");
        } catch (ExecutionException e) {
            // The pattern may throw on weird input — still valid, not a ReDoS
            log.debug("Regex probe threw exception (non-fatal): {}", e.getCause().getMessage());
        } finally {
            executor.shutdownNow();
        }
    }

    public static class RegexTooSlowException extends RuntimeException {
        public RegexTooSlowException(String message) {
            super(message);
        }
    }
}
