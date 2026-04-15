package com.leakshield.alert;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.UUID;

/**
 * Window-based alert deduplication using Redis.
 *
 * Same secret_type + same endpoint_id within the configured window
 * produces only ONE alert. The Redis key expires automatically.
 *
 * Key format: alert:dedup:{endpointId}:{secretType}
 * Default window: 5 minutes (configurable)
 */
@Component
public class AlertDeduplicator {

    private static final Logger log = LoggerFactory.getLogger(AlertDeduplicator.class);
    private static final String KEY_PREFIX = "alert:dedup:";

    private final ReactiveStringRedisTemplate redisTemplate;
    private final Duration dedupWindow;

    public AlertDeduplicator(
            ReactiveStringRedisTemplate redisTemplate,
            @Value("${leakshield.alert.dedup-window-minutes:5}") int dedupWindowMinutes
    ) {
        this.redisTemplate = redisTemplate;
        this.dedupWindow = Duration.ofMinutes(dedupWindowMinutes);
    }

    /**
     * Try to acquire the dedup lock for this (endpointId, secretType) pair.
     *
     * @return {@code true} if this alert should be sent (no duplicate in window),
     *         {@code false} if it should be suppressed
     */
    public Mono<Boolean> shouldSendAlert(UUID endpointId, String secretType) {
        String key = KEY_PREFIX + endpointId + ":" + secretType.toLowerCase();

        // SET NX EX — atomic "set if not exists" with expiry
        return redisTemplate.opsForValue()
                .setIfAbsent(key, "1", dedupWindow)
                .map(acquired -> {
                    if (Boolean.FALSE.equals(acquired)) {
                        log.debug("Alert deduplicated for endpoint={} type={}", endpointId, secretType);
                    }
                    return Boolean.TRUE.equals(acquired);
                })
                .onErrorReturn(true); // Redis failure → send the alert (conservative)
    }
}
