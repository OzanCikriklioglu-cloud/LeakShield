package com.leakshield.ratelimit;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import org.springframework.data.domain.Range;

import java.time.Duration;
import java.time.Instant;

/**
 * Redis-backed sliding window rate limiter.
 *
 * Algorithm (sliding window log with sorted sets):
 *   1. ZREMRANGEBYSCORE key 0 (now - windowMs)  — remove expired entries
 *   2. ZCARD key                                 — count current entries
 *   3. If count < limit: ZADD key now now        — add this request
 *   4. EXPIRE key windowMs                       — reset TTL
 *
 * Why sliding window instead of fixed window:
 * Fixed window allows burst at the boundary (100 req at 0:59 + 100 req at 1:00 = 200 in 2s).
 * Sliding window prevents this by using the actual timestamp of each request.
 */
@Component
public class SlidingWindowRateLimiter {

    private static final Logger log = LoggerFactory.getLogger(SlidingWindowRateLimiter.class);
    private static final String KEY_PREFIX = "ratelimit:";

    private final ReactiveStringRedisTemplate redisTemplate;
    private final long windowMs;
    private Counter rateLimitedCounter;
    private final MeterRegistry meterRegistry;

    public SlidingWindowRateLimiter(
            ReactiveStringRedisTemplate redisTemplate,
            MeterRegistry meterRegistry,
            @Value("${leakshield.rate-limit.window-ms:60000}") long windowMs
    ) {
        this.redisTemplate = redisTemplate;
        this.meterRegistry = meterRegistry;
        this.windowMs = windowMs;
    }

    @PostConstruct
    public void initMetrics() {
        this.rateLimitedCounter = Counter.builder("leakshield.rate_limited")
                .description("Total requests rate-limited")
                .register(meterRegistry);
    }

    /**
     * Check if the request is within the allowed limit.
     *
     * @param key   unique key identifying the rate-limit bucket (e.g. endpointId:clientIp)
     * @param limit maximum requests allowed within the window
     * @return {@code true} if the request is allowed, {@code false} if rate-limited
     */
    public Mono<Boolean> isAllowed(String key, int limit) {
        String redisKey = KEY_PREFIX + key;
        long now = Instant.now().toEpochMilli();
        long windowStart = now - windowMs;

        return redisTemplate.opsForZSet()
                // Step 1: remove expired entries outside the window
                .removeRangeByScore(redisKey, Range.closed(0.0, (double) windowStart))
                .then(redisTemplate.opsForZSet().size(redisKey))
                .flatMap(count -> {
                    if (count >= limit) {
                        rateLimitedCounter.increment();
                        log.debug("Rate limit exceeded for key={} count={} limit={}", key, count, limit);
                        return Mono.just(false);
                    }
                    // Step 3: record this request (score = timestamp for ordering)
                    return redisTemplate.opsForZSet()
                            .add(redisKey, String.valueOf(now), now)
                            .then(redisTemplate.expire(redisKey, Duration.ofMillis(windowMs)))
                            .thenReturn(true);
                })
                .onErrorResume(e -> {
                    // Redis failure → allow the request (fail-open for rate limiting only)
                    log.warn("Rate limiter Redis error — allowing request: {}", e.getMessage());
                    return Mono.just(true);
                });
    }
}
