package com.leakshield.ratelimit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.time.Duration;

/**
 * IP reputation scoring using a Redis-backed blocklist.
 *
 * IPs are added to the blocklist manually via the admin API or automatically
 * when they trigger repeated security violations. The blocklist uses Redis
 * SET with a configurable TTL (default 24 hours).
 *
 * Note: A proper bloom filter implementation would use a Redis module
 * (RedisBloom). For portability, this uses a simple Redis SET.
 * The bloom filter optimization can be added when RedisBloom is available.
 */
@Component
public class IpReputationFilter {

    private static final Logger log = LoggerFactory.getLogger(IpReputationFilter.class);
    private static final String BLOCK_KEY_PREFIX = "blocked_ip:";
    private static final Duration DEFAULT_BLOCK_TTL = Duration.ofHours(24);

    private final ReactiveStringRedisTemplate redisTemplate;

    public IpReputationFilter(ReactiveStringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    /**
     * Check if an IP address is on the blocklist.
     *
     * @param ip the client IP address
     * @return {@code true} if the IP is blocked
     */
    public Mono<Boolean> isBlocked(String ip) {
        if (ip == null || ip.isBlank() || "unknown".equals(ip)) {
            return Mono.just(false);
        }
        return redisTemplate.hasKey(BLOCK_KEY_PREFIX + ip)
                .onErrorReturn(false);
    }

    /**
     * Block an IP address for the specified duration.
     */
    public Mono<Boolean> blockIp(String ip, Duration ttl) {
        log.warn("Blocking IP: {} for {}", ip, ttl);
        return redisTemplate.opsForValue()
                .set(BLOCK_KEY_PREFIX + ip, "blocked", ttl)
                .onErrorReturn(false);
    }

    /**
     * Block an IP address for the default duration (24 hours).
     */
    public Mono<Boolean> blockIp(String ip) {
        return blockIp(ip, DEFAULT_BLOCK_TTL);
    }

    /**
     * Remove an IP from the blocklist.
     */
    public Mono<Boolean> unblockIp(String ip) {
        log.info("Unblocking IP: {}", ip);
        return redisTemplate.delete(BLOCK_KEY_PREFIX + ip)
                .map(deleted -> deleted > 0)
                .onErrorReturn(false);
    }
}
