package com.leakshield.ratelimit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * Rate limiter for admin API endpoints (/api/**).
 *
 * Uses the same Redis sliding-window algorithm as the proxy rate limiter.
 * Keyed on JWT subject (user identity) so each user has their own bucket.
 * Falls back to source IP if the JWT subject is unavailable.
 *
 * Prevents:
 *   - Rule/endpoint enumeration attacks
 *   - Incident log scraping
 *   - Rule creation DoS (filling the detection engine)
 */
@Component
public class AdminApiRateLimitFilter implements WebFilter {

    private static final Logger log = LoggerFactory.getLogger(AdminApiRateLimitFilter.class);
    private static final String KEY_PREFIX = "admin-api:";

    private final SlidingWindowRateLimiter rateLimiter;
    private final int limitPerMinute;
    private final boolean rateLimitEnabled;

    public AdminApiRateLimitFilter(
            SlidingWindowRateLimiter rateLimiter,
            @Value("${leakshield.rate-limit.admin-api-requests-per-minute:300}") int limitPerMinute,
            @Value("${leakshield.rate-limit.enabled:true}") boolean rateLimitEnabled
    ) {
        this.rateLimiter = rateLimiter;
        this.limitPerMinute = limitPerMinute;
        this.rateLimitEnabled = rateLimitEnabled;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String path = exchange.getRequest().getURI().getPath();
        if (!path.startsWith("/api/")) {
            return chain.filter(exchange);
        }
        if (!rateLimitEnabled) {
            return chain.filter(exchange);
        }

        return ReactiveSecurityContextHolder.getContext()
                .flatMap(ctx -> ctx.getAuthentication() != null
                        ? Mono.just(ctx.getAuthentication().getName())
                        : Mono.empty())
                .defaultIfEmpty(resolveClientIp(exchange))
                .flatMap(identity -> {
                    String key = KEY_PREFIX + identity;
                    return rateLimiter.isAllowed(key, limitPerMinute);
                })
                .flatMap(allowed -> {
                    if (!allowed) {
                        log.warn("Admin API rate limit exceeded — path={}", path);
                        exchange.getResponse().setStatusCode(HttpStatus.TOO_MANY_REQUESTS);
                        return exchange.getResponse().setComplete();
                    }
                    return chain.filter(exchange);
                });
    }

    private String resolveClientIp(ServerWebExchange exchange) {
        String forwarded = exchange.getRequest().getHeaders().getFirst("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        if (exchange.getRequest().getRemoteAddress() != null) {
            return exchange.getRequest().getRemoteAddress().getAddress().getHostAddress();
        }
        return "unknown";
    }
}
