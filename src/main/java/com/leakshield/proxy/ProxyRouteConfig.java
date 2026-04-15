package com.leakshield.proxy;

import com.leakshield.domain.ProxyEndpoint;
import com.leakshield.ratelimit.IpReputationFilter;
import com.leakshield.ratelimit.SlidingWindowRateLimiter;
import com.leakshield.repository.ProxyEndpointRepository;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.sql.init.dependency.DependsOnDatabaseInitialization;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Dynamically registers proxy routes from the database.
 * Each registered {@link ProxyEndpoint} gets a route at {@code /proxy/{pathPrefix}/**}.
 *
 * Routes are re-loaded on startup. The admin API triggers a refresh when endpoints change.
 */
@Component
@DependsOnDatabaseInitialization
public class ProxyRouteConfig {

    private static final Logger log = LoggerFactory.getLogger(ProxyRouteConfig.class);

    private final ProxyEndpointRepository endpointRepository;
    private final ProxyHandler proxyHandler;
    private final SlidingWindowRateLimiter rateLimiter;
    private final IpReputationFilter ipReputationFilter;
    private final boolean rateLimitEnabled;

    // In-memory cache: pathPrefix → endpoint
    private final Map<String, ProxyEndpoint> endpointCache = new ConcurrentHashMap<>();

    public ProxyRouteConfig(
            ProxyEndpointRepository endpointRepository,
            ProxyHandler proxyHandler,
            SlidingWindowRateLimiter rateLimiter,
            IpReputationFilter ipReputationFilter,
            @Value("${leakshield.rate-limit.enabled:true}") boolean rateLimitEnabled
    ) {
        this.endpointRepository = endpointRepository;
        this.proxyHandler = proxyHandler;
        this.rateLimiter = rateLimiter;
        this.ipReputationFilter = ipReputationFilter;
        this.rateLimitEnabled = rateLimitEnabled;
    }

    @PostConstruct
    public void loadEndpoints() {
        endpointRepository.findByActiveTrue()
                .doOnNext(ep -> {
                    endpointCache.put(ep.pathPrefix(), ep);
                    log.info("Registered proxy route: /proxy{} → {}", ep.pathPrefix(), ep.targetUrl());
                })
                .blockLast();
    }

    public void refreshEndpoints() {
        endpointCache.clear();
        loadEndpoints();
    }

    @Bean
    public RouterFunction<ServerResponse> proxyRoutes() {
        return RouterFunctions.route()
                .path("/proxy", builder -> builder
                        .route(req -> matchesAnyEndpoint(req.path()), req -> {
                            ServerWebExchange exchange = req.exchange();
                            String path = req.path();
                            ProxyEndpoint endpoint = resolveEndpoint(path);

                            if (endpoint == null) {
                                return ServerResponse.notFound().build();
                            }

                            String clientIp = getClientIp(exchange);
                            String rateLimitKey = endpoint.id() + ":" + clientIp;

                            return ipReputationFilter.isBlocked(clientIp)
                                    .flatMap(blocked -> {
                                        if (Boolean.TRUE.equals(blocked)) {
                                            return ServerResponse.status(HttpStatus.FORBIDDEN)
                                                    .bodyValue("{\"error\":\"IP blocked\"}");
                                        }
                                        if (!rateLimitEnabled) {
                                            return proxyHandler.proxy(exchange, endpoint)
                                                    .then(Mono.empty());
                                        }
                                        return rateLimiter.isAllowed(rateLimitKey, endpoint.rateLimit())
                                                .flatMap(allowed -> {
                                                    if (Boolean.FALSE.equals(allowed)) {
                                                        return ServerResponse.status(HttpStatus.TOO_MANY_REQUESTS)
                                                                .header("Retry-After", "60")
                                                                .bodyValue("{\"error\":\"Rate limit exceeded\"}");
                                                    }
                                                    return proxyHandler.proxy(exchange, endpoint)
                                                            .then(Mono.empty());
                                                });
                                    });
                        })
                )
                .build();
    }

    private boolean matchesAnyEndpoint(String path) {
        String strippedPath = path.startsWith("/proxy") ? path.substring(6) : path;
        return endpointCache.keySet().stream()
                .anyMatch(strippedPath::startsWith);
    }

    private ProxyEndpoint resolveEndpoint(String path) {
        String strippedPath = path.startsWith("/proxy") ? path.substring(6) : path;
        return endpointCache.entrySet().stream()
                .filter(e -> strippedPath.startsWith(e.getKey()))
                .map(Map.Entry::getValue)
                .findFirst()
                .orElse(null);
    }

    private String getClientIp(ServerWebExchange exchange) {
        String forwardedFor = exchange.getRequest().getHeaders().getFirst("X-Forwarded-For");
        if (forwardedFor != null && !forwardedFor.isEmpty()) {
            return forwardedFor.split(",")[0].trim();
        }
        if (exchange.getRequest().getRemoteAddress() != null) {
            return exchange.getRequest().getRemoteAddress().getAddress().getHostAddress();
        }
        return "unknown";
    }

    public void addEndpoint(ProxyEndpoint endpoint) {
        endpointCache.put(endpoint.pathPrefix(), endpoint);
    }

    public void replaceEndpoint(String oldPathPrefix, ProxyEndpoint endpoint) {
        if (oldPathPrefix != null && !oldPathPrefix.equals(endpoint.pathPrefix())) {
            endpointCache.remove(oldPathPrefix);
        }
        endpointCache.put(endpoint.pathPrefix(), endpoint);
    }

    public void removeEndpoint(String pathPrefix) {
        endpointCache.remove(pathPrefix);
    }
}
